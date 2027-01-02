package detect

import (
	"regexp"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// A settings file that is code (netbox's configuration.py, a config.ts) is ignored by git
// because it holds secrets, and the user can let the sandbox have it (Config.SecretCode).
// Read by the rules for secret files it would turn into markers and no longer run; read as
// the project's other code it shows a password whose name says nothing to those rules. So
// its code stays as it is, and each of its values is judged as the value of a secret file
// is: every string, with the names that it stands under, the outer ones too, and what is
// commented out. A value that looks random is hidden whatever it is called (Guessable).
//
// What a program needs to start stays: the path of a module, a name that is looked up in
// the environment, and all that a secret file shows under the same name.

// letRule is the rule of a value that looks random and that no name makes a secret.
const letRule = "secret-code-value"

// codeFrame is a bracket that is open, in a settings file that is code.
type codeFrame struct {
	name string // what the bracket is the value of
	fn   string // the function that it gives arguments to
	arg  string // the first of them, if it reads as a name: define('DB_PASSWORD', …)
	args bool   // it holds arguments, or an index
	cur  string // the name that a value was awaited for when it opened
	key  string // an index's only content: config['password']
}

var (
	// lookedUpRE is a name as a program looks one up: getenv('DB_PASSWORD').
	lookedUpRE = re(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$`)
	// lookupRE is a name of any form that can stand for a value's.
	lookupRE = re(`^[A-Za-z_][A-Za-z0-9_.\-]*$`)
	// modulePathRE is where a class or a module is: django.db.backends.postgresql,
	// App\Models\User, ActiveSupport::Cache::MemoryStore.
	modulePathRE = re(`^[A-Za-z_]\w*(?:(?:\.|\\{1,2}|::)[A-Za-z_]\w*){2,}$|^[A-Za-z_]\w*(?:\\{1,2}|::)[A-Za-z_]\w*$`)
	envNameRE    = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

// codeValues returns what of text, a settings file that is code and whose literals are
// src's, a secret file would hide.
func (e *Engine) codeValues(name, text string, src *source) []Finding {
	var out []Finding
	e.eachCodeValue(name, text, src, 0, &out, 2)
	return out
}

// eachCodeValue walks the code around the literals. It is no parser: it follows brackets,
// and the name before "=", ":" and "=>".
func (e *Engine) eachCodeValue(name, text string, src *source, base int, out *[]Finding, depth int) {
	const (
		none = iota
		word
		keyLit
		number
		closed
		other
	)
	var (
		stack    []codeFrame
		cur      string // the name that a value is awaited for, or is being given to
		have     bool   // a value came since
		prev     = none
		prevText string
	)
	top := func() *codeFrame {
		if len(stack) == 0 {
			return nil
		}
		return &stack[len(stack)-1]
	}
	assign := func() {
		if (prev == word || prev == keyLit || prev == number) && (cur == "" || have) {
			cur, have = prevText, false
		}
		prev = other
	}
	li := 0
	for i := 0; i < len(text); {
		if li < len(src.lits) && i >= src.lits[li].s {
			lit := src.lits[li]
			li++
			i = max(i, lit.e)
			v := text[lit.in.s:lit.in.e]
			if !isQuote(text[lit.s]) { // a comment, or text between tags
				e.commentValues(name, v, base+lit.in.s, out, depth)
				continue
			}
			t := top()
			isKey := cur == "" && keyFollows(text, lit.e) || t != nil && t.args && t.fn == "" && prev == other && strings.HasPrefix(strings.TrimLeft(text[lit.e:], " \t"), "]")
			if isKey {
				if t != nil && t.args {
					t.key = v
				}
				e.judge(v, nil, base+lit.in.s, out)
				prev, prevText = keyLit, v
				continue
			}
			var names []string
			if cur != "" {
				names = append(names, cur)
			}
			inArgs := cur == "" && t != nil && t.args
			if inArgs && t.arg != "" {
				names = append(names, t.arg)
			}
			for n := len(stack) - 1; n >= 0; n-- {
				if f := stack[n]; f.fn != "" {
					names = append(names, f.fn)
				}
				if f := stack[n]; f.name != "" {
					names = append(names, f.name)
				}
			}
			switch {
			case lookedUpRE.MatchString(v) && (inArgs || !namedSecret(names, v)): // a name that is looked up, or a header's
				if inArgs && t.arg == "" {
					t.arg = v
				}
				e.judge(v, nil, base+lit.in.s, out)
			default:
				if inArgs && t.arg == "" && lookupRE.MatchString(v) {
					t.arg = v
				}
				e.judge(v, names, base+lit.in.s, out)
			}
			have, prev = true, other
			continue
		}
		c := text[i]
		switch {
		case c == '\n':
			if cur != "" && have {
				cur, have = "", false
			}
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c >= '0' && c <= '9':
			s := i
			for i < len(text) && (isNameByte(text[i]) || text[i] == '.') {
				i++
			}
			prev, prevText = number, text[s:i]
		case isNameByte(c):
			s := i
			for i < len(text) && (isNameByte(text[i]) || text[i] == '.' && i+1 < len(text) && isNameByte(text[i+1])) {
				i++
			}
			prev, prevText = word, text[s:i]
		case c == '=':
			switch {
			case strings.HasPrefix(text[i:], "=>"):
				assign()
				i += 2
			case strings.HasPrefix(text[i:], "=="):
				for i < len(text) && text[i] == '=' {
					i++
				}
				prev = other
			case i > 0 && strings.IndexByte("!<>", text[i-1]) >= 0:
				i++
				prev = other
			default:
				assign()
				i++
			}
		case c == ':':
			switch {
			case strings.HasPrefix(text[i:], "::"):
				i += 2
			case i+1 < len(text) && isNameByte(text[i+1]) && prev != word && prev != keyLit && prev != number && prev != closed: // Ruby's :name
				i++
			default:
				assign()
				i++
			}
		case c == '(' || c == '[' || c == '{':
			f := codeFrame{name: cur, cur: cur}
			if c == '(' && prev == word {
				f.fn, f.args = lastName(prevText), true
			} else if c == '(' || c == '[' && (prev == word || prev == closed || prev == keyLit) {
				f.args = true
			}
			stack = append(stack, f)
			cur, have, prev = "", false, other
			i++
		case c == ')' || c == ']' || c == '}':
			prev = closed
			if t := top(); t != nil {
				cur = t.cur
				if c == ']' && t.key != "" {
					prev, prevText = keyLit, t.key
				}
				stack = stack[:len(stack)-1]
			}
			have = true
			i++
		case c == ',' || c == ';':
			cur, have, prev = "", false, other
			i++
		default:
			if strings.IndexByte("+-*/%|&^?~<>!.@$", c) < 0 {
				prev = other
			}
			i++
		}
	}
}

// namedSecret reports whether one of names alone makes v a secret, whatever it looks like.
func namedSecret(names []string, v string) bool {
	for _, n := range names {
		if keyedSecret(n, v) {
			return true
		}
	}
	return false
}

func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// lastName is the last name of a path of them: os.environ.get is get.
func lastName(s string) string { return s[strings.LastIndexByte(s, '.')+1:] }

// keyFollows reports whether what stands at i makes the string before it a key.
func keyFollows(text string, i int) bool {
	rest := strings.TrimLeft(text[i:], " \t")
	return strings.HasPrefix(rest, "=>") || strings.HasPrefix(rest, ":") && !strings.HasPrefix(rest, "::")
}

// judge adds what a secret file would hide of v, a string at offset at that stands under
// names, the nearest first.
func (e *Engine) judge(v string, names []string, at int, out *[]Finding) {
	if strings.TrimSpace(v) == "" {
		return
	}
	if !Guessable(marker.Token, v) {
		*out = append(*out, Finding{Start: at, End: at + len(v), Type: marker.Token, Rule: letRule, Value: v, prio: 60})
		return
	}
	if strings.ContainsAny(v, "\r\n") || modulePathRE.MatchString(v) {
		return
	}
	for _, n := range names {
		key := strings.Trim(envNameRE.ReplaceAllString(n, "_"), "_")
		if key == "" || strings.Trim(key, "0123456789_") == "" {
			continue
		}
		// Only a name that is a secret's: a secret file hides more, by what a value looks
		// like, and "collation" => "utf8mb4_unicode_ci" is needed as it is.
		_, typed := typeOf(key, v)
		said, salt := namesSecret(key)
		if !typed && !said {
			continue
		}
		found := false
		for _, f := range e.scanWith(key+"="+v+"\n", ProfileSecretHeavy, store.Origin{InFile: true, Source: store.SourceFile}, nil) {
			s, end := max(f.Start-len(key)-1, 0), min(f.End-len(key)-1, len(v))
			if s < end {
				found = true
				*out = append(*out, Finding{Start: at + s, End: at + end, Type: f.Type, Rule: f.Rule, Value: v[s:end], prio: 60})
			}
		}
		// A pepper and a salt are no names of the rules', and secrets all the same.
		if !found && salt && len(v) >= 4 && !lookedUpRE.MatchString(v) && !strings.ContainsAny(v, "${}<>") {
			*out = append(*out, Finding{Start: at, End: at + len(v), Type: marker.Password, Rule: letRule, Value: v, prio: 60})
		}
	}
}

var (
	secretNameWords = words("password passwords passwd pass pwd passphrase secret secrets token tokens apikey credential credentials pepper peppers salt salts")
	saltWords       = words("pepper peppers salt salts")
)

// namesSecret reports whether a word of name says that a secret stands under it, and
// whether that word is one that the rules for secret files don't know.
func namesSecret(name string) (said, salt bool) {
	for _, w := range splitIdent(name) {
		said, salt = said || secretNameWords[w], salt || saltWords[w]
	}
	return said, salt
}

// commentValues adds what is secret in a comment: what a secret file's rules find in its
// text, each word that looks random, and the values of code that is commented out.
func (e *Engine) commentValues(name, c string, at int, out *[]Finding, depth int) {
	if strings.TrimSpace(c) == "" {
		return
	}
	for _, f := range e.scanWith(c, ProfileSecretHeavy, store.Origin{InFile: true, Source: store.SourceFile}, nil) {
		*out = append(*out, Finding{Start: at + f.Start, End: at + f.End, Type: f.Type, Rule: f.Rule, Value: f.Value, prio: 60})
	}
	if depth == 0 {
		return
	}
	lang := languageOf(name)
	if lang == nil {
		return
	}
	// Line by line: one that is no code must not take the others with it.
	for s := 0; s < len(c); {
		end := s + len(c[s:])
		if n := strings.IndexByte(c[s:], '\n'); n >= 0 {
			end = s + n + 1
		}
		line := c[s:end]
		l := &lexer{text: line, lang: lang}
		l.read(0)
		if !l.bad {
			e.eachCodeValue(name, line, &source{lits: l.lits}, at+s, out, depth-1)
		} else if !Guessable(marker.Token, line) {
			for _, w := range strings.Fields(line) {
				if !Guessable(marker.Token, w) {
					i := strings.Index(line, w)
					*out = append(*out, Finding{Start: at + s + i, End: at + s + i + len(w), Type: marker.Token, Rule: letRule, Value: w, prio: 60})
				}
			}
		}
		s = end
	}
}
