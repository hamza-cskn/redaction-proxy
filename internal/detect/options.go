package detect

import (
	"strings"

	"redactproxy/internal/marker"
)

// optionDoes holds the first words of options that do something with a
// password and take none: --ask-become-pass site.yml, --no-password mydb.
var optionDoes = words("no ask show with without skip use prompt generate random reset change require allow save hide force disable disabled")

// aboutOption holds what prose says behind an option: "the --password flag".
var aboutOption = words("flag flags option options argument arguments parameter parameters switch and or is are was if")

// commandGoesOnRE is what stands behind a word in a command: its end, or the
// next option.
var commandGoesOnRE = re(`^(?:[ \t]*(?:[\r\n\\|&;>)"'\x60]|$)|[ \t]+--?[A-Za-z])`)

var mysqlPassRE = re(`^p[^ag].`)

// optionRE is an option where a value could stand: mongo -p --norc. A password
// may start with "-" too: -Zeytin4817.
var optionRE = re(`^(?:--?[A-Za-z_][A-Za-z_\-]*[0-9]?(?:=.*)?|-[A-Za-z][0-9]+)$`)

// secretOption returns the name of the option word, "--db-password", if it takes
// a secret, or "".
func secretOption(word string) string {
	name := strings.TrimLeft(word, "-")
	d := len(word) - len(name)
	if d < 1 || d > 2 {
		return ""
	}
	if name = EnglishName(name); !secretKey(name) || strings.IndexFunc(name, func(r rune) bool { return r > 0x7f || !isKeyByte(byte(r)) }) >= 0 {
		return ""
	}
	// mysql's -p has its password right behind it: -pmysecretpassword.
	if ws := splitIdent(name); optionDoes[ws[0]] || d == 1 && len(ws) == 1 && mysqlPassRE.MatchString(name) {
		return ""
	}
	return name
}

// optionSecrets finds the secrets behind the option that takes them, in a
// command, --password hunter22, or in a list of its words, "--password",
// "hunter22". One with "=" is an assignment.
func optionSecrets(text string) []Finding {
	var out []Finding
	run := 0
	for i := 0; i < len(text); i++ {
		n := strings.IndexByte(text[i:], '-')
		if n < 0 {
			break
		}
		s := i + n
		i = s
		for i+1 < len(text) && isKeyByte(text[i+1]) {
			i++
		}
		if s > 0 && isKeyByte(text[s-1]) {
			continue
		}
		name := secretOption(text[s : i+1])
		if name == "" {
			continue
		}
		v := optionValue(text, s, i+1)
		if v < 0 {
			continue
		}
		vs, ve, quoted, ok := commandWord(text, v, &run)
		if !quoted && strings.HasPrefix(text[vs:ve], "pass:") { // openssl's
			vs += len("pass:")
		}
		if t, takes := optionTakes(name, text[vs:ve], quoted); ok && takes {
			out = append(out, Finding{Start: vs, End: ve, Type: t, Rule: "assignment", prio: 60})
			i = max(i, ve-1)
		}
	}
	return out
}

// The options of a command that are a pair, a name and its value, in either order:
// aws ssm put-parameter --name /prod/db_password --type SecureString --value "…".
const (
	optionName   = `(?:\s--(?:name|key|secret-name|parameter-name)(?:[ \t]+|=)|\bsecret set[ \t]+|\bvariable set[ \t]+)["']?(/?\w[\w./\-]*)`
	optionValued = `\s(?:--(?:value|body|plaintext|secret-value)|-b)(?:[ \t]+|=)(\S+)`
	// restOfCommand is what stands between two words of a command, however long: what
	// ends it (|, ;, &) does so in quotes neither, where a URL has one.
	restOfCommand = `(?:(?:[^|;&"']|"[^"]*"|'[^']*')*?|[^|;&]*?)`
)

// matchOptionPair takes the value of such a pair if its name is a secret's: groups 1
// and 2, or 4 and 3.
func matchOptionPair(text string, m []int) (int, int, marker.Type, bool) {
	n, v := m[2:4], m[4:6]
	if n[0] < 0 {
		n, v = m[8:10], m[6:8]
	}
	name := text[n[0]:n[1]]
	name = name[strings.LastIndexByte(name, '/')+1:]
	vs, ve, _, ok := matchFlag(text, []int{m[0], m[1], v[0], v[1]})
	if !ok || !secretKey(name) {
		return 0, 0, "", false
	}
	t, ok := optionTakes(name, text[vs:ve], text[vs-1] == '"' || text[vs-1] == '\'')
	return vs, ve, t, ok
}

// commandWord returns the span of the word at v that a command takes, and
// whether it stands in quotes. A word of letters is none where a sentence goes
// on behind it: "ENV DB_PASSWORD is required".
func commandWord(text string, v int, run *int) (s, e int, quoted, ok bool) {
	if s, e = escapedString(text, v); s < e {
		return s, e, true, true
	}
	group, s, e := assigned(text, v, run)
	if group != 4 {
		return s, e, true, s < e && !endsString(text, s) // '--password "' + pw + '"'
	}
	s, e = bareValue(text, s, e, ";|&)`")
	if n := strings.Index(text[s:e], `\n`); n > 0 { // in a string, the next line
		e = s + n
	}
	return s, e, false, s < e && (strings.ContainsFunc(text[s:e], notLetter) || commandGoesOnRE.MatchString(text[e:min(len(text), e+formWindow)]))
}

// escapedString returns the inside of the string in quotes with a backslash
// that starts at i: "deploy --password \"…\"".
func escapedString(text string, i int) (s, e int) {
	if byteAt(text, i) != '\\' || byteAt(text, i+1) != '"' {
		return 0, 0
	}
	n := strings.IndexByte(text[i+2:min(len(text), i+maxApart)], '"')
	if n < 1 || text[i+1+n] != '\\' { // it ends the string around
		return 0, 0
	}
	return i + 2, i + 1 + n
}

// endsString reports whether the quote at i ends the string it stands in, and
// code follows: "deploy --password " + pw. An apostrophe opens none, so what
// follows has to look like that: don't run mysql -p'…'.
func endsString(text string, i int) bool {
	c := byteAt(text, i)
	if c != '"' && c != '\'' || strings.IndexByte(" \t\r\n+.,;)]}\"'\x00", byteAt(text, i+1)) < 0 {
		return false
	}
	from := max(0, i-maxValueLine)
	n := strings.LastIndexByte(text[from:i], '\n')
	return (n >= 0 || from == 0) && openQuote(text[from+n+1:i], c, false)
}

func notLetter(r rune) bool { return (r|0x20 < 'a' || r|0x20 > 'z') && r < 0x80 }

// optionTakes reports whether v is the secret that the option called name
// takes, and its type.
func optionTakes(name, v string, quoted bool) (marker.Type, bool) {
	if v == "" || v == "-" || optionRE.MatchString(v) || strings.HasPrefix(v, "env:") || strings.HasPrefix(v, "file:") || aboutOption[strings.ToLower(strings.TrimRight(v, ".,:"))] || sameWords(name, v) {
		return "", false
	}
	t, ok := formValue(name, v)
	return t, ok && (quoted || keyedValueOK(name, unmasked(v), false, t))
}

// sameWords reports whether two names have the same words:
// click.option("--db-password", "db_password").
func sameWords(a, b string) bool {
	return strings.EqualFold(strings.Join(splitIdent(a), " "), strings.Join(splitIdent(b), " "))
}

// optionValue returns where what the option text[s:e] takes starts, or -1.
func optionValue(text string, s, e int) int {
	q := byteAt(text, e)
	if s > 0 && (q == '"' || q == '\'') && text[s-1] == q { // in a list, or in a shell's quotes
		v := skipSpace(text, e+1)
		if byteAt(text, v) == ',' {
			v = skipSpace(text, v+1)
		}
		if c := byteAt(text, v); c == '"' || c == '\'' {
			return v
		}
		return nextItem(text, s-1, e+1)
	}
	if q == '\n' || q == '\r' {
		return nextItem(text, s, e)
	}
	v := skipHSpace(text, e)
	if v == e {
		return -1
	}
	if strings.HasPrefix(text[v:], "\\\n") {
		v = skipSpace(text, v+1)
	}
	if v == len(text) || text[v] == '\n' || text[v] == '\r' {
		return -1
	}
	if endsString(text, v) {
		return -1
	}
	return v
}

// listItemRE is what stands before an item of a list, in a line of git's diff too.
var listItemRE = re(`^[+\-]?[ \t]*-[ \t]+$`)

// nextItem returns where the item of a list of YAML starts that follows the one
// which is all of text[s:e], or -1.
func nextItem(text string, s, e int) int {
	ls := strings.LastIndexByte(text[max(0, s-formWindow):s], '\n') + 1 + max(0, s-formWindow)
	ns := strings.IndexByte(text[e:min(len(text), e+formWindow)], '\n')
	if ns < 0 || strings.TrimSpace(text[e:e+ns]) != "" || !listItemRE.MatchString(text[ls:s]) {
		return -1
	}
	ns += e + 1
	if indent := text[ls:s]; strings.HasPrefix(text[ns:], indent) {
		return ns + len(indent)
	}
	return -1
}
