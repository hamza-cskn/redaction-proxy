package detect

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The key/value pairs of a text are read by hand: a value has no longest
// length, and Go's regexp counts to a thousand. A session token of AWS is
// longer than that, and so is a key in base64.

// maxNamed is how many characters of a value its key's name alone vouches
// for. A longer one has to look like one value too (opaque): what stands
// between two quotes of a minified file is code.
const maxNamed = 512

// secretKeyWords are the secret-like words a key's name ends in.
var secretKeyWords = strings.Fields("password passwd passphrase pwd pass secret token apikey api_key api-key key key_base key-base keybase " +
	"credential credentials auth sessionid session_id session-id device_code device-code devicecode secret_string secret-string secretstring " +
	"creds_iv creds-iv credsiv pat mnemonic mnemonics seed phrase " +
	"seed_words seed-words seedwords " +
	"dsn conn_str conn-str connstr conn_string conn-string connstring connection_string connection-string connectionstring")

// byLastLetter holds secretKeyWords by the letter they end in.
var byLastLetter = func() (by [256][]string) {
	for _, w := range secretKeyWords {
		by[w[len(w)-1]] = append(by[w[len(w)-1]], w)
	}
	return by
}()

// assignments returns the key/value pairs whose key starts in text[from:to]
// and ends in a secret-like word, each as a regexp's match is: groups 1 to 4
// are the key and the value in double quotes, in single quotes or in none.
// The operator is one of = : := =>, and the key may be in quotes too.
func assignments(text string, from, to int) [][]int {
	var ms [][]int
	run := 0
	for i := nextSign(text, from); i >= 0; i = nextSign(text, i+1) { // from: where the last value ends
		ks, ke, ok := keyAt(text, from, i)
		if ks >= to {
			break
		}
		if !ok {
			continue
		}
		v := pastSign(text, i)
		if v == i+1 && text[i] == ':' && strings.HasSuffix(text[:ks], "${") { // a shell's, Compose's
			switch byteAt(text, v) {
			case '-': // ${DB_PASSWORD:-the default}
				v++
			case '?', '+': // ${DB_PASSWORD:?what to say without one}
				continue
			}
		}
		v = skipHSpace(text, v)
		stressed := strings.IndexByte("*<`", byteAt(text, ke)) >= 0 // **Password**: V
		if text[i] == ':' {
			if p := pastStress(text, i, v); p > v { // **Password:** V
				v, stressed = skipHSpace(text, p), true
			}
			if below := valueBelow(text, ks, v); below > 0 {
				v = below
			}
		}
		m := []int{ks, 0, ks, ke, -1, -1, -1, -1, -1, -1}
		group, s, e := assigned(text, v, &run)
		if group == 0 || stressed && !saidSo(text[s:e], group == 4) || connectionNamed(splitIdent(text[ks:ke])) && !opaqueToken(text[s:e]) {
			continue
		}
		m[2*group], m[2*group+1] = s, e
		m[1] = e
		if group != 4 {
			m[1]++ // the quote
		}
		ms = append(ms, m)
		from = m[1]
		i = from - 1
	}
	return ms
}

// nextSign returns where the next "=" or ":" is in text[i:], or -1.
func nextSign(text string, i int) int {
	if n := strings.IndexAny(text[i:], "=:"); n >= 0 {
		return i + n
	}
	return -1
}

// pastSign returns where text goes on behind the "=", ":", ":=" or "=>" at i.
func pastSign(text string, i int) int {
	if op := byteAt(text, i+1); text[i] == '=' && op == '>' || text[i] == ':' && op == '=' {
		return i + 2
	}
	return i + 1
}

// keyAt returns where the key stands whose "=" or ":" is at i of text, in no text
// before from, and whether it is a secret's.
func keyAt(text string, from, i int) (ks, ke int, ok bool) {
	ke = i
	for ke > from && isHSpace(text[ke-1]) {
		ke--
	}
	ke = unquotedKey(text, from, ke)
	ks = ke
	for ks > from && isKeyByte(text[ks-1]) {
		ks--
	}
	if s := writtenBreak(text, ks-1); s > ks && s < ke && secretKey(text[s:ke]) {
		ks = s // "a\nDB_PASSWORD=…": the letter is the line break's
	}
	return ks, ke, secretKey(text[ks:ke]) && quotedAlike(text, ks, ke) && !(ks > from && text[ks-1] == ':' && arnRE.MatchString(text[max(from, ks-100):ks]))
}

// unquotedKey returns where the key that ends at e of text ends without the
// quote behind it: a language's, one in a string ({\"password\": …}) or a page's,
// or the sign of a mark-up.
func unquotedKey(text string, from, e int) int {
	if e == from {
		return e
	}
	switch c := text[e-1]; {
	case c == '*':
		return from + len(strings.TrimRight(text[from:e], "*"))
	case c == '`': // and nothing but the name behind the other one: not `method: password`: `refused`
		in := strings.TrimRight(text[from:e], "`")
		if i := strings.LastIndexAny(in, "` \t\r\n"); i < 0 || in[i] != '`' {
			return e
		}
		return from + len(in)
	case c == '>':
		return e - len(keyTagRE.FindString(text[max(from, e-16):e]))
	case c == '"' || c == '\'':
		for e--; e > from && text[e-1] == '\\'; {
			e--
		}
	case c == ';':
		for _, w := range wraps['&'] {
			if strings.HasSuffix(text[from:e], w.end) {
				return e - len(w.end)
			}
		}
	}
	return e
}

// arnRE is what stands before a secret's name in AWS' name for it, which is none:
// arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbCdEf.
var arnRE = re(`\barn:[a-z\-]+:secretsmanager:[a-z0-9\-]*:[0-9]*:$`)

// saidSo reports whether v, behind a name that a text stresses, can be its value,
// and is none of what a text says about it: **Password:** at least 8 characters,
// **Token:** `config.auth.current`, requests.auth: :class:`HTTPBasicAuth`.
func saidSo(v string, bare bool) bool {
	if bare && strings.IndexByte(v, '`') >= 0 {
		return false
	}
	if randomValue(v) || strongPassword(v) {
		return !textLike(v) || !dottedIdent.MatchString(v)
	}
	return !bare && !dottedIdent.MatchString(v) && !camelIdentifier(v)
}

// keyTagRE ends an element that a name stands in: <b>Password</b>: V.
var keyTagRE = re(`</(?:code|kbd|samp|tt|b|strong|em|i|u|s|mark|span|font|big|small)>$`)

// quotedAlike reports whether the quote behind the key text[s:e] stands in front
// of it too, if it has backslashes: a name can end in one itself
// ("Illuminate\\Auth\\": "src/").
func quotedAlike(text string, s, e int) bool {
	n := pastByte(text, e, '\\')
	return n == e || strings.HasSuffix(text[:s], text[e:min(len(text), n+1)])
}

func isKeyByte(c byte) bool { return isAlnum(c) || c == '_' || c == '.' || c == '-' }

// againWords end the name of what takes a password a second time.
var againWords = strings.Fields("confirmation confirm confirmed repeat repeated retype again 1 2")

// once returns the name of the password that k takes a second time: password for
// password_confirmation, passwordConfirm and password2. Any other k is its own. The
// two have to be the same to the program, so they are hidden the same way.
func once(k string) string {
	if k == "" || !strings.ContainsAny(k[len(k)-1:], "nmdteNMDTE12") {
		return k
	}
	for _, w := range againWords {
		if i := len(k) - len(w); i > 0 && strings.EqualFold(k[i:], w) {
			if first := strings.TrimRight(k[:i], "_-."); fullPasswordRE.MatchString(first) {
				return first
			}
		}
	}
	return k
}

// fullPasswordRE ends in a password's word that is no other thing's: a compiler has
// a pass2.
var fullPasswordRE = re(`(?i)(?:password|passwd|passphrase|pwd)$`)

// saysAgain reports whether v, under the name k of a password's confirmation, is what a
// form says there: words with blanks between them and no digit. If it is a passphrase,
// that stands under the password's own name as well, and is known from there. Of
// password2 nobody says so: it may be another password.
func saysAgain(k, v string) bool {
	return once(k) != k && !isDigit(k[len(k)-1]) && strings.Contains(strings.TrimSpace(v), " ") && strings.IndexFunc(v, func(r rune) bool {
		return !strings.ContainsRune(" -()'\u2019", r) && !unicode.IsLetter(r) && !unicode.IsMark(r)
	}) < 0
}

// secretKey reports whether the key k ends in a secret-like word.
func secretKey(k string) bool {
	if k = once(k); k == "" {
		return false
	}
	for _, w := range byLastLetter[k[len(k)-1]|0x20] {
		if len(k) >= len(w) && strings.EqualFold(k[len(k)-len(w):], w) {
			return true
		}
	}
	return false
}

// assigned returns the value that starts at i of text and the group that
// holds it (assignments), 0 when none does. An escaped quote does not end a
// quoted value, unless no other quote follows: then the "\" is the value's
// own (YAML's 'abc\'). run is bareEnd's.
func assigned(text string, i int, run *int) (group, s, e int) {
	if i >= len(text) {
		return 0, 0, 0
	}
	if s, e = wrapped(text, i); s < e {
		return 2, s, e
	}
	if q := text[i]; q == '"' || q == '\'' {
		group, s = 2, i+1
		if q == '\'' {
			group = 3
		}
		for _, escapes := range []bool{true, false} {
			if e, n := quoteEnd(text, s, q, escapes); n > 0 && (n <= maxNamed || opaque(text[s:e])) {
				return group, s, e
			}
		}
		return 0, 0, 0
	}
	if s, e = blockLine(text, i); s < e {
		return 4, s, e
	}
	if e = bareEnd(text, i, run); e == i {
		return 0, 0, 0
	}
	return 4, i, e
}

// blockLineRE is YAML's sign for a text on the lines below, and one line.
var blockLineRE = re(`^[|>][-+0-9]{0,2}[ \t]*\r?\n(\+?[ \t]+)(\S+)[ \t]*(?:\r?\n(\+?[ \t]*)|$)`)

// blockLine returns the span of the only line of such a text at i, if its sign
// stands there.
func blockLine(text string, i int) (s, e int) {
	if text[i] != '|' && text[i] != '>' {
		return 0, 0
	}
	m := blockLineRE.FindStringSubmatchIndex(text[i:min(len(text), i+maxValueLine)])
	if m == nil || m[6] >= 0 && m[7]-m[6] >= m[3]-m[2] { // more lines
		return 0, 0
	}
	return i + m[4], i + m[5]
}

// nextSettingRE is a line break in a string with another setting behind it,
// "A=x\nB=y\n", another document of YAML, or the next file of a patch.
var nextSettingRE = re(`^\\` + lineBreak + `(?:[A-Za-z_][A-Za-z0-9_.\-]{0,200}[=:]|---|\*\*\* )`)

// quoteEnd returns where the quote q ends the string that starts at s, on
// its line, and how many characters it holds; none: 0. With escapes, a
// character behind a "\" is part of the one before.
func quoteEnd(text string, s int, q byte, escapes bool) (e, n int) {
	for e = s; e < len(text); n++ {
		switch c := text[e]; {
		case c == q:
			return e, n
		case c == '\r' || c == '\n':
			return e, 0
		case c == '\\' && escapes:
			e++
			if e == len(text) || text[e] == '\n' {
				return e, 0
			}
		}
		_, w := utf8.DecodeRuneInString(text[e:])
		e += w
	}
	return e, 0
}

// bareEnd returns where the value without quotes that starts at s ends: at a
// space, a quote, a separator or the next setting of the same string. Behind maxNamed characters it ends at a sign
// of code too, or right there when it is no value of that length. Then the next
// value can be in the same run of characters: run is where one without a sign
// of code ends, which is looked for once.
func bareEnd(text string, s int, run *int) int {
	n, limit, isCode := 0, 0, false
	e := len(text)
loop:
	for i, r := range text[s:] {
		if n == maxNamed {
			if limit = s + i; limit < *run {
				e = *run
				break
			}
		}
		n++
		switch {
		case strings.ContainsRune("\t\n\f\r \"'#;,&", r):
			e = s + i
			break loop
		case r == '\\' && nextSettingRE.MatchString(text[s+i:min(len(text), s+i+maxNamed)]):
			e = s + i // before the end of a run is remembered: each of its settings would read all of it
			break loop
		case strings.ContainsRune(signsOfCode, r):
			if isCode = true; limit > 0 {
				e = s + i
				break loop
			}
		}
		if limit > 0 && isCode {
			e = limit
			break
		}
	}
	if !isCode {
		*run = e
	}
	if limit > 0 && !opaque(text[s:e]) {
		return limit
	}
	return e
}

// long reports whether v is longer than what its key's name vouches for.
func long(v string) bool {
	return len(v) > maxNamed && utf8.RuneCountInString(v[:min(len(v), utf8.UTFMax*maxNamed+1)]) > maxNamed
}

// longText reports whether v is that long and code or text.
func longText(v string) bool { return long(v) && !opaque(v) }

// opaque reports whether v is that long and one value, a key or a token.
func opaque(v string) bool { return long(v) && opaquePieces(v) }
