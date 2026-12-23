package detect

import (
	"strings"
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
	"creds_iv creds-iv credsiv")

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
	for i := from; i < len(text); i++ { // from: where the last value ends
		n := strings.IndexAny(text[i:], "=:")
		if n < 0 {
			break
		}
		i += n
		ke := i
		for ke > from && isHSpace(text[ke-1]) {
			ke--
		}
		ke = unquotedKey(text, from, ke)
		ks := ke
		for ks > from && isKeyByte(text[ks-1]) {
			ks--
		}
		if ks >= to {
			break
		}
		if !secretKey(text[ks:ke]) || !quotedAlike(text, ks, ke) {
			continue
		}
		v := i + 1
		switch op := byteAt(text, v); {
		case text[i] == '=' && op == '>', text[i] == ':' && op == '=':
			v++
		case text[i] == ':' && strings.HasSuffix(text[:ks], "${"): // a shell's, Compose's
			switch op {
			case '-': // ${DB_PASSWORD:-the default}
				v++
			case '?', '+': // ${DB_PASSWORD:?what to say without one}
				continue
			}
		}
		v = skipHSpace(text, v)
		m := []int{ks, 0, ks, ke, -1, -1, -1, -1, -1, -1}
		group, s, e := assigned(text, v, &run)
		if group == 0 {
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

// unquotedKey returns where the key that ends at e of text ends without the
// quote behind it: a language's, one in a string ({\"password\": …}) or a page's.
func unquotedKey(text string, from, e int) int {
	if e == from {
		return e
	}
	switch c := text[e-1]; {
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

// quotedAlike reports whether the quote behind the key text[s:e] stands in front
// of it too, if it has backslashes: a name can end in one itself
// ("Illuminate\\Auth\\": "src/").
func quotedAlike(text string, s, e int) bool {
	n := pastByte(text, e, '\\')
	return n == e || strings.HasSuffix(text[:s], text[e:min(len(text), n+1)])
}

func isKeyByte(c byte) bool { return isAlnum(c) || c == '_' || c == '.' || c == '-' }

// secretKey reports whether the key k ends in a secret-like word.
func secretKey(k string) bool {
	if k == "" {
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
// "A=x\nB=y\n", or another document of YAML.
var nextSettingRE = re(`^\\[nr](?:[A-Za-z_][A-Za-z0-9_.\-]{0,200}[=:]|---)`)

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
