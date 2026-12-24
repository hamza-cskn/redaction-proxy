package detect

import (
	"strings"

	"redactproxy/internal/marker"
)

// Where a value ends that stands without quotes of its own: behind a
// header's name, an option or an equals sign. The rule takes it up to the
// next space, and with it what closes the string, the call or the element
// around it. The marker then took a sign that the file needs, and the value
// with the sign was a known one, replaced in every file that has both.

// maxValueLine is how far before a value its line is read for what is open
// there. In a longer line nothing is cut off.
const maxValueLine = 4096

// bareValue returns the span of the value in text[s:e], taken without
// quotes. A sign at its end is the value's own unless what it closes is
// open in front of the value. punct holds what ends the value where the
// rule applies: a ";" in a shell.
func bareValue(text string, s, e int, punct string) (int, int) {
	if s >= e {
		return s, e
	}
	// ends reports whether the quote at i ends a string: behind it stands
	// what can follow one, and not the rest of a password with a quote in it.
	ends := func(i int) bool {
		return i+1 == len(text) || strings.IndexByte(" \t\r\n,;:.)]}<>+|/\\\"'`", text[i+1]) >= 0
	}
	if text[s] == '`' { // a template literal, Markdown's code
		s++
		for i := s; i < e; i++ {
			if text[i] == '`' && ends(i) {
				return s, i
			}
		}
	}
	from := max(0, s-maxValueLine)
	line := text[from:s]
	if i := strings.LastIndexAny(line, "\r\n"); i >= 0 {
		line = line[i+1:]
	} else if from > 0 {
		return s, e
	}
	if i := closeTagRE.FindStringIndex(text[s:e]); i != nil {
		e = s + i[0]
	}
	for i := s + 1; i < e; i++ {
		if strings.IndexByte("\"'`", text[i]) >= 0 && ends(i) && openQuote(line, text[i], text[i-1] == '\\') {
			e = i
			break
		}
	}
	e = beforeLineBreak(text, s, e)
	for s < e {
		// Behind the bracket a sentence may end.
		v := strings.TrimRight(text[s:e], ".,;:!?")
		if n := len(v); n > 0 && openBracket(line, v) {
			e = s + n - 1
			continue
		}
		c := text[e-1]
		if strings.IndexByte(punct, c) < 0 && !(c == '\\' && (e == len(text) || strings.IndexByte("\"'`\r\n", text[e]) >= 0)) {
			break
		}
		e--
	}
	return s, e
}

// lineBreakRE matches the escaped line break at the end of a string, and
// what escapes the quote behind it.
var lineBreakRE = re(`(?:\\+` + lineBreak + `)+\\*$`)

// beforeLineBreak returns the end of the value text[s:e] without the line
// break of the string it is in: "API_KEY=...\n".
func beforeLineBreak(text string, s, e int) int {
	if i := lineBreakRE.FindStringIndex(text[s:e]); i != nil {
		return s + i[0]
	}
	return e
}

// closeTagRE matches the end of the element around a value, to the end.
var closeTagRE = re(`(?:</[A-Za-z][A-Za-z0-9:.\-]*>|<br/?>?)(?:</[A-Za-z][A-Za-z0-9:.\-]*>|<br/?>?|[^A-Za-z0-9])*$`)

// openQuote reports whether line, the text in front of a value, leaves a
// string open that q closes, in a string of its own when escaped (\").
func openQuote(line string, q byte, escaped bool) bool {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == q && (i > 0 && line[i-1] == '\\') == escaped {
			n++
		}
	}
	return n%2 == 1
}

// openBracket reports whether v ends in a bracket that closes none in v,
// but one that line, the text in front of it, leaves open.
func openBracket(line, v string) bool {
	i := strings.IndexByte(")]}>", v[len(v)-1])
	if i < 0 {
		return false
	}
	open, shut := "([{<"[i:i+1], ")]}>"[i:i+1]
	return strings.Count(v, open) < strings.Count(v, shut) && strings.Count(line, open) > strings.Count(line, shut)
}

// bareMatch is a rule's match for group 1 as a value of type t without
// quotes of its own, at least minLen long and no template.
func bareMatch(t marker.Type, punct string, minLen int) func(string, []int) (int, int, marker.Type, bool) {
	return func(text string, m []int) (int, int, marker.Type, bool) {
		s, e := bareValue(text, m[2], m[3], punct)
		return s, e, t, e-s >= minLen && !isPlaceholder(text[s:e]) && !variable(text[s:e], "")
	}
}

// digestFieldRE is an Authorization header whose Digest scheme has its own
// fields (RFC 7616): names, and a sum that holds for one request.
var digestFieldRE = re(`(?i)\bdigest\s+(?:username\*?|userhash|realm|nonce|cnonce|uri|response|algorithm|opaque|qop|nc)=`)

// matchAuthorization takes what stands behind an Authorization header's
// scheme.
func matchAuthorization(text string, m []int) (int, int, marker.Type, bool) {
	m = headerLine(text, m)
	s, e, t, ok := bareMatch(marker.Token, ",;", 8)(text, m)
	return s, e, t, ok && !digestFieldRE.MatchString(text[m[0]:m[3]])
}

// matchAPIKeyHeader takes the value of an API key's header.
func matchAPIKeyHeader(text string, m []int) (int, int, marker.Type, bool) {
	m = headerLine(text, m)
	s, e, t, ok := bareMatch(marker.APIKey, "", 8)(text, m)
	e = beforeHost(text, m[0], s, e)
	// Behind a name in quotes a value without them is an expression:
	// {"X-API-Key": self.api_key}.
	name := strings.TrimRight(text[m[0]:m[2]], ": \t")
	inCode := strings.HasSuffix(name, `"`) || strings.HasSuffix(name, "'")
	return s, e, t, ok && !(inCode && codeName(text[s:e]))
}

// codeNameRE is a name of words joined as code does it: api_key.
var codeNameRE = re(`^[A-Za-z]+(?:_[A-Za-z]+)+$`)

// codeName reports whether v is a name in code, a variable or a field, and
// reads as one: a random key can have the same signs.
func codeName(v string) bool {
	return textLike(v) && (codeNameRE.MatchString(v) || dottedIdent.MatchString(v) || camelIdentifier(v))
}

// cookieAttributes are the parts of a cookie that say where it holds.
var cookieAttributes = words("path domain expires max-age samesite secure httponly partitioned priority")

// matchCookie takes a cookie header's cookies as one value, unless each of
// them is a template.
func matchCookie(text string, m []int) (int, int, marker.Type, bool) {
	m = headerLine(text, m)
	s, e := bareValue(text, m[2], m[3], ",; \t")
	v := text[s:e]
	for _, c := range strings.Split(v, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(c), "=")
		if !ok {
			value = name
		}
		if value != "" && !cookieAttributes[strings.ToLower(name)] && !variable(value, strings.Replace(v, value, "", 1)) {
			return s, e, marker.Token, true
		}
	}
	return s, e, marker.Token, false
}

// trimSpace returns the span text[s:e] without the white space at its ends.
func trimSpace(text string, s, e int) (int, int) {
	v := strings.TrimLeft(text[s:e], " \t\r\n")
	if v == "" {
		return s, e
	}
	s = e - len(v)
	return s, s + len(strings.TrimRight(v, " \t\r\n"))
}
