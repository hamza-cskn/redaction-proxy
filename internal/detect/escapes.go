package detect

import (
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/store"
)

// A URL has its password in escapes, postgres://app:Zq7%2FkP2m@db, and .env has the same
// one as it is. The sandbox gets one marker for both, that of what a program reads there: a
// database that was opened with one is asked with the other, and a program that puts the
// URL together finds in it what it had, since no escape changes a marker. Two markers would
// also tell that the password needs escapes.
//
// So who puts a value back has to look where the marker stands. In the password of a URL it
// gets the escapes (Spellings), elsewhere none. InURL says which it is, and is asked in both
// directions: a URL that it doesn't know for one in the line that the sandbox gets keeps the
// marker of the text (apply), which is put back as it is anywhere.

// InURL returns how often a program takes the escapes off text[s:e] until it has the
// password of a URL: once in postgres://app:Zq7%2FkP2m@db, twice if that is in the query of
// another, ?next=https%3A%2F%2Fapp%3AZq7%252FkP2m%40host. It is 0 where no such password
// is. What stands in the place says nothing: it is the same for a marker.
func InURL(text string, s, e int) int {
	before, after := text[max(0, s-maxUserinfo):s], text[e:min(len(text), e+maxUserinfo)]
	before = before[strings.LastIndexAny(before, "\r\n")+1:]
	if !endsInUser(before) {
		return 0
	}
	if n := strings.IndexAny(after, "\r\n"); n >= 0 {
		after = after[:n]
	}
	before, after = strings.ReplaceAll(before, `\/`, "/"), strings.ReplaceAll(after, `\/`, "/") // as PHP writes JSON
	for times := 1; times <= maxDecodeDepth+1; times++ {
		if takesPassword(before, after) {
			return times
		}
		b, a := lenientUnescape(before), lenientUnescape(after)
		if b == before && a == after {
			break
		}
		before, after = b, a
	}
	return 0
}

// endsInUser reports whether before can end behind a URL's user: there is no slash between
// that and the two of the scheme, or it is an escape. In a file of thousands of values this
// is the answer for most.
func endsInUser(before string) bool {
	i := strings.LastIndexAny(before, "/%")
	return i >= 0 && (before[i] == '%' || strings.HasSuffix(strings.TrimRight(before[:i], " \t\\"), "/"))
}

// takesPassword reports whether what stands between before and after is the password of a
// URL, or a part of it.
func takesPassword(before, after string) bool {
	ms := urlSchemeRE.FindAllStringSubmatchIndex(before, -1)
	if len(ms) == 0 {
		return false
	}
	m := ms[len(ms)-1]
	s, e, ok := passwordSpan(before+"x"+after, m[0], m[1], before[m[4]:m[5]])
	return ok && s <= len(before) && len(before) < e
}

// unescaped returns v as a program reads it that takes its escapes off so many times. It
// reports false if v has none, or if what comes out is no text, or more than a line.
func unescaped(v string, times int) (string, bool) {
	read := v
	for range times {
		u, err := url.PathUnescape(read)
		if err != nil {
			break
		}
		read = u
	}
	return read, read != v && utf8.ValidString(read) && strings.IndexFunc(read, unicode.IsControl) < 0
}

// NeedsEscapes reports whether a program gives en escapes as the password of a URL.
func NeedsEscapes(en store.Entry) bool {
	v := en.AsRead()
	return secretType(en.Type) && inEscapes(v) != v
}

// inEscapes returns v with the escapes that the password of a URL gets from a program.
func inEscapes(v string) string { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }

// stands reports whether v can be the password of a URL as it is, without escapes.
func stands(v string) bool {
	const before, sep = "x", "://"
	s := len(before + sep + "u:")
	from, to, ok := passwordSpan(before+sep+"u:"+v+"@h", 0, len(before+sep), sep)
	return ok && from == s && to == s+len(v) && !strings.Contains(v, "%")
}

// Spellings returns how the value of en can stand where InURL says times, the best first:
// as en's own text, if it is one of a URL's (store.Entry.Reads), as the project's URLs have
// it, or with the escapes that a program gives it. All of them are read as the same. An
// address is no password, and stands there as it does anywhere.
func Spellings(st *store.Store, en store.Entry, times int) []string {
	if !secretType(en.Type) {
		return []string{en.Value}
	}
	value := en.AsRead()
	read, ok := st.Find(value)
	if !ok { // a text of an earlier version's, which only its rule tells of
		read = store.Entry{Value: value}
	}
	made := value
	if times > 1 {
		made = Spellings(st, read, times-1)[0]
	}
	made = inEscapes(made)
	var out []string
	add := func(v string) {
		if !slices.Contains(out, v) && readAs(v, value, times) {
			out = append(out, v)
		}
	}
	known := st.InURLs(read.ID)
	if en.Value != value {
		add(en.Value)
	}
	if slices.Contains(known, made) {
		add(made)
	}
	for _, v := range known {
		if v != value {
			add(v)
		}
	}
	escaped := len(out) > 0
	if slices.Contains(known, value) {
		add(value)
	}
	if !escaped {
		add(made)
	}
	return out
}

// readAs reports whether a program that takes the escapes off v so many times, each time
// from a URL that it can read, has value then.
func readAs(v, value string, times int) bool {
	if v == value && !strings.Contains(v, "%") {
		return stands(v)
	}
	u, err := url.PathUnescape(v)
	if err != nil {
		return false
	}
	if times > 1 {
		return readAs(u, value, times-1)
	}
	return u == value
}
