package detect

import (
	"strings"

	"redactproxy/internal/marker"
)

// The data source name of Go's MySQL driver:
//
//	user:password@net(address)/db?params
//
// It has no scheme. What tells one in a text is what stands behind the
// password: the address in its parentheses, or, for the server on this
// machine, "@/" and the database. As the driver reads it, the password
// goes from the first ":" to that "@", and is not percent-encoded.

var (
	// dsnNetRE matches what stands behind the password. A tcp or unix
	// address may be anything, a call in the source too. Another network is
	// a name the program gave its own dialer (cloudsql), and there may be
	// none: there the address must look like one, and the slash follow it.
	dsnNetRE = re("@(?:(tcp[46]?|unix)\\(|(?:[A-Za-z][A-Za-z0-9_+\\-]*)?\\([A-Za-z0-9_.:\\-\\[\\]%${}<>/ ]*\\)/|/(?:[A-Za-z_][A-Za-z_\\-]*[0-9]{0,4}|[$%{<][^\\s\"'`]*)(?:[?\\s\"'`),;&\\\\]|$))")
	// dsnTailRE matches all that follows the password in a value that is
	// one data source name.
	dsnTailRE = re("^@(?:[A-Za-z0-9_+\\-]*\\(.*\\))?/[^\\s\"'`)]*$")
	// dsnUserRE matches the user where a value starts. A setting's name may
	// stand before it (DSN=app:…).
	dsnUserRE = re("^[^\\s\"'`@/\\\\:]*:")
	// plainUserRE is a user as one is named, or the end of a template.
	plainUserRE = re(`^(?:[A-Za-z0-9_][A-Za-z0-9_.+\-]*|[$%]?[A-Za-z_][A-Za-z0-9_.]*|)[)}>]*$`)
	// regexpEndRE matches the end of a regular expression for an "@", as in
	// JavaScript (/^@/g), which reads as the short form.
	regexpEndRE = re(`^@/[dgimsuvy]{1,4}[),;.]`)
)

// maxDSNPart bounds how far before the "@" the user is looked for in a text
// with spaces or quotes, and how far behind it the address's end. An IAM token
// as the password is longer than a kilobyte.
const maxDSNPart = 4096

func dsnPasswords(text string) []Finding {
	var out []Finding
	for _, sp := range DSNPasswords(text) {
		out = append(out, Finding{Start: sp[0], End: sp[1], Type: marker.Password, Rule: "mysql-dsn", prio: 92})
	}
	return out
}

// DSNPasswords returns where the passwords of the data source names in
// text are. A default credential or a template is none.
func DSNPasswords(text string) [][2]int {
	if !strings.Contains(text, "@") {
		return nil
	}
	if s, e, ok := WholeDSN(text); ok { // a JSON string, a variable's value
		if s == e {
			return nil
		}
		return [][2]int{{s, e}}
	}
	var out [][2]int
	last := 0
	for _, m := range dsnNetRE.FindAllStringSubmatchIndex(text, -1) {
		at := m[0]
		if at < last {
			continue // in the address of the one before
		}
		end := dsnEnd(text, at)
		if start := dsnStart(text, last, at); start >= 0 {
			v := text[start:end]
			if pw := dsnPassword(v, at-start); pw != "" && (m[2] >= 0 || plainDSN(v, at-start, pw)) {
				out = append(out, [2]int{at - len(pw), at})
			}
		}
		last = end
	}
	return out
}

// WholeDSN reads v, a value that stands alone, as a data source name, and
// returns where its password is, an empty span when it has none
// (DSNPasswords). Nothing else is around it, so spaces and quotes are the
// password's.
func WholeDSN(v string) (s, e int, ok bool) {
	if strings.ContainsAny(v, "\r\n") || len(v) > maxDSNPart && !opaque(v) {
		return 0, 0, false
	}
	ms := dsnNetRE.FindAllStringIndex(v, 2)
	if len(ms) != 1 {
		return 0, 0, false
	}
	at := ms[0][0]
	user, pw, login := strings.Cut(v[:at], ":")
	if !plainUserRE.MatchString(user) || strings.HasPrefix(pw, "//") || !dsnTailRE.MatchString(v[at:]) || !login && !defaultName(user) {
		return 0, 0, false // without a password, only behind what reads as a user
	}
	return at - len(dsnPassword(v, at)), at, true
}

// dsnPassword returns the password of the data source name v, which ends
// at at, or "" when that holds no secret.
func dsnPassword(v string, at int) string {
	user, pw, _ := strings.Cut(v[:at], ":")
	user = user[strings.LastIndexAny(user, "=,;([{<>|&?")+1:]
	if strings.Contains(v[:at], "://") || defaultPassword(user, pw) || variable(pw, v[:at-len(pw)]+v[at:]) {
		return ""
	}
	return pw
}

// plainDSN reports whether v, with no network that says what it is, is a
// data source name and no code: a file pattern (src/@(core)/x), a path's
// alias (src/@/x) and a regular expression have a "@" like it.
func plainDSN(v string, at int, pw string) bool {
	user := v[:at-len(pw)-1]
	user = user[strings.LastIndexAny(user, "=,;([{<>|&?")+1:]
	return user != "" && plainUserRE.MatchString(user) && !regexpEndRE.MatchString(v[at:]) &&
		(!strings.HasSuffix(pw, "/") || strings.ContainsAny(v[at:], ".:"))
}

// dsnStart returns where the user in front of the password that ends at at
// begins, not before from, or -1. The login is one value: it goes back to
// a space or a quote, or, when it holds one, to the quote that opens it.
func dsnStart(text string, from, at int) int {
	start := -1
	bare := true             // no space and no quote from i to at
	closed := map[byte]int{} // by quote: the fewest backslashes in front of one from i to at, plus one
	for i := at; i >= from && (bare || at-i <= maxDSNPart); i-- {
		c := byte('\n')
		if i > from {
			c = text[i-1]
		}
		space, quote := strings.IndexByte(" \t\r\n", c) >= 0, strings.IndexByte("\"'`", c) >= 0
		if !space && !quote {
			continue
		}
		n := 1
		for quote && i-1-n >= 0 && text[i-1-n] == '\\' {
			n++
		}
		if m := dsnUserRE.FindString(text[i:at]); m != "" {
			opens := quote && (closed[c] == 0 || n < closed[c]) && m != ":" && strings.IndexByte(" \t", byteAt(text, i+len(m))) < 0
			if (bare || opens) && !strings.HasPrefix(text[i+len(m):], "//") {
				start = i
			}
		}
		if c == '\n' || c == '\r' {
			break
		}
		bare = false
		if quote && (closed[c] == 0 || n < closed[c]) {
			closed[c] = n
		}
	}
	return start
}

// dsnEnd returns where the address and the database behind the "@" at at
// end: at a space or a quote, or what parts one from the next in a list.
func dsnEnd(text string, at int) int {
	rest := text[at:min(len(text), at+maxDSNPart)]
	if i := strings.IndexAny(rest, "\r\n"); i >= 0 {
		rest = rest[:i]
	}
	n := 0
	if i := strings.Index(rest, ")/"); i >= 0 && rest[1] != '/' {
		n = i
	}
	if i := strings.IndexAny(rest[n:], " \t\"'`,;|"); i >= 0 {
		return at + n + i
	}
	return at + len(rest)
}
