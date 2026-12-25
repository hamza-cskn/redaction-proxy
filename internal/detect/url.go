package detect

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/marker"
)

// URL passwords, ported from the legacy proxy's url-credentials.mjs. Literal
// URL syntax is scanned, including spaced delimiters and unknown schemes.
// Anything in the password position of a parseable
// scheme://user:password@host is a password, whatever it looks like, except
// a whole template (template.go). Unparseable URL-like text is skipped.

var (
	// The scheme can be a variable's: f"{scheme}://app:pw@db", driver + "://app:pw@db".
	urlSchemeRE   = regexp.MustCompile("([A-Za-z][A-Za-z0-9+.\\-]*|[}\"'`])([ \t]*(?::+[ \t]*)?/(?:[ \t]*/)*)")
	bracketIPv6RE = regexp.MustCompile(`^\[([^\]\s@]+)\]`)
	spacePunctRE  = regexp.MustCompile(`^[ \t]+[;!—–]`)
	spaceSchemeRE = regexp.MustCompile(`^[ \t]+[A-Za-z][A-Za-z0-9+.\-]*[ \t]*:[ \t]*/`)
	hostLikeRE    = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)
	linkTargetRE  = regexp.MustCompile(`^\]\([A-Za-z][A-Za-z0-9+.\-]*://`)
	placeholderRE = regexp.MustCompile(`^<password>[ \t]*@`)
	printfPortRE  = regexp.MustCompile(`^%[0-9]*[ds]`)
	bracedVarRE   = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)
	templateRE    = regexp.MustCompile(`^(?:[$#]\{|[$\\]\(|%\(|\{)`)
)

// maxUserinfo is how much of an address is read around what is judged in it.
// A password in one has no longest length.
const maxUserinfo = 512

func isHSpace(c byte) bool { return c == ' ' || c == '\t' }

func isAuthorityEnd(c byte) bool { return strings.IndexByte("@/?#\r\n\"'<>", c) >= 0 }

// hostPart returns where in s, a URL behind its "://", its host and port end, and
// where the last "@" before that is, or -1.
func hostPart(s string) (at, end int) {
	end = nextIn(s, "/?#")
	return strings.LastIndexByte(s[:end], '@'), end
}

func skipHSpace(text string, i int) int {
	for i < len(text) && isHSpace(text[i]) {
		i++
	}
	return i
}

func spaceAt(text string, i int) bool {
	r, _ := utf8.DecodeRuneInString(text[i:])
	return unicode.IsSpace(r)
}

func skipSpace(text string, i int) int {
	for i < len(text) && isSpace(text[i]) {
		i++
	}
	return i
}

func byteAt(text string, i int) byte {
	if i < len(text) {
		return text[i]
	}
	return 0
}

type authority struct {
	start, colon int
	field, ipv6  string
	doubleSlash  bool
}

func readAuthority(text string, mEnd int, sep string) (authority, bool) {
	a := authority{start: mEnd, doubleSlash: strings.NewReplacer(" ", "", "\t", "").Replace(sep) == "://"}
	fieldStart := skipHSpace(text, mEnd)
	end := fieldStart
	if m := bracketIPv6RE.FindStringSubmatch(text[end:]); m != nil {
		if addr, err := netip.ParseAddr(m[1]); err == nil && addr.Is6() {
			a.ipv6 = m[0]
			end += len(m[0])
		}
	}
	for end < len(text) && text[end] != ':' && !isAuthorityEnd(text[end]) {
		if isHSpace(text[end]) {
			rest := text[end:]
			if spacePunctRE.MatchString(rest) || spaceSchemeRE.MatchString(rest) {
				break
			}
		}
		end++
	}
	if byteAt(text, end) != ':' {
		return a, false
	}
	a.field = strings.TrimSpace(text[fieldStart:end])
	a.colon = end
	return a, true
}

func hasAtBefore(text string, i int, delims string) bool {
	for ; i < len(text); i++ {
		if text[i] == '@' {
			return true
		}
		if strings.IndexByte(delims, text[i]) >= 0 {
			return false
		}
	}
	return false
}

// endsAfterNumericPort reports a host:port followed by prose, so the email
// in "http://localhost:8080 (contact dev@example.com)" isn't read as userinfo.
func endsAfterNumericPort(text string, mStart int, a authority, valueStart int) bool {
	if !a.doubleSlash {
		return false
	}
	hostLike := hostLikeRE.MatchString(a.field) || (a.ipv6 != "" && a.field == a.ipv6)
	n := 0
	for valueStart+n < len(text) && isDigit(text[valueStart+n]) {
		n++
	}
	if !hostLike || n == 0 {
		return false
	}
	if port, err := strconv.Atoi(text[valueStart : valueStart+n]); err != nil || n > 5 || port > 65535 {
		return false
	}
	after := valueStart + n
	if after < len(text) && isHSpace(text[after]) {
		return byteAt(text, skipHSpace(text, after)) != '@'
	}
	if strings.HasPrefix(text[after:], "—") || strings.HasPrefix(text[after:], "–") {
		return !hasAtBefore(text, after, " \t/?#\r\n\"'<>")
	}
	return mStart > 0 && text[mStart-1] == '[' && linkTargetRE.MatchString(text[after:])
}

// portTemplate returns the template expression (shell, Helm/Jinja,
// Makefile, Ruby, Swift, Python or printf) at the start of v, if any.
func portTemplate(v string) string {
	if m := printfPortRE.FindString(v); m != "" {
		return m
	}
	p := templateRE.FindString(v)
	if p == "" {
		return ""
	}
	var stack []byte
	var quote byte
	for i := len(p) - 1; i < len(v); i++ {
		c := v[i]
		if c == '@' || c == '\r' || c == '\n' {
			return ""
		}
		if quote != 0 {
			if c == '\\' {
				if n := byteAt(v, i+1); n == '@' || n == '\r' || n == '\n' {
					return ""
				}
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '{', '(', '[':
			if len(stack) >= 64 {
				return ""
			}
			stack = append(stack, c)
		case '}', ')', ']':
			open := map[byte]byte{'}': '{', ')': '(', ']': '['}[c]
			if len(stack) == 0 || stack[len(stack)-1] != open {
				return ""
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				if p == "%(" {
					if n := byteAt(v, i+1); n != 'd' && n != 's' {
						return ""
					}
					i++
				}
				return v[:i+1]
			}
		}
	}
	return ""
}

func readPortOrPassword(text string, start int) (end, next int) {
	end = start + len(portTemplate(text[start:]))
	for end < len(text) && !isHSpace(text[end]) && !isAuthorityEnd(text[end]) {
		end++
	}
	return end, skipHSpace(text, end)
}

func passwordSpan(text string, mStart, mEnd int, sep string) (int, int, bool) {
	a, ok := readAuthority(text, mEnd, sep)
	if !ok || strings.IndexFunc(a.field, unicode.IsSpace) >= 0 {
		return 0, 0, false
	}
	start := skipHSpace(text, a.colon+1)
	if placeholderRE.MatchString(text[start:]) || endsAfterNumericPort(text, mStart, a, start) {
		return 0, 0, false
	}
	end, next := readPortOrPassword(text, start)
	if byteAt(text, next) != '@' || start == end || !a.doubleSlash || longText(text[start:end]) || howItLooksRE.MatchString(text[start:end]) {
		return 0, 0, false
	}
	hostStart := skipHSpace(text, next+1)
	hostEnd := hostStart
	for hostEnd < len(text) && !spaceAt(text, hostEnd) && !isAuthorityEnd(text[hostEnd]) {
		hostEnd++
	}
	// Without a host the server is behind a socket (postgres://app:pw@/shop?host=/cloudsql/…),
	// or the host comes from elsewhere ("https://bot:pw@" + host).
	if after := byteAt(text, hostEnd); after == '@' || hostEnd == hostStart && (after == '<' || after == '>') {
		return 0, 0, false
	}
	return start, end, true
}

// endsURLPassword reports whether the "@" at i of text ends the password of a URL.
func endsURLPassword(text string, i int) bool {
	from := max(0, i-maxUserinfo)
	from += strings.LastIndexAny(text[from:i], " \t\r\n\"'<>") + 1
	if !strings.Contains(text[from:i], "://") {
		return false
	}
	ms := urlSchemeRE.FindAllStringSubmatchIndex(text[from:i], -1)
	if len(ms) == 0 {
		return false
	}
	m := ms[len(ms)-1]
	_, e, ok := passwordSpan(text, from+m[0], from+m[1], text[from+m[4]:from+m[5]])
	return ok && skipHSpace(text, e) == i
}

// loginAndHost reports whether f, a known address in a file, is the password of a URL and
// its host there. app:secret@db1.internal elsewhere made one of the two; in
// postgres://app:secret@db1.internal/shop each is found by itself, and with one marker for
// both the URL would be none. Not where the sandbox put the address, or can choose what
// stands around it: the host would be the end of somebody's.
func loginAndHost(text string, f Finding) bool {
	if f.of == nil || f.of.Declared || f.moved() || f.Type != marker.Email && f.Type != marker.Hostname {
		return false
	}
	at := strings.IndexByte(text[f.Start:f.End], '@')
	return at > 0 && endsURLPassword(text, f.Start+at)
}

const urlRule = "url-password"

func urlPasswords(text string) []Finding {
	if !strings.Contains(text, "/") || !strings.Contains(text, "@") {
		return nil
	}
	var out []Finding
	cursor := 0
	for _, m := range urlSchemeRE.FindAllStringSubmatchIndex(text, -1) {
		sep := text[m[4]:m[5]]
		if strings.NewReplacer(" ", "", "\t", "").Replace(sep) == "/" || m[1] < cursor {
			continue // an ordinary relative path
		}
		s, e, ok := passwordSpan(text, m[0], m[1], sep)
		if !ok {
			continue
		}
		if defaultPassword(userBefore(text, m[1], s), text[s:e]) || variable(text[s:e], text[m[1]:s]+addressRest(text[e:])) || blanked(text[s:e]) ||
			stopwords[strings.ToLower(text[s:e])] && hostPortRE.MatchString(text[e:]) {
			cursor = e
			continue
		}
		// A word before a host that no resolver may know is an example's.
		weak := wordOnly(text[s:e]) && nowhereRE.MatchString(text[e:])
		out = append(out, Finding{Start: s, End: e, Type: marker.Password, Rule: urlRule, prio: 92, weak: weak})
		cursor = e
	}
	return out
}

// otherForms returns where one of found, the passwords of the URLs in text, stands once more
// behind the word for one: in the query of a URL (?user=app&password=123), in quotes
// ("password": "secret"), in a line of a compose file. So short a value, or such a word, says
// nothing there by itself (plausibleValue). But a program makes the one form of the other,
// and where only one of them has the marker they are two passwords.
func otherForms(text string, found []Finding) []Finding {
	short := map[string]bool{}
	for _, f := range found {
		v := text[f.Start:f.End]
		if !strings.Contains(v, "%") && !plausibleValue("password", v, true, marker.Password) {
			short[v] = true
		}
	}
	if len(short) == 0 {
		return nil
	}
	var out []Finding
	for i, x := range otherFormREs {
		for _, m := range x.FindAllStringSubmatchIndex(text, -1) {
			s, e := max(m[4], m[6]), max(m[5], m[7])
			name, v := text[m[2]:m[3]], text[s:e]
			if !short[v] || i > 0 && name == v { // password=password hands a variable on
				continue
			}
			if t, ok := keyType(name); ok && t == marker.Password {
				out = append(out, Finding{Start: s, End: e, Type: t, Rule: "url-password-again", prio: 60})
			}
		}
	}
	return out
}

// otherFormREs are a name and its value: in quotes, as code and JSON have it, and without,
// as a URL's query, a command and a line of YAML have it.
var otherFormREs = []*regexp.Regexp{
	re(`([A-Za-z][A-Za-z0-9_.\-]*)["']?\]?[ \t]*(?:=>|:=|={1,3}|:)[ \t]*(?:"([^"\\\n]+)"|'([^'\\\n]+)')`),
	re("([A-Za-z][A-Za-z0-9_.\\-]*)(?:=([^\\s\"'`&;#]+)|:[ \\t]+([^\\s\"'`&;#,]+)[ \\t\\r]*(?:#.*)?(?m:$))"),
}

// hostPortRE is what is said of an address, not one: user:password@host:port.
var hostPortRE = re(`(?i)^@host(?:name)?:port(?:[^A-Za-z0-9._\-]|$)`)

// nowhereRE is the rest of an address whose host's last part RFC 6761 keeps free
// of real ones, or whose host is the word for one: http://alice:port@host/path.
// Not .test and not example.com, which people use for their own.
var nowhereRE = re(`(?i)^[ \t]*@[ \t]*(?:(?:[A-Za-z0-9\-]+\.)*(?:example|invalid)|host(?:name)?)(?:[^A-Za-z0-9._\-]|\.?$)`)

// blanked reports whether a program or a writer took out the password v and
// left a sign for it: ***, …, REDACTED_PASSWORD.
func blanked(v string) bool {
	return allSame(v) && !isAlnum(v[0]) || saysRemoved(strings.ToLower(v))
}

// defaultPassword reports whether pw, given together with user, is no
// secret. A password that is its user's name (postgres:postgres) is a
// default credential: as a dictionary value it would be redacted in every
// file that names it. A whole ${NAME} names a variable and holds no value.
func defaultPassword(user, pw string) bool {
	return bracedVarRE.MatchString(pw) || defaultName(pw) && strings.EqualFold(user, pw)
}

// userBefore returns the user name between a URL's scheme separator and its
// password, if it has one.
func userBefore(text string, from, pwStart int) string {
	if pwStart-1 < from || pwStart-1 > len(text) {
		return ""
	}
	u := strings.TrimSpace(text[from : pwStart-1])
	return strings.TrimSpace(strings.TrimRight(u, ": \t"))
}
