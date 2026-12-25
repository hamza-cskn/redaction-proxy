package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
)

// Validators and helpers for the rules. Each validator gets the whole text
// and the candidate span, so it can look at the context around it.

var fileExts = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true, "ico": true,
	"js": true, "ts": true, "css": true, "json": true, "md": true, "txt": true, "py": true,
	"go": true, "rs": true, "html": true, "xml": true, "yml": true, "yaml": true, "lock": true,
	"map": true, "pdf": true, "zip": true, "gz": true,
}

func emailOK(text string, s, e int) bool {
	v := strings.ToLower(text[s:e])
	at := strings.LastIndexByte(v, '@')
	local, domain := v[:at], v[at+1:]
	switch local {
	case "git", "noreply", "no-reply":
		return false // SSH remotes and role addresses, not people
	}
	if fileExts[domain[strings.LastIndexByte(domain, '.')+1:]] {
		return false // logo@2x.png
	}
	if standin.EmailForm(v) {
		return false // one the store doesn't know: see EmailForm
	}
	if i := fieldIn(text, s, s+at); i >= 0 && !mailboxRE.MatchString(text[max(0, i-maxUserinfo):i]) {
		return false // user%d@acme.com
	}
	// URL userinfo (scheme://user:pass@host) is not an email address; the
	// password and host rules handle it.
	ws := s
	for ws > 0 && strings.IndexByte(" \t\r\n\"'<>()[]{}", text[ws-1]) < 0 {
		ws--
	}
	if strings.Contains(text[ws:s], "://") || ws > 0 && strings.IndexByte("()[]{}", text[ws-1]) >= 0 && endsURLPassword(text, s+at) {
		return false
	}
	switch domain {
	case "example.com", "example.org", "example.net":
		return false
	case "li.org":
		return local != "ll" // gettext's, in the head of every new translation
	}
	for _, suf := range []string{".example", ".invalid", ".test", ".localhost"} {
		if strings.HasSuffix(domain, suf) {
			return false
		}
	}
	return true
}

// IsAddress reports whether v, the value of the setting key, is an email
// address. A password or a key may have the form of one: there the name
// says what it is.
func IsAddress(key, v string) bool {
	t, ok := keyType(EnglishName(key))
	return (!ok || t == marker.Token) && standin.IsEmail(v)
}

func phoneOK(text string, s, e int) bool {
	if s > 0 {
		c := text[s-1]
		if isAlnum(c) || strings.IndexByte("+_./", c) >= 0 {
			return false // x+12345678 is arithmetic, not a phone number
		}
	}
	if _, err := netip.ParseAddr(text[s+1 : e]); err == nil {
		return false // the plus is a patch's: +10.20.30.41 db1
	}
	n := len(digitsOnly(text[s:e]))
	return n >= 8 && n <= 15
}

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// inGUID reports whether text[s:e] lies in a GUID (8-4-4-4-12 hex digits):
// one made of digits alone reads as a card number in part.
func inGUID(text string, s, e int) bool {
	hexOrDash := func(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '-' }
	for s > 0 && hexOrDash(text[s-1]) {
		s--
	}
	for e < len(text) && hexOrDash(text[e]) {
		e++
	}
	return guidRE.MatchString(text[s:e])
}

// inFraction reports whether text[s:e] is the digits on one side of a
// decimal point: 0.442430344268235, 464269060800000.0.
func inFraction(text string, s, e int) bool {
	if digitsOnly(text[s:e]) != text[s:e] {
		return false
	}
	return s > 1 && text[s-1] == '.' && isDigit(text[s-2]) || e+1 < len(text) && text[e] == '.' && isDigit(text[e+1])
}

func cardOK(text string, s, e int) bool {
	if inGUID(text, s, e) || inFraction(text, s, e) {
		return false
	}
	d := digitsOnly(text[s:e])
	if len(d) < 13 || len(d) > 19 || allSame(d) || !luhn(d) {
		return false
	}
	p2, _ := strconv.Atoi(d[:2])
	p3, _ := strconv.Atoi(d[:3])
	p4, _ := strconv.Atoi(d[:4])
	switch {
	case d[0] == '4': // Visa
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
	case p2 == 34 || p2 == 37: // Amex
	case p4 == 6011 || p2 == 65 || (p3 >= 644 && p3 <= 649): // Discover
	case p4 >= 3528 && p4 <= 3589: // JCB
	case (p3 >= 300 && p3 <= 305) || p2 == 36 || p2 == 38 || p2 == 39: // Diners
	case p2 == 62: // UnionPay
	default:
		return false
	}
	return true
}

func luhn(d string) bool {
	sum, double := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

func ibanOK(text string, s, e int) bool {
	v := strings.ReplaceAll(text[s:e], " ", "")
	if len(v) < 15 || len(v) > 34 {
		return false
	}
	mod := 0
	for _, c := range v[4:] + v[:4] {
		switch {
		case c >= '0' && c <= '9':
			mod = (mod*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			mod = (mod*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return mod == 1
}

func ssnOK(text string, s, e int) bool {
	v := text[s:e]
	area, group, serial := v[0:3], v[4:6], v[7:11]
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}

var (
	versionCtxRE = regexp.MustCompile(`(?i)\bver(?:sion)?\b[\s:="']*$`)
	// versionOpRE is a comparison of versions: pip's ==, Bundler's ~>.
	versionOpRE = regexp.MustCompile(`(?:~>|>=|<=|==|~=|!=)[ \t]*$`)
	// gemDeclRE is a line of a Gemfile or a gemspec up to a version:
	// gem "rails", "8.1.4.1" and spec.add_dependency "rails", ">= 6.1".
	gemDeclRE = regexp.MustCompile(`^[ \t]*(?:gem|[A-Za-z_.]*add_(?:runtime_|development_)?dependency)[ \t(]+["'][A-Za-z0-9_.\-]+["'][ \t]*,[ \t]*(?:["'][^"'\n]*["'][ \t]*,[ \t]*)*["'](?:[~<>=!]{1,2}[ \t]*)?$`)
	// gemLockRE is a whole line of a Gemfile.lock: an indented gem's name
	// and its versions in brackets, in the checksums with a hash after
	// them. The name has no dot, so a host's doesn't read as one.
	gemLockRE = regexp.MustCompile(`^[ \t]+[A-Za-z][A-Za-z0-9_\-]* \((?:[~<>=!]{1,2} )?[0-9][0-9A-Za-z_.\-]*(?:, (?:[~<>=!]{1,2} )?[0-9][0-9A-Za-z_.\-]*)*\)(?: sha256=[0-9a-f]{64})?$`)
	// gemPathRE ends at the version of an installed gem's directory
	// (…/gems/railties-8.1.4.1/lib), gemFileRE starts after the version of
	// a gem's file (rails-8.1.4.1.gem), and gemNameRE ends at the version
	// in either.
	gemPathRE = regexp.MustCompile(`(?:^|/)gems/[A-Za-z][A-Za-z0-9_\-]*-$`)
	gemNameRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_\-]*-$`)
	gemFileRE = regexp.MustCompile(`^\.gem(?:spec)?(?:[^A-Za-z0-9_]|$)`)
	// bundlerLineRE is a line of Bundler's progress up to the version
	// (Installing rails 8.1.4.1), with the gem's name in group 1, and
	// bundlerRestRE what may follow the version. The agent reads these
	// lines, and an address found in them would be a known value in the
	// Gemfile from then on.
	bundlerLineRE = regexp.MustCompile(`^(?:Using|Fetching|Installing) ([A-Za-z][A-Za-z0-9_\-]{2,}) $`)
	bundlerRestRE = regexp.MustCompile(`^(?: \(was [^)\n]*\)| with native extensions)?$`)
	// railsRE is the product's name before its version, as its banner
	// and rails -v print it.
	railsRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.\-])Rails $`)
)

// matchIPv4 finds an IPv4 address with the legacy proxy's boundaries: not
// inside a longer dotted number, letters around it allowed. A CIDR suffix is
// part of the value. A version by its context is none (exemptions, design
// §10.2).
func matchIPv4(text string, m []int) (int, int, marker.Type, bool) {
	s, e := m[0], m[1]
	if a, err := netip.ParseAddr(text[s:e]); err != nil || !a.Is4() {
		return 0, 0, "", false
	}
	if s > 0 && (isDigit(text[s-1]) || (text[s-1] == '.' && s >= 2 && isDigit(text[s-2]))) {
		return 0, 0, "", false
	}
	if e < len(text) && (isDigit(text[e]) || (text[e] == '.' && e+1 < len(text) && isDigit(text[e+1]))) {
		return 0, 0, "", false
	}
	if e+1 < len(text) && text[e] == '/' {
		j := e + 1
		for j < len(text) && j < e+3 && isDigit(text[j]) {
			j++
		}
		// The start of another address is no prefix length: Java writes a
		// host without a name as 10.4.8.15/10.4.8.15:9092.
		if j > e+1 && !isDigit(byteAt(text, j)) && !(byteAt(text, j) == '.' && isDigit(byteAt(text, j+1))) {
			if n, _ := strconv.Atoi(text[e+1 : j]); n <= 32 {
				e = j
			}
		}
	}
	return s, e, marker.IP, true
}

// versionWindow is how far around a four-part number its line is read.
const versionWindow = 256

// versionContext reports whether the four-part number text[s:e] is a
// version by what stands around it. Rails' versions have four parts
// (8.1.4.1): as an address its Gemfile can't be resolved. Only a context
// that says "version" counts. A name alone before the number does not
// (server 10.0.0.1), nor do brackets around it (PING db (10.0.0.1)), nor
// "=" (IP = 10.0.0.1): there an address stays an address.
func versionContext(text string, s, e int) bool {
	if isVersion(text, s, e) {
		return true
	}
	before, after, start, _ := wholeLine(text, s, e)
	return otherNumber(before, text[s:e], after, start) || start && releaseHeading(text, s, e, before, after)
}

// isVersion is versionContext without the places that rather say that it is another
// number than an address (otherNumber, releaseHeading).
func isVersion(text string, s, e int) bool {
	if s > 0 && strings.IndexByte("vV^~", text[s-1]) >= 0 { // not @: user@10.0.0.1 is a host
		return true
	}
	if versionCtxRE.MatchString(text[max(0, s-16):s]) {
		return true
	}
	before, after, start, end := wholeLine(text, s, e)
	switch {
	case versionOpRE.MatchString(before), gemPathRE.MatchString(before):
		return true
	case gemNameRE.MatchString(before) && gemFileRE.MatchString(after):
		return true
	case start && gemDeclRE.MatchString(before):
		return true
	case addressShaped(text[s:e]):
		// From here on only the line's shape says "version".
		return false
	case railsRE.MatchString(before):
		return true
	case !start || !end:
		return false
	}
	if gemLockRE.MatchString(before + text[s:e] + after) {
		return true
	}
	m := bundlerLineRE.FindStringSubmatch(before)
	return m != nil && !notGems[m[1]] && bundlerRestRE.MatchString(after)
}

// wholeLine returns the line of text up to s, and from e on, and whether they are
// whole. A line cut by the window has no start or no end, and is no line of a lockfile.
func wholeLine(text string, s, e int) (before, after string, start, end bool) {
	before, start = text[max(0, s-versionWindow):s], s <= versionWindow
	if i := strings.LastIndexByte(before, '\n'); i >= 0 {
		before, start = before[i+1:], true
	}
	after, end = text[e:min(len(text), e+versionWindow)], len(text)-e <= versionWindow
	if i := strings.IndexByte(after, '\n'); i >= 0 {
		after, end = after[:i], true
	}
	return before, strings.TrimSuffix(after, "\r"), start, end
}

// addressShaped reports whether the four-part number v is written as
// addresses are and versions are not: with a part of three digits
// (192.168.1.10, 10.0.0.100), or with more than six digits in all
// (10.20.30.40). Of the 29 four-part gem versions and the 163 addresses in
// the measured projects, none of the versions is and 136 of the addresses
// are; the longest versions have six digits (10.4.21.0). It decides only
// where the context is weak: 10.0.0.1 is shaped like 8.1.4.1.
func addressShaped(v string) bool {
	digits, part := 0, 0
	for i := 0; i < len(v); i++ {
		if v[i] == '.' {
			part = 0
			continue
		}
		digits++
		if part++; part == 3 {
			return true
		}
	}
	return digits > 6
}

// notGems are the words that stand where a gem's name does in a line
// that is none of Bundler's: Using proxy 10.0.0.1, Fetching from 10.0.0.1.
var notGems = words("from host proxy server address gateway node peer")

func notFollowedByDigit(text string, s, e int) bool { return e >= len(text) || !isDigit(text[e]) }

// tokenOK: a provider token may follow a separator (MY_npm_...) but not a
// letter or digit. As in the legacy proxy's paranoic mode, token-shaped
// file names (sk-test-production-deployment.yaml) are redacted too.
func tokenOK(text string, s, e int) bool { return s == 0 || !isAlnum(text[s-1]) }

func gitlabOK(text string, s, e int) bool { return tokenOK(text, s, e) && !gitlabWords(text[s:e]) }

// gitlabWords reports whether v has words behind the sign of GitLab's tokens:
// glpat-tooshort. A token has 20 characters or more there, and what is shorter and no
// words can be the start of one.
func gitlabWords(v string) bool {
	v, ok := strings.CutPrefix(v, "glpat-")
	return ok && len(v) < 20 && textLike(v)
}

// jwtOK accepts dotted base64url whose header decodes to a JSON object with
// a string "alg" (JWT and JWE). Signatures are not checked.
func jwtOK(text string, s, e int) bool {
	if s > 0 && (isAlnum(text[s-1]) || text[s-1] == '_' || text[s-1] == '-') {
		return false
	}
	tok := text[s:e]
	header := strings.TrimRight(tok[:strings.IndexByte(tok, '.')], "=")
	if header == "" {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return false
	}
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return false
	}
	var h map[string]any
	if json.Unmarshal(b, &h) != nil {
		return false
	}
	_, ok := h["alg"].(string)
	return ok
}

// colourNumbersRE matches the numbers of a colour that a terminal is told, for the
// letters, behind them or under them: 38:2::255:0:0. As an address it would be in
// a range that nobody has.
var colourNumbersRE = re(`^[345]8:2(?::(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})?){3,7}$`)

func ipv6OK(text string, s, e int) bool {
	if s > 0 && (isAlnum(text[s-1]) || strings.IndexByte("_:.", text[s-1]) >= 0) {
		return false // inside an identifier, like std::vector
	}
	if e < len(text) && (isAlnum(text[e]) || text[e] == '_' || text[e] == ':') {
		return false
	}
	addr := text[s:e]
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		addr = addr[:i]
	}
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is6() || colourNumbersRE.MatchString(addr) {
		return false
	}
	if addr == "::1" {
		return true
	}
	// In brackets after a URL authority or list ([::2]:27018), even a short
	// form is an address; a[1::2] is a Python slice.
	if s > 0 && text[s-1] == '[' && byteAt(text, e) == ']' && (s < 2 || !(isAlnum(text[s-2]) || strings.IndexByte("_])", text[s-2]) >= 0)) {
		return true
	}
	hasDigit := strings.ContainsAny(addr, "0123456789")
	switch colons := strings.Count(addr, ":"); {
	case colons == 7: // or the bytes of a key's id: 01:23:45:67:89:ab:cd:ef
		return hasDigit && allotted(a)
	case colons >= 3 && hasDigit:
		return true
	case colons == 2 && hasDigit && allotted(a):
		// Short forms like 1::2 are usually code (Python slices).
		for _, g := range strings.Split(addr, ":") {
			if len(g) >= 3 {
				return true
			}
		}
	}
	return false
}

// allotted reports whether a is in one of the blocks of IPv6 that somebody can have an
// address of (IANA's registry). Nobody has 10::abc, a range of lines with a sign too many.
func allotted(a netip.Addr) bool {
	b := a.As16()
	n := int(b[0])<<8 | int(b[1])
	return n == 0 || n == 0x64 || n == 0x100 || n >= 0x2000 && n < 0x4000 || n == 0x5f00 || n >= 0xfc00
}

// candidateRE is the name that a browser gives itself for a call (WebRTC), a new one for each
// page, so as not to tell its machine's address.
var candidateRE = re(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){2,3}(?:-[0-9a-f]{12})?\.local$`)

// pasetoRE is how a PASETO of the standard's versions begins, one with a key that both sides
// have: v4.local.<data>.
var pasetoRE = re(`^v[1-4]\.local$`)

func hostOK(text string, s, e int) bool {
	if s > 0 && text[s-1] == '.' {
		return false // a dotfile such as .env.local
	}
	if s > 0 && text[s-1] == '$' {
		return false // a variable's field: $env.local
	}
	switch strings.ToLower(text[s:e]) {
	case "cluster.local", "svc.cluster.local", "pod.cluster.local":
		return false // the domain every cluster has, no machine in it
	}
	if candidateRE.MatchString(text[s:e]) || pasetoRE.MatchString(text[s:e]) {
		return false
	}
	if s > 1 && text[s-1] == '/' && isAlnum(text[s-2]) && strings.HasPrefix(text[s:e], "vnd.") {
		return false // a type of file: application/vnd.dtg.local
	}
	if e < len(text) {
		c := text[e]
		if c == '-' || c == '_' {
			return false
		}
		if c == '.' && e+1 < len(text) && isAlnum(text[e+1]) {
			return false // a file name such as settings.local.py
		}
	}
	return true
}

func isPathLike(v string) bool {
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") {
		return true
	}
	return len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')
}

// entropy is the Shannon entropy of s in bits per byte.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n, h := float64(len(s)), 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// splitIdent splits an identifier into lowercase words at separators and
// camelCase boundaries: "dbPassword" → [db password], "APIKey" → [api key].
func splitIdent(s string) []string {
	var toks []string
	var cur []rune
	rs := []rune(s)
	flush := func() {
		if len(cur) > 0 {
			toks = append(toks, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range rs {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			p := rs[i-1]
			if unicode.IsLower(p) || unicode.IsDigit(p) ||
				(unicode.IsUpper(p) && i+1 < len(rs) && unicode.IsLower(rs[i+1])) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return toks
}

func hasSuffixAny(s string, sufs ...string) bool {
	for _, x := range sufs {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// allSame reports whether s is one character repeated, or empty.
func allSame(s string) bool {
	_, n := utf8.DecodeRuneInString(s)
	return strings.Count(s, s[:n])*n == len(s)
}

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
