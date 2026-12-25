// Package standin gives values that programs parse a second spelling: an
// IP address, a host name, an e-mail address or a JWT a program in the
// sandbox can read where a marker would make it fail. A stand-in is an
// alias of the value's marker, kept in the store both ways, and found
// wherever markers are found (FindAll). Passwords and tokens have none: they
// stay markers, but for a token that is an e-mail address. A key has one that is
// as long (key.go).
package standin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

var (
	// IPv4 holds the stand-ins of IPv4 addresses: the upper half of the
	// benchmarking range (RFC 2544), whose lower half is the sinkhole's.
	IPv4 = netip.MustParsePrefix("198.19.0.0/16")
	// IPv6 holds the stand-ins of IPv6 addresses: the documentation range
	// (RFC 3849).
	IPv6 = netip.MustParsePrefix("2001:db8::/32")
	// wide4 and wide6 hold the stand-ins of networks the ranges above have
	// no room for: what IPv4 keeps for later (class E, RFC 1112) and a part
	// of IPv6 nobody has been given (RFC 4291). No host has an address
	// there, and to a program it is a network like any other.
	wide4 = netip.MustParsePrefix("240.0.0.0/4")
	wide6 = netip.MustParsePrefix("4000::/3")
)

// broadcast is in wide4, and so are the netmasks around it: a network that
// holds them reads as one of those.
var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// HostSuffix ends the stand-in of a host name: one label under a name
// reserved for testing (RFC 6761), which no resolver treats specially.
const HostSuffix = ".redacted.test"

// EmailDomain ends the stand-in of an e-mail address. No mail reaches a
// name under example.com, which is kept for documentation (RFC 2606), and
// programs that check the domain take it. Those kept for the same under a
// top-level domain of their own (.example, .invalid, .test) they refuse:
// joi and Apache Commons know the real ones, Python's email-validator and
// Laravel's email:dns the reserved ones.
const EmailDomain = "redacted.example.com"

// emailHex is how many hex digits the stand-in of an e-mail address has:
// few, since its local part goes into columns made for a user's name.
const emailHex = 12

var hostRE = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*$`)

// For returns the stand-in of the value with marker ID id and type t,
// making and recording one the first time. A value of a type without
// stand-ins, or one that doesn't parse as its type, has none. payload
// redacts the JSON of a JWT's payload: by what is known now, so a JWT gets
// another stand-in when a value in it has become known.
func For(st *store.Store, id string, t marker.Type, value string, payload func(string) (string, bool)) (string, bool) {
	a, ok := st.Alias(id)
	if ok && t != marker.JWT && !(t == marker.IP && outdated(value, a)) {
		return a, true
	}
	if laravelRE.MatchString(value) {
		return laravelKey(st, id, value)
	}
	switch t {
	case marker.IP:
		return address(st, id, value)
	case marker.Hostname:
		if !hostRE.MatchString(value) {
			return "", false
		}
		return st.SetAlias(id, "h"+id[:16]+HostSuffix)
	case marker.Email:
		return email(st, id, value)
	case marker.Token:
		// In a secret file an address is found as a token: it looks random
		// there, or its name says "auth". What reads the setting checks
		// that it is an address all the same.
		if IsEmail(value) {
			return email(st, id, value)
		}
	case marker.JWT:
		if now, made := jwt(st, id, value, payload); made {
			return now, true
		}
		return a, ok
	}
	return "", false
}

// address stands in for an address, keeping what follows it: a zone, a
// prefix length. A network (10.1.2.0/24) gets a network of the same size,
// since code that reads a list of networks stops at one with host bits
// (Python's ip_network, PostgreSQL's cidr): from the addresses' range where
// that has enough of the size, else from the wide one.
func address(st *store.Store, id, value string) (string, bool) {
	addr, suffix := value, ""
	if i := strings.IndexAny(value, "%/"); i >= 0 {
		addr, suffix = value[:i], value[i:]
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "", false
	}
	pools := []netip.Prefix{IPv6, wide6}
	if a.Is4() {
		pools = []netip.Prefix{IPv4, wide4}
	}
	bits, isNet := network(value)
	if !isNet {
		pools = pools[:1]
	}
	for _, pool := range pools {
		if isNet && (bits <= pool.Bits() || pool == IPv6 && bits < 48) {
			continue // projects write those of the documentation range on their own (2001:db8::/36)
		}
		for try := 0; try < 64; try++ {
			al := within(pool, sha256.Sum256([]byte("address stand-in "+strconv.Itoa(try)+" "+id)))
			if isNet {
				p, _ := al.Prefix(bits)
				if p.Contains(broadcast) {
					continue
				}
				al = p.Addr()
			} else if b := al.AsSlice(); a.Is4() && (b[3] == 0 || b[3] == 255) {
				continue // reads as a network or a broadcast address
			}
			if got, ok := st.Realias(id, al.String()+suffix); ok {
				return got, true
			}
		}
	}
	return "", false
}

// network returns the prefix length of v if v is a network: an address
// without host bits, maybe a zone, and a prefix length.
func network(v string) (int, bool) {
	addr, size, _ := strings.Cut(v, "/")
	addr, _, _ = strings.Cut(addr, "%")
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(size)
	if err != nil {
		return 0, false
	}
	p, err := a.Prefix(n)
	return n, err == nil && p.Addr() == a
}

// outdated reports whether al, the stand-in the store has for value, is from
// before networks got networks: one with host bits, or the documentation
// range itself, which projects write on their own.
func outdated(value, al string) bool {
	if _, ok := network(value); !ok {
		return false
	}
	_, ok := network(al)
	return !ok || al == IPv6.String()
}

// within returns the address of pool whose free bits are those of sum.
func within(pool netip.Prefix, sum [sha256.Size]byte) netip.Addr {
	b := pool.Addr().AsSlice()
	free := byte(0xff) >> (pool.Bits() % 8)
	for i, j := pool.Bits()/8, 0; i < len(b); i, j = i+1, j+1 {
		b[i] |= sum[j] & free
		free = 0xff
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// emailRE is one e-mail address, the whole value, as text or a URL has it.
var emailRE = regexp.MustCompile(`^[^\s@]+(@|%40)[^\s@]+$`)

// tokenEmailRE is what a token must be to read as an address: one may hold
// an "@" as well.
var tokenEmailRE = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+(?:@|%40)(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,24}$`)

// IsEmail reports whether v, a whole value found for other reasons than its
// form, is an e-mail address.
func IsEmail(v string) bool { return tokenEmailRE.MatchString(v) }

// email stands in for an e-mail address: "e", hex digits and EmailDomain.
// The digits come from the ID of the address in lower case and out of a
// URL's encoding. What the value has of the two its stand-in has as well, a
// capital "E" and "%40", so a program that brings two spellings of an
// address into one does it with their stand-ins too: no two of them have the
// same, but they differ in their capitals alone (spellings).
func email(st *store.Store, id, value string) (string, bool) {
	at := emailRE.FindStringSubmatch(value)
	if at == nil {
		return "", false // hex or base64 of an address, a value of its own
	}
	plain, err := url.PathUnescape(value)
	if err != nil {
		plain = value // the "%" is its own
	}
	for key := st.ID(strings.ToLower(plain)); len(key) >= emailHex; key = key[1:] {
		for _, name := range spellings("e"+key[:emailHex], plain) {
			if a, ok := st.SetAlias(id, name+at[1]+EmailDomain); ok {
				return a, true
			}
		}
	}
	return "", false
}

// spellings returns how name, "e" and hex digits, can be written for address:
// as it is if that has no capitals, else with a capital first and more behind
// it for the next spelling of the same address. All in capitals comes first for
// one that is.
func spellings(name, address string) []string {
	if strings.ToLower(address) == address {
		return []string{name}
	}
	names := []string{"E" + name[1:], strings.ToUpper(name)}
	if strings.ToUpper(address) == address {
		names[0], names[1] = names[1], names[0]
	}
	for i := 1; i < len(name); i++ {
		names = append(names, "E"+name[1:i]+strings.ToUpper(name[i:i+1])+name[i+1:])
	}
	return names
}

// Spelled returns value the way the text that held found, its marker or
// stand-in, has it. A program that put an address's stand-in into a URL
// encoded the "@"; a bare one would end the URL's user.
func Spelled(found, value string) string {
	if strings.Contains(found, "%40") && strings.Contains(value, "@") {
		return url.QueryEscape(value)
	}
	return spelledKey(found, value)
}

// madeRE is the form email gives a stand-in, with the tag a program may have
// added.
var madeRE = regexp.MustCompile(`(?i)^e[0-9a-f]{` + strconv.Itoa(emailHex) + `}(?:(?:\+|%2B)[^\s@]*)?(?:@|%40)` + regexp.QuoteMeta(EmailDomain) + `$`)

// EmailForm reports whether v, a whole address, has the form of a stand-in.
// The store need not know it: the user may have exempted its value since,
// or a program added a tag. It is nobody's address in any case.
func EmailForm(v string) bool { return madeRE.MatchString(v) }

// EmailPrefix reports whether t is the beginning of an e-mail address's
// stand-in and not all of it: a stream holds it back until it knows.
func EmailPrefix(t string) bool {
	for _, at := range []string{"@", "%40"} {
		whole := "e" + strings.Repeat("0", emailHex) + at + EmailDomain
		if t == "" || len(t) >= len(whole) {
			continue
		}
		if m := mailRE.FindStringIndex(t + whole[len(t):]); m != nil && m[0] == 0 && m[1] == len(whole) {
			return true
		}
	}
	return false
}

// jwt stands in for a signed JWT: its header as it is, its payload with
// the values in it redacted (the claims a program reads, exp or aud, stay),
// and a signature of the real one's length made from the marker ID.
func jwt(st *store.Store, id, value string, payload func(string) (string, bool)) (string, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || !strings.HasPrefix(value, "eyJ") || strings.HasSuffix(parts[0], "=") || payload == nil {
		return "", false
	}
	body, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || len(body) == 0 || body[0] != '{' || !json.Valid(body) {
		return "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil || len(sig) == 0 {
		return "", false
	}
	red, ok := payload(string(body))
	if !ok || !json.Valid([]byte(red)) {
		return "", false
	}
	var fake []byte
	for i := 0; len(fake) < len(sig); i++ {
		sum := sha256.Sum256([]byte("jwt stand-in " + strconv.Itoa(i) + " " + id))
		fake = append(fake, sum[:]...)
	}
	return st.Realias(id, parts[0]+"."+base64.RawURLEncoding.EncodeToString([]byte(red))+"."+
		base64.RawURLEncoding.EncodeToString(fake[:len(sig)]))
}

// laravelRE is Laravel's application key, the whole value: "base64:" and
// 32 or 16 bytes (AES-256, AES-128) in padded base64.
var laravelRE = regexp.MustCompile(`^base64:(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{22}==)$`)

// laravelKey stands in for Laravel's application key, under whatever type
// it was found: "base64:" and as many bytes as the real key has, made from
// the marker ID, so Laravel's encrypter takes it where a marker's length
// stops it. What the sandbox encrypts with it only the sandbox reads. The
// stand-in has no "+" or "/", which escaping (JSON's "\/", a URL's "%2B")
// would change into something FindAll doesn't know.
func laravelKey(st *store.Store, id, value string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(value[len("base64:"):])
	if err != nil {
		return "", false
	}
	n := len(raw)
	for try := 0; try < 256; try++ {
		sum := sha256.Sum256([]byte("laravel key stand-in " + strconv.Itoa(try) + " " + id))
		a := base64.StdEncoding.EncodeToString(sum[:n])
		if strings.ContainsAny(a, "+/") {
			continue
		}
		if got, ok := st.SetAlias(id, "base64:"+a); ok {
			return got, true
		}
	}
	return "", false
}

// Blank returns s with NUL bytes in place of each marker and stand-in, for a
// search for values in clear.
func Blank(st *store.Store, s string) string {
	b := []byte(s)
	for _, m := range FindAll(st, s) {
		clear(b[m.Start:m.End])
	}
	return string(b)
}

// Markers rewrites every stand-in in s as the marker it is a spelling of.
func Markers(st *store.Store, s string) string {
	var b strings.Builder
	last := 0
	for _, m := range FindAll(st, s) {
		b.WriteString(s[last:m.Start])
		b.WriteString(marker.Format(m.Type, m.ID))
		last = m.End
	}
	return b.String() + s[last:]
}

var (
	ipv4RE = regexp.MustCompile(`198\.19\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?`)
	ipv6RE = regexp.MustCompile(`2001:db8:[0-9a-f:]*(?:[0-9a-f](?:%[0-9A-Za-z]+)?(?:/\d{1,3})?|:(?:%[0-9A-Za-z]+)?/\d{1,3})`)
	nameRE = regexp.MustCompile(`(?i)h[0-9a-f]{16}` + regexp.QuoteMeta(HostSuffix))
	mailRE = regexp.MustCompile(`(?i)e[0-9a-f]{` + strconv.Itoa(emailHex) + `}(?:@|%40)` + regexp.QuoteMeta(EmailDomain))
	jwtRE  = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
	appRE  = regexp.MustCompile(`base64:(?:[A-Za-z0-9]{43}=|[A-Za-z0-9]{22}==)`)
)

// wideNetworks calls add for each text in s that is written like a stand-in
// from wide4 or wide6. A network that needed one is large enough to end in
// ".0/16" or "::/32", which little else does. Of a longer dotted number it is
// the last four groups.
func wideNetworks(s string, add func(start, end int, alias string) bool) {
	for _, c := range []struct{ tail, chars, first string }{
		{".0/", "0123456789.", "2"},
		{"::/", "0123456789abcdef:", "45"},
	} {
		for at := 0; ; {
			i := strings.Index(s[at:], c.tail)
			if i < 0 {
				break
			}
			at += i + len(c.tail)
			start, end := at-1, at
			for dots := 0; start > 0 && strings.IndexByte(c.chars, s[start-1]) >= 0; start-- {
				if s[start-1] == '.' {
					if dots++; dots == 4 {
						break
					}
				}
			}
			for end < len(s) && s[end] >= '0' && s[end] <= '9' {
				end++
			}
			if strings.IndexByte(c.first, s[start]) >= 0 {
				add(start, end, s[start:end])
			}
		}
	}
}

// FindAll returns every marker in s and every stand-in the store knows, in
// order. A stand-in is found as its marker: with the marker's type and ID,
// and the span it takes in s.
func FindAll(st *store.Store, s string) []marker.Match {
	out := marker.FindAll(s)
	n := len(out)
	add := func(start, end int, alias string) bool {
		id, ok := st.AliasID(alias)
		if !ok {
			return false
		}
		e, ok := st.Lookup(id)
		if ok {
			out = append(out, marker.Match{Start: start, End: end, Type: e.Type, ID: id})
		}
		return ok
	}
	digit := func(i int) bool { return i >= 0 && i < len(s) && s[i] >= '0' && s[i] <= '9' }
	// each calls f for what looks like an address's stand-in, and goes on
	// where f says.
	each := func(re *regexp.Regexp, f func(start, end int) int) {
		for at := 0; ; {
			m := re.FindStringIndex(s[at:])
			if m == nil {
				return
			}
			at = f(at+m[0], at+m[1])
		}
	}
	if strings.Contains(s, "198.19.") {
		// In a longer dotted number any four groups can be one: tcpdump
		// writes a port behind a dot (198.19.0.5.443), and an SNMP table's
		// index is numbers before an address.
		each(ipv4RE, func(start, end int) int {
			addr := start + strings.IndexByte(s[start:end]+"/", '/')
			switch {
			case digit(start - 1): // a part of a group: 1198.19.0.5
			case addr < end && !digit(end) && add(start, end, s[start:end]):
				return end
			case !digit(addr) && add(start, addr, s[start:addr]):
				return addr // a prefix length can follow it, or a slash and another one
			}
			return start + 1 // none, but its last groups may begin one
		})
	}
	if strings.Contains(s, "2001:db8:") {
		each(ipv6RE, func(start, end int) int {
			// What begins inside the same digits and colons is behind one of
			// them, and is none. So it goes on behind those: from every
			// beginning again to their end is the square of their length.
			next := start
			for next < len(s) && strings.IndexByte(":0123456789abcdef", s[next]) >= 0 {
				next++
			}
			if start > 0 && (s[start-1] == ':' || strings.IndexByte("0123456789abcdefABCDEF", s[start-1]) >= 0) {
				return next
			}
			// As written, then without a prefix length or a zone that
			// isn't the stand-in's own.
			for to := end; to > start; to = start + strings.LastIndexAny(s[start:to], "%/") {
				if s[start:to] != IPv6.String() && add(start, to, s[start:to]) {
					return to
				}
			}
			return next // a zone or a length can have the beginning of one: "::1/2001:db8:..."
		})
	}
	wideNetworks(s, add)
	if len(s) > len(HostSuffix) {
		lower := strings.ToLower(s)
		if strings.Contains(lower, HostSuffix) {
			for _, m := range nameRE.FindAllStringIndex(s, -1) {
				add(m[0], m[1], strings.ToLower(s[m[0]:m[1]]))
			}
		}
		if strings.Contains(lower, EmailDomain) {
			for _, m := range mailRE.FindAllStringIndex(s, -1) {
				// As it was made, then as a program may have changed it: into
				// one case, into a URL's encoding. The address may be known in
				// the other spelling too, which then has a stand-in of its own.
				name, rest := s[m[0]:m[0]+1+emailHex], strings.ToLower(s[m[0]+1+emailHex:m[1]])
				digits := strings.ToLower(name[1:])
				for _, at := range []string{"%40", "@"} {
					a := strings.Replace(rest, "%40", at, 1)
					if add(m[0], m[1], name+a) || add(m[0], m[1], name[:1]+digits+a) || add(m[0], m[1], "e"+digits+a) || add(m[0], m[1], "E"+digits+a) {
						break
					}
				}
			}
		}
	}
	for _, re := range []*regexp.Regexp{jwtRE, appRE} {
		for _, m := range re.FindAllStringIndex(s, -1) {
			add(m[0], m[1], s[m[0]:m[1]])
		}
	}
	eachKey(st, s, func(start, end int, alias string, whole bool) {
		if whole {
			add(start, end, alias)
		}
	})
	if len(out) == n {
		return out
	}
	slices.SortStableFunc(out, func(a, b marker.Match) int { return a.Start - b.Start })
	kept := out[:0]
	for _, m := range out {
		if len(kept) == 0 || m.Start >= kept[len(kept)-1].End {
			kept = append(kept, m)
		}
	}
	return kept
}
