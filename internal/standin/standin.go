// Package standin gives values that programs parse a second spelling: an
// address, a host name or a JWT a program in the sandbox can read where a
// marker would make it fail. A stand-in is an alias of the value's marker,
// kept in the store both ways, and found wherever markers are found
// (FindAll). Passwords, tokens and keys have none: they stay markers, but
// for a key a framework reads the length of (Laravel's application key).
package standin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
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
)

// HostSuffix ends the stand-in of a host name: one label under a name
// reserved for testing (RFC 6761), which no resolver treats specially.
const HostSuffix = ".redacted.test"

var hostRE = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*$`)

// For returns the stand-in of the value with marker ID id and type t,
// making and recording one the first time. A value of a type without
// stand-ins, or one that doesn't parse as its type, has none. payload
// redacts the JSON of a JWT's payload.
func For(st *store.Store, id string, t marker.Type, value string, payload func(string) (string, bool)) (string, bool) {
	if a, ok := st.Alias(id); ok {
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
	case marker.JWT:
		return jwt(st, id, value, payload)
	}
	return "", false
}

// address stands in for an address, keeping what follows it: a zone, a
// prefix length. A network (10.1.2.0/24) gets a network where the range
// has room for its prefix.
func address(st *store.Store, id, value string) (string, bool) {
	addr, suffix := value, ""
	if i := strings.IndexAny(value, "%/"); i >= 0 {
		addr, suffix = value[:i], value[i:]
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "", false
	}
	pool, bits := IPv6, -1
	if a.Is4() {
		pool = IPv4
	}
	if i := strings.LastIndexByte(suffix, '/'); i >= 0 {
		if n, err := strconv.Atoi(suffix[i+1:]); err == nil && n >= pool.Bits() {
			if p, err := a.Prefix(n); err == nil && p.Addr() == a {
				bits = n
			}
		}
	}
	for try := 0; try < 64; try++ {
		sum := sha256.Sum256([]byte("address stand-in " + strconv.Itoa(try) + " " + id))
		b := pool.Addr().AsSlice()
		copy(b[pool.Bits()/8:], sum[:])
		al, _ := netip.AddrFromSlice(b)
		if bits >= 0 {
			p, _ := al.Prefix(bits)
			al = p.Addr()
		} else if a.Is4() && (b[3] == 0 || b[3] == 255) {
			continue // reads as a network or a broadcast address
		}
		if got, ok := st.SetAlias(id, al.String()+suffix); ok {
			return got, true
		}
	}
	return "", false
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
	return st.SetAlias(id, parts[0]+"."+base64.RawURLEncoding.EncodeToString([]byte(red))+"."+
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
	ipv6RE = regexp.MustCompile(`2001:db8:[0-9a-f:]*[0-9a-f](?:%[0-9A-Za-z]+)?(?:/\d{1,3})?`)
	nameRE = regexp.MustCompile(`(?i)h[0-9a-f]{16}` + regexp.QuoteMeta(HostSuffix))
	jwtRE  = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
	keyRE  = regexp.MustCompile(`base64:(?:[A-Za-z0-9]{43}=|[A-Za-z0-9]{22}==)`)
)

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
	if strings.Contains(s, "198.19.") {
		for _, m := range ipv4RE.FindAllStringIndex(s, -1) {
			if digit(m[0]-1) || m[0] > 1 && s[m[0]-1] == '.' && digit(m[0]-2) {
				continue // inside a longer dotted number
			}
			end := m[1]
			if i := strings.IndexByte(s[m[0]:end], '/'); i >= 0 {
				if !digit(end) && add(m[0], end, s[m[0]:end]) {
					continue
				}
				end = m[0] + i // a prefix length written after an address's stand-in
			}
			if !digit(end) && !(end < len(s) && s[end] == '.' && digit(end+1)) {
				add(m[0], end, s[m[0]:end])
			}
		}
	}
	if strings.Contains(s, "2001:db8:") {
		for _, m := range ipv6RE.FindAllStringIndex(s, -1) {
			if m[0] > 0 && (s[m[0]-1] == ':' || strings.IndexByte("0123456789abcdefABCDEF", s[m[0]-1]) >= 0) {
				continue
			}
			// As written, then without a prefix length or a zone that
			// isn't the stand-in's own.
			for end := m[1]; end > m[0]; end = m[0] + strings.LastIndexAny(s[m[0]:end], "%/") {
				if add(m[0], end, s[m[0]:end]) {
					break
				}
			}
		}
	}
	if len(s) > len(HostSuffix) && strings.Contains(strings.ToLower(s), HostSuffix) {
		for _, m := range nameRE.FindAllStringIndex(s, -1) {
			add(m[0], m[1], strings.ToLower(s[m[0]:m[1]]))
		}
	}
	if strings.Contains(s, "eyJ") {
		for _, m := range jwtRE.FindAllStringIndex(s, -1) {
			add(m[0], m[1], s[m[0]:m[1]])
		}
	}
	if strings.Contains(s, "base64:") {
		for _, m := range keyRE.FindAllStringIndex(s, -1) {
			add(m[0], m[1], s[m[0]:m[1]])
		}
	}
	if len(out) == n {
		return out
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	kept := out[:0]
	for _, m := range out {
		if len(kept) == 0 || m.Start >= kept[len(kept)-1].End {
			kept = append(kept, m)
		}
	}
	return kept
}
