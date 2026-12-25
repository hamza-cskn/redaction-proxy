package standin

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func open(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(path, []byte(strings.Repeat("k", 32)), "c1")
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// register registers value and returns its marker ID and its stand-in.
func register(t *testing.T, st *store.Store, value string, typ marker.Type) (string, string) {
	t.Helper()
	mk, err := st.Register(value, typ, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	id := marker.FindAll(mk)[0].ID
	a, ok := For(st, id, typ, value, func(p string) (string, bool) {
		return strings.ReplaceAll(p, "alice@corp.example", "__redacted_email_0123456789abcdef0123456789abcdef__"), true
	})
	if !ok {
		t.Fatalf("no stand-in for a %s", typ)
	}
	return id, a
}

// An address's stand-in is an address of its family in the range kept for
// stand-ins, and a prefix length or a zone stays.
func TestAddressParses(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for _, v := range []string{"10.1.2.3", "172.16.0.9/12", "10.4.0.0/16", "10.4.8.0/24", "fd00::17", "fe80::1%eth0", "fd00:1:2::/48"} {
		_, a := register(t, st, v, marker.IP)
		addr, suffix := a, ""
		if i := strings.IndexAny(a, "%/"); i >= 0 {
			addr, suffix = a[:i], a[i:]
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			t.Fatalf("%s: stand-in %q is no address", v, a)
		}
		real := netip.MustParseAddr(strings.FieldsFunc(v, func(r rune) bool { return r == '%' || r == '/' })[0])
		got := netip.MustParseAddr(addr)
		if got.Is4() != real.Is4() || !IPv4.Contains(got) && !IPv6.Contains(got) && !wide4.Contains(got) {
			t.Errorf("%s: stand-in %q is outside the stand-in ranges or of the other family", v, a)
		}
		if want := v[len(real.String()):]; suffix != want {
			t.Errorf("%s: stand-in %q keeps %q, want %q", v, a, suffix, want)
		}
		if i := strings.IndexByte(a, '/'); i >= 0 {
			if _, _, err := net.ParseCIDR(a[:strings.IndexAny(a, "%/")] + a[i:]); err != nil {
				t.Errorf("%s: stand-in %q: %v", v, a, err)
			}
		}
	}
	// A network stays one: its host bits are zero.
	for _, v := range []string{"10.4.0.0/16", "10.4.8.0/24", "fd00:1:2::/48"} {
		a, _ := st.Alias(markerID(t, st, v))
		if p := netip.MustParsePrefix(a); p.Masked() != p {
			t.Errorf("%s: stand-in %q is no network", v, a)
		}
	}
}

// Every address's stand-in is found again, with what may stand behind it: one
// of an IPv6 network ends in "::", as link-local fe80::/64 does in ipv6.ts of
// faker-js/faker.
func TestAddressIsFoundAgain(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for _, v := range []string{"10.1.2.3", "10.4.8.0/24", "10.4.0.0/16", "2a01:4f8:9::5", "fe80::/64", "fd00:1:2::/48", "2a01:4f8::/32", "2a01:4f9::/32", "fe80::/10",
		"2a01:4f8:9::", "fe80::1%eth0", "fe80::1%eth0/64"} {
		id, a := register(t, st, v, marker.IP)
		for _, after := range []string{"", " x", "`.", "'", ": unreachable", ":\n", "::", ")", "]:80", "."} {
			ms := FindAll(st, "to "+a+after)
			if len(ms) != 1 || ms[0].ID != id || ms[0].Start != 3 || ms[0].End != 3+len(a) {
				t.Errorf("%s: its stand-in is found as %+v in %q", v, ms, "to "+a+after)
			}
		}
		if ms := FindAll(st, a+":5 "+a+":beef"); strings.Contains(v, ":") && !strings.ContainsAny(v, "%/") && len(ms) != 0 {
			t.Errorf("%s: its stand-in is found as %+v in longer addresses", v, ms)
		}
	}
	// Behind a slash stands another one, not its prefix length.
	id, a := register(t, st, "10.1.2.3", marker.IP)
	id6, a6 := register(t, st, "2a01:4f8:9::5", marker.IP)
	for text, ids := range map[string][]string{
		a + "/" + a: {id, id}, a + "/" + a6: {id, id6}, a6 + "/" + a6: {id6, id6}, a6 + "/64/" + a: {id6, id}, "ip6:" + a6 + "/" + a6: {id6},
	} {
		var found []string
		for _, m := range FindAll(st, text) {
			found = append(found, m.ID)
		}
		if !slices.Equal(found, ids) {
			t.Errorf("%q: found %q, want %q", text, found, ids)
		}
	}
	// In a longer number any four of its groups can be one, never a part of
	// a group. The last groups of a number that is none may begin one.
	id2, idn := markerID(t, st, "10.9.9.2"), markerID(t, st, "10.9.9.0/24")
	st.SetAlias(id2, "198.19.0.7")
	st.SetAlias(idn, "198.19.9.0/24")
	for text, ids := range map[string][]string{
		a + ".443 > 192.0.2.7.51234": {id}, "3.6.1.20.1.1." + a: {id}, "0." + a + ".0": {id}, a + "." + a: {id, id}, "3." + a + "/24.7": {id},
		"web1." + a + ".nip.io": {id}, "3." + a + "/" + a + ".5": {id, id}, "3.198.19.9.0/24": {idn}, "3.198.19.9.0": nil,
		"1" + a: nil, a + "1": nil, "3.1" + a + ".2": nil, "3." + a + "1.2": nil,
		"198.19.198.19.0.7": {id2}, "198.19.0.198.19.0.7": {id2}, "198.19.0.7.198.19.0.7": {id2, id2}, "198.198.19.0.7": {id2}, "198.19.198.19.198.19.0.8": nil,
	} {
		var found []string
		for _, m := range FindAll(st, text) {
			found = append(found, m.ID)
		}
		if !slices.Equal(found, ids) {
			t.Errorf("%q: found %q, want %q", text, found, ids)
		}
	}
}

func markerID(t *testing.T, st *store.Store, value string) string {
	t.Helper()
	mk, err := st.Register(value, marker.IP, store.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	return marker.FindAll(mk)[0].ID
}

// The pattern java.net.URI and the JDK's host name checks accept: labels of
// letters, digits and hyphens, the last one not starting with a digit.
var javaHost = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)*[a-zA-Z](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?$`)

func TestHostnameValidates(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	_, a := register(t, st, "db-1.prod.corp.internal", marker.Hostname)
	if !javaHost.MatchString(a) || len(a) > 253 || !strings.HasSuffix(a, HostSuffix) || strings.Count(a, ".") != strings.Count(HostSuffix, ".") {
		t.Fatalf("stand-in %q is not one label under %s that validates as a host name", a, HostSuffix)
	}
	if strings.Contains(a, "db-1") || strings.Contains(a, "corp") {
		t.Fatalf("stand-in %q shows the name", a)
	}
	if _, ok := For(st, "0123456789abcdef0123456789abcdef", marker.Hostname, "not a host/name", nil); ok {
		t.Error("a stand-in for a value that is no host name")
	}
}

// strictEmail is what the strictest of the validators read takes (zod,
// Symfony's Address, ajv, Django, Ruby's EMAIL_REGEXP): letters and digits
// before the "@", labels of letters, digits and hyphens after it, a last
// one of letters.
var strictEmail = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]*@(?:[a-z0-9](?:[a-z0-9\-]{0,28}[a-z0-9])?\.)+[a-z]{2,}$`)

// An address's stand-in is an address: it parses, its local part is a user
// name, no mail reaches its domain, and it shows nothing of the real one. A
// name a list of real top-level domains lacks (.example, .test) would fail
// validators that check the name against one.
func TestEmailValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	st := open(t, path)
	seen, want := map[string]string{}, map[string]string{}
	for _, v := range []string{"jane.doe@acme-tools.io", "13333726+jdoe@users.noreply.github.com", "src+webpush@acme-tools.io", "a@b.co",
		"info@acme-tools.co.uk", "alice%sales@acme-tools.io", strings.Repeat("first.last-", 27) + "x@acme-tools.io"} {
		_, a := register(t, st, v, marker.Email)
		if ad, err := mail.ParseAddress("Jane Doe <" + a + ">"); err != nil || ad.Address != a {
			t.Fatalf("%s: stand-in %q is no address (%v)", v, a, err)
		}
		local, domain, _ := strings.Cut(a, "@")
		if !strictEmail.MatchString(a) || strings.ToLower(a) != a || len(local) > 64 || len(a) > 40 {
			t.Errorf("%s: stand-in %q would not pass a strict check, changes in lower case, or is long", v, a)
		}
		if !strings.HasSuffix(domain, ".example.com") {
			t.Errorf("%s: stand-in %q is under a name mail may be delivered to, or one no list of top-level domains has", v, a)
		}
		if rl, rd, _ := strings.Cut(v, "@"); len(rl) > 1 && strings.Contains(a, rl) || strings.Contains(a, rd) {
			t.Errorf("%s: stand-in %q shows the address", v, a)
		}
		if seen[a] != "" {
			t.Errorf("%s and %s have the same stand-in %q", v, seen[a], a)
		}
		seen[a], want[v] = v, a
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st = open(t, path)
	for v, a := range want {
		if _, again := register(t, st, v, marker.Email); again != a {
			t.Errorf("%s: stand-in %q, after a reload %q", v, a, again)
		}
	}
	// An address in another encoding, which detection registers as a value
	// of its own, is no address, nor is any other value.
	for _, v := range []string{"6a616e654061636d652e696f", "amFuZUBhY21lLXRvb2xzLmlv", "jane at acme-tools.io", "jane@acme-tools.io, joe@acme-tools.io", "@", "jane@"} {
		mk, _ := st.Register(v, marker.Email, store.Origin{})
		if a, ok := For(st, marker.FindAll(mk)[0].ID, marker.Email, v, nil); ok {
			t.Errorf("a stand-in for %q: %q", v, a)
		}
	}
}

// In a secret file an address is found as a token, by how random it looks or
// by a name that says "auth". It is a token in all but its spelling: the
// stand-in is an address's. A token that only holds an "@" has none, nor has
// a password, whatever it looks like.
func TestTokenAddress(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for _, v := range []string{"noreply@acme-tools.io", "git@git.acme-tools.io", "admin@example.com", "Ops.Team+x@Acme-Tools.io", "ops.team%40acme-tools.io"} {
		id, a := register(t, st, v, marker.Token)
		if plain, _ := url.PathUnescape(a); !strictEmail.MatchString(plain) || strings.Contains(v, "@") != strings.Contains(a, "@") {
			t.Errorf("%s: stand-in %q is no address, or not spelled as the value is", v, a)
		}
		if ms := FindAll(st, a); len(ms) != 1 || ms[0].ID != id || ms[0].Type != marker.Token {
			t.Errorf("%s: %q is found as %+v, want the token", v, a, ms)
		}
	}
	for _, c := range []struct {
		v string
		t marker.Type
	}{
		{"x7Kq2v9TzR4m@Lw8", marker.Token},
		{"x7Kq2v9TzR4mLw8@example.com/42", marker.Token},
		{"jane@acme-tools.io,joe@acme-tools.io", marker.Token},
		{"Acme <noreply@acme-tools.io>", marker.Token},
		{"noreply@acme-tools.io:x7Kq2v9TzR4m", marker.Token},
		{"noreply@localhost", marker.Token},
		{"Winter2024@acme-tools.io", marker.Password},
		{"x7k2v9@acme-tools.io", marker.APIKey},
		{"mailer@acme-tools.io", marker.Declared},
	} {
		mk, _ := st.Register(c.v, c.t, store.Origin{})
		if a, ok := For(st, marker.FindAll(mk)[0].ID, c.t, c.v, nil); ok {
			t.Errorf("a stand-in for the %s %q: %q", c.t, c.v, a)
		}
	}
}

// Two spellings of an address are two values, whose stand-ins are related
// as they are: in lower case, or taken out of a URL, one is the other. So a
// program that compares addresses this way finds the same ones equal, and
// each stand-in is found as the value it was made for.
func TestEmailSpellings(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	lowID, low := register(t, st, "jane.doe+x@acme-tools.io", marker.Email)
	capID, capital := register(t, st, "Jane.Doe+x@Acme-Tools.io", marker.Email)
	urlID, inURL := register(t, st, "jane.doe%2Bx%40acme-tools.io", marker.Email)
	allID, all := register(t, st, "JANE.DOE+X@ACME-TOOLS.IO", marker.Email)
	soloID, solo := register(t, st, "Joe@Acme-Tools.io", marker.Email)
	if capital == low || strings.ToLower(capital) != low {
		t.Errorf("stand-ins %q and %q: want the second to be the first in lower case", capital, low)
	}
	if inURL != url.QueryEscape(low) {
		t.Errorf("stand-in %q in a URL, want %q as a URL carries it", inURL, low)
	}
	if all == low || all == capital || !strictEmail.MatchString(all) {
		t.Errorf("stand-in %q of a third spelling", all)
	}
	for _, c := range []struct{ name, text, id string }{
		{"as made", low, lowID},
		{"as made, capital", capital, capID},
		{"as made, in a URL", inURL, urlID},
		{"as made, third spelling", all, allID},
		{"a program's lower case", strings.ToLower(solo), soloID},
		{"a program's upper case", strings.ToUpper(solo), soloID},
		{"a program's URL encoding", url.QueryEscape(solo), soloID},
		{"both", url.QueryEscape(strings.ToLower(solo)), soloID},
	} {
		if ms := FindAll(st, c.text); len(ms) != 1 || ms[0].ID != c.id || ms[0].Type != marker.Email || ms[0].Start != 0 || ms[0].End != len(c.text) {
			t.Errorf("%s: %q is found as %+v, want %s", c.name, c.text, ms, c.id)
		}
	}
}

// Where a program wrote an address's stand-in into a URL, the address goes
// back the way the URL carries it: its "@" would end the user's part.
func TestSpelled(t *testing.T) {
	for _, c := range []struct{ found, value, want string }{
		{"e0123456789ab@" + EmailDomain, "jane+x@acme-tools.io", "jane+x@acme-tools.io"},
		{"e0123456789ab%40" + EmailDomain, "jane+x@acme-tools.io", "jane%2Bx%40acme-tools.io"},
		{"e0123456789ab%40" + EmailDomain, "jane%2Bx%40acme-tools.io", "jane%2Bx%40acme-tools.io"},
		{"__redacted_email_0123456789abcdef0123456789abcdef__", "jane+x@acme-tools.io", "jane+x@acme-tools.io"},
		{"h0123456789abcdef" + HostSuffix, "db.corp.internal", "db.corp.internal"},
	} {
		if got := Spelled(c.found, c.value); got != c.want {
			t.Errorf("Spelled(%q, %q) = %q, want %q", c.found, c.value, got, c.want)
		}
	}
}

// The beginning of an address's stand-in is told from a word: a stream
// holds it back until the rest comes.
func TestEmailPrefix(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for _, v := range []string{"jane@acme-tools.io", "Jane@acme-tools.io", "jane%40acme-tools.io"} {
		_, a := register(t, st, v, marker.Email)
		for i := 1; i < len(a); i++ {
			if !EmailPrefix(a[:i]) {
				t.Errorf("%q, the start of %q, is taken for no stand-in's", a[:i], a)
			}
		}
		for _, s := range []string{a, a + " ", "x" + a[:20], a[:9] + "g"} {
			if EmailPrefix(s) {
				t.Errorf("%q is taken for the start of a stand-in", s)
			}
		}
	}
	for _, s := range []string{"", "ear", "e-mail", "e@", "e0123@", "each", "e0123456789ab@re.example.com", "h01"} {
		if EmailPrefix(s) {
			t.Errorf("%q is taken for the start of a stand-in", s)
		}
	}
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// A JWT's stand-in decodes as a JWT: the header as it was, a JSON payload
// whose claims stay but for the values redacted in it, and a signature of
// the same length that is not the real one.
func TestJWTDecodes(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	sig := strings.Repeat("s", 43)
	real := b64(`{"alg":"HS256","typ":"JWT"}`) + "." + b64(`{"sub":"alice@corp.example","aud":"api","exp":1900000000}`) + "." + sig
	_, a := register(t, st, real, marker.JWT)
	parts := strings.Split(a, ".")
	if len(parts) != 3 || parts[0] != strings.Split(real, ".")[0] {
		t.Fatalf("stand-in %q: want three parts and the real header", a)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("payload %q: %v", payload, err)
	}
	if claims["aud"] != "api" || claims["exp"] != float64(1900000000) || strings.Contains(string(payload), "alice") {
		t.Errorf("payload %q: want aud and exp kept and sub redacted", payload)
	}
	if got, err := base64.RawURLEncoding.DecodeString(parts[2]); err != nil || len(parts[2]) != len(sig) || parts[2] == sig {
		t.Errorf("signature %q (%d bytes, %v): want the real one's length, not the real one", parts[2], len(got), err)
	}
	// What is no signed JWT with a JSON payload keeps its marker.
	for _, v := range []string{"eyJhbGciOiJub25lIn0.e30.", b64(`{"alg":"dir"}`) + ".a.b.c.d", b64(`{"alg":"HS256"}`) + ".bm90IGpzb24." + sig} {
		mk, _ := st.Register(v, marker.JWT, store.Origin{})
		if _, ok := For(st, marker.FindAll(mk)[0].ID, marker.JWT, v, func(p string) (string, bool) { return p, true }); ok {
			t.Errorf("a stand-in for %q", v)
		}
	}
}

// The payload of a JWT's stand-in hides what is known by now, not what was
// when the first one was made. The one before is found as the marker as well:
// the sandbox may have it anywhere.
func TestJWTFollowsWhatIsKnown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	st := open(t, path)
	real := b64(`{"alg":"HS256"}`) + "." + b64(`{"note":"the shop","exp":1900000000}`) + "." + strings.Repeat("s", 43)
	mk, _ := st.Register(real, marker.JWT, store.Origin{})
	id := marker.FindAll(mk)[0].ID
	show := func(hidden string) string {
		t.Helper()
		a, ok := For(st, id, marker.JWT, real, func(p string) (string, bool) { return strings.ReplaceAll(p, hidden, "***"), true })
		if !ok {
			t.Fatal("no stand-in")
		}
		return a
	}
	first := show("nothing of it")
	later := show("shop")
	if want := b64(`{"note":"the ***","exp":1900000000}`); strings.Split(first, ".")[1] != strings.Split(real, ".")[1] || strings.Split(later, ".")[1] != want {
		t.Fatalf("stand-ins %q and %q: want the payload %q in the second", first, later, want)
	}
	if again := show("shop"); again != later {
		t.Errorf("another stand-in, %q, although nothing changed", again)
	}
	// Without a payload that can be shown the last one stays.
	if a, ok := For(st, id, marker.JWT, real, func(string) (string, bool) { return "", false }); !ok || a != later {
		t.Errorf("stand-in %q, %v: want %q", a, ok, later)
	}
	for _, when := range []string{"", " after a reload"} {
		found := FindAll(st, first+" "+later)
		if len(found) != 2 || found[0].ID != id || found[1].ID != id {
			t.Errorf("found%s: %+v, want both", when, found)
		}
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		st = open(t, path)
	}
	if a := show("shop"); a != later {
		t.Errorf("stand-in %q after a reload, want %q", a, later)
	}
	if err := st.Exempt(id); err != nil {
		t.Fatal(err)
	}
	if found := FindAll(st, first+" "+later); len(found) > 0 {
		t.Errorf("found although it is no secret: %+v", found)
	}
}

// A stand-in is found as its marker wherever it is written, survives a
// reload, and a password has none.
func TestFindAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	st := open(t, path)
	ipID, ip := register(t, st, "10.1.2.3", marker.IP)
	netID, cidr := register(t, st, "10.9.0.0/24", marker.IP)
	v6ID, v6 := register(t, st, "fd00::17", marker.IP)
	hostID, host := register(t, st, "db.corp.internal", marker.Hostname)
	jwtID, jwt := register(t, st, b64(`{"alg":"HS256"}`)+"."+b64(`{"aud":"api"}`)+"."+strings.Repeat("s", 43), marker.JWT)
	mailID, address := register(t, st, "jane@acme-tools.io", marker.Email)
	mk, _ := st.Register("hunter2-Password", marker.Password, store.Origin{})
	pwID := marker.FindAll(mk)[0].ID
	if _, ok := For(st, pwID, marker.Password, "hunter2-Password", nil); ok {
		t.Fatal("a stand-in for a password")
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st = open(t, path)
	text := "server: https://" + ip + ":6443 allow " + cidr + " and [" + v6 + "]:53, " + ip + "/16 jdbc://" + strings.ToUpper(host) +
		"/x Bearer " + jwt + " " + mk + " 198.19.0.1 " + ip + "9 1" + ip + " h0000000000000000" + HostSuffix +
		" <mailto:" + address + "?subject=Hi> ssh " + address + ":/srv o'" + address + " " + strings.Replace(address, "@", "+tag@", 1) + " e000000000000@" + EmailDomain
	var got []string
	for _, m := range FindAll(st, text) {
		got = append(got, string(m.Type)+" "+m.ID+" "+text[m.Start:m.End])
	}
	want := []string{"ip " + ipID + " " + ip, "ip " + netID + " " + cidr, "ip " + v6ID + " " + v6, "ip " + ipID + " " + ip,
		"hostname " + hostID + " " + strings.ToUpper(host), "jwt " + jwtID + " " + jwt, "password " + pwID + " " + mk,
		"email " + mailID + " " + address, "email " + mailID + " " + address, "email " + mailID + " " + address}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("found:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The same value keeps its stand-in; two values never share one.
	if again, _ := For(st, ipID, marker.IP, "10.1.2.3", nil); again != ip {
		t.Errorf("stand-in changed: %q, then %q", ip, again)
	}
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		_, a := register(t, st, netip.AddrFrom4([4]byte{10, 7, byte(i >> 8), byte(i)}).String(), marker.IP)
		if seen[a] {
			t.Fatalf("stand-in %q given twice", a)
		}
		seen[a] = true
	}
}

// An IPv6 stand-in is found right behind another address, in what looks like its
// zone or its length. In the digits and colons of one it is none.
func TestFindAllBehindAnAddress(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	_, a := register(t, st, "fd00::17", marker.IP)
	_, b := register(t, st, "fd00::18", marker.IP)
	for text, want := range map[string]string{
		a + "/" + b:             a + " " + b,
		"2001:db8::1/" + a:      a,
		"2001:db8::1%en" + a:    a,
		"2001:db8::1%en/" + a:   a,
		"2001:db8::1/64 " + a:   a,
		":2001:db8::1/" + a:     a,
		":2001:db8:: " + a:      a,
		"2001:db8:/" + a:        a,
		"x" + a + "%eth0/64":    a,
		":" + a + ":" + b:       "",
		"f" + a:                 "",
		"2001:db8:" + a:         "",
		a + ":" + b:             "",
		"2001:db8:0:" + a + "/": "",
	} {
		var got []string
		for _, m := range FindAll(st, text) {
			got = append(got, text[m.Start:m.End])
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: found %q, want %q", text, s, want)
		}
	}
}

// A text of nothing but beginnings of stand-ins took the square of its length:
// a megabyte of it four hours, and everything the sandbox writes, asks for or
// is told is looked through.
func TestFindAllIsLinear(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	_, a4 := register(t, st, "10.1.2.3", marker.IP)
	_, a6 := register(t, st, "fd00::17", marker.IP)
	_, wide := register(t, st, "10.0.0.0/8", marker.IP)
	_, host := register(t, st, "db.corp.internal", marker.Hostname)
	_, mail := register(t, st, "jane@acme-tools.io", marker.Email)
	_, key := register(t, st, "base64:"+base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))), marker.APIKey)
	for _, unit := range []string{"2001:db8:", "2001:db8::1%a", "2001:db8::/", a6, a6 + ":", a6 + "/", a6 + " ", a4, a4 + ".", a4 + " ", "198.19.", "1.198.19.",
		wide, wide + "/", "252.", ".0/", "::/", host, host + ".", "h0123456789abcdef.", mail, mail + "@", "e0123456789ab@", "eyJ", "eyJa.", "eyJa.b.", "eyJa.b.c ", key, key[:20], "base64:", "__redacted_", "7", ":", "a"} {
		for _, front := range []string{"", ":"} {
			by := testkit.Growth(64<<10, testkit.MostGrowth, func(size int) func() {
				s := front + strings.Repeat(unit, size/len(unit))
				return func() { FindAll(st, s) }
			})
			if by >= testkit.MostGrowth {
				t.Errorf("%q and %q over and over: four times the text takes %.0f times as long", front, unit, by)
			}
		}
	}
}

// Laravel's application key ("base64:" and 32 or 16 bytes) has a stand-in a
// Laravel in the sandbox can encrypt with: "base64:" and as many other
// bytes, the same for the same value, found as the key's marker. A key of
// another shape keeps its marker.
func TestLaravelKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	st := open(t, path)
	var text string
	var want []string
	for i, n := range []int{32, 16, 32, 16} {
		raw := make([]byte, n)
		for j := range raw {
			raw[j] = byte(37*j + 11*i + 5)
		}
		real := "base64:" + base64.StdEncoding.EncodeToString(raw)
		id, a := register(t, st, real, marker.APIKey)
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(a, "base64:"))
		if !strings.HasPrefix(a, "base64:") || err != nil || len(b) != n || len(a) != len(real) {
			t.Fatalf("stand-in %q of a %d-byte key decodes to %d bytes (%v)", a, n, len(b), err)
		}
		if a == real || strings.Contains(a, real[7:19]) || strings.Contains(a, id) {
			t.Errorf("stand-in %q shows the key or its marker ID", a)
		}
		if strings.ContainsAny(a[7:], "+/") {
			t.Errorf("stand-in %q changes when it is escaped", a)
		}
		if again, _ := For(st, id, marker.APIKey, real, nil); again != a {
			t.Errorf("stand-in changed: %q, then %q", a, again)
		}
		text += "APP_KEY=" + a + "\n'key' => '" + a + "',\n"
		want = append(want, "apikey "+id+" "+a, "apikey "+id+" "+a)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st = open(t, path)
	// What isn't a stand-in of the store is not found: another key, a
	// stand-in cut short or in another case.
	_, a := register(t, st, "base64:"+base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x91\x07\xe3z", 8))), marker.APIKey)
	text += "base64:" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("q9", 16))) + " x" + a[:len(a)-1] + " " + strings.ToLower(a) + "\n"
	var got []string
	for _, m := range FindAll(st, text) {
		got = append(got, string(m.Type)+" "+m.ID+" "+text[m.Start:m.End])
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("found:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, v := range []string{"base64:c2hvcnQ=", "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 24)), base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"sk-" + strings.Repeat("aZ3", 12)} {
		mk, _ := st.Register(v, marker.APIKey, store.Origin{})
		if _, ok := For(st, marker.FindAll(mk)[0].ID, marker.APIKey, v, nil); ok {
			t.Errorf("a stand-in for %q", v)
		}
	}
}

// A stand-in that this program doesn't find in a text would be written over
// the user's value, so a store with one is refused. Those of today are found,
// and so are those a network had before.
func TestCheck(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for value, typ := range map[string]marker.Type{
		"10.1.2.3": marker.IP, "10.1.2.0/24": marker.IP, "11.0.0.0/8": marker.IP, "fe80::1%eth0": marker.IP, "2a02:8071::/29": marker.IP,
		"fd00:1::/64": marker.IP, "db.acme.internal": marker.Hostname, "ada@acme.example": marker.Email, "bob@acme.example": marker.Token,
		"base64:" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))):    marker.APIKey,
		b64(`{"alg":"HS256"}`) + "." + b64(`{"sub":"x"}`) + "." + strings.Repeat("s", 43): marker.JWT,
	} {
		register(t, st, value, typ)
	}
	before := func(value, alias string) {
		mk, _ := st.Register(value, marker.IP, store.Origin{Source: store.SourceFile})
		st.SetAlias(marker.FindAll(mk)[0].ID, alias)
	}
	before("10.7.0.0/16", "198.19.44.5/16")
	st.Register("a password", marker.Password, store.Origin{Source: store.SourceFile}) // it has none
	if err := Check(st); err != nil {
		t.Errorf("a store of today: %v", err)
	}
	for _, alias := range []string{"e0123456789ab@mail.redacted.example", "300.1.0.0/8", "198.19.1.2-or-so"} {
		st := open(t, filepath.Join(t.TempDir(), "s"))
		mk, _ := st.Register("ada@acme.example", marker.Email, store.Origin{Source: store.SourceFile})
		st.SetAlias(marker.FindAll(mk)[0].ID, alias)
		if err := Check(st); err == nil || !strings.Contains(err.Error(), "redactproxy reset") {
			t.Errorf("%s: %v", alias, err)
		}
	}
}
