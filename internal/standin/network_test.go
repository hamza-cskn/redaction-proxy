package standin

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// realNetworks are networks of real projects, each of them from a list that
// code reads while it starts or is built.
var realNetworks = []string{
	// pglombardo/PasswordPusher, lib/password_pusher/trusted_proxies.rb, and
	// paperless-ngx, src/paperless/network.py
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "64:ff9b::/96",
	// plausible/analytics, priv/ip/iana-ipv4-special-registry.csv and its
	// twin for IPv6
	"198.18.0.0/15", "192.0.0.0/24", "192.0.0.0/29", "192.0.0.170/32", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001::/32", "2001:3::/32",
	"2001:1::1/128", "2001:10::/28", "2001:20::/28", "2002::/16", "3fff::/20", "5f00::/16",
	// graphile/starter, the ranges of a CDN; monicahq/monica
	"104.16.0.0/13", "172.64.0.0/13", "104.24.0.0/14", "162.158.0.0/15", "188.114.96.0/20", "2400:cb00::/32", "2a06:98c0::/29",
	// pgbouncer/pgbouncer, the ranges its test of pg_hba.conf goes through
	"128.0.0.0/9", "128.0.0.0/8", "128.0.0.0/7", "15.0.0.0/8", "16.0.0.0/8", "17.0.0.0/8", "18.0.0.0/8", "19.0.0.0/8",
	// lobsters, drogon: an odd length
	"2a03:2880:f000::/39", "2a03:2880:8000::/33",
}

// asNetwork fails the test unless a, the stand-in of the network value,
// is what a list of networks takes: Python's ip_network, Go's ParsePrefix
// and PostgreSQL's cidr refuse host bits, Ruby's IPAddr and a split at the
// slash refuse a marker.
func asNetwork(t *testing.T, value, a string) netip.Prefix {
	t.Helper()
	want := netip.MustParsePrefix(value)
	p, err := netip.ParsePrefix(a)
	if err != nil {
		t.Fatalf("%s: stand-in %q: %v", value, a, err)
	}
	if p.Masked() != p {
		t.Errorf("%s: stand-in %q has host bits", value, a)
	}
	if p.Bits() != want.Bits() || p.Addr().Is4() != want.Addr().Is4() {
		t.Errorf("%s: stand-in %q is of another size or family", value, a)
	}
	return p
}

// A network's stand-in is a network of the same size, whatever the size,
// found as its marker wherever it is written, also after a reload.
func TestNetworksStayNetworks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	st := open(t, path)
	ids, seen, text := map[string]string{}, map[string]string{}, ""
	for _, v := range realNetworks {
		id, a := register(t, st, v, marker.IP)
		asNetwork(t, v, a)
		if a == v || store.NonSecret(a) && a == IPv6.String() {
			t.Errorf("%s: stand-in %q is the network itself or one everybody writes", v, a)
		}
		if seen[a] != "" {
			t.Errorf("%s and %s share the stand-in %q", v, seen[a], a)
		}
		if again, _ := For(st, id, marker.IP, v, nil); again != a {
			t.Errorf("%s: stand-in %q, then %q", v, a, again)
		}
		ids[v], seen[a] = id, v
		text += fmt.Sprintf("%s,Private-Use\n  ip_network(\"%s\"),\n%%w[%s ::1]\nallow=%s;deny=0.0.0.0/0\n", a, a, a, a)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st = open(t, path)
	ms := FindAll(st, text)
	if len(ms) != 4*len(realNetworks) {
		t.Fatalf("%d stand-ins found, want each of %d four times", len(ms), len(realNetworks))
	}
	for i, m := range ms {
		if v := realNetworks[i/4]; m.ID != ids[v] || seen[text[m.Start:m.End]] != v {
			t.Errorf("%q is found as %s, want %s", text[m.Start:m.End], m.ID, v)
		}
	}
}

// A project has many networks of one size: each has its own stand-in.
// terraform-provider-aws has 48 of /16, netbox 74 of /24.
func TestManyNetworks(t *testing.T) {
	for _, c := range []struct {
		n    int
		name func(i int) string
	}{
		{12, func(i int) string { return fmt.Sprintf("%d.0.0.0/8", 11+i) }},
		{100, func(i int) string { return fmt.Sprintf("10.%d.0.0/16", i) }},
		{100, func(i int) string { return fmt.Sprintf("10.%d.0.0/17", i) }},
		{100, func(i int) string { return fmt.Sprintf("10.%d.16.0/20", i) }},
		{600, func(i int) string { return fmt.Sprintf("10.%d.%d.0/24", i/250, i%250) }},
		{100, func(i int) string { return fmt.Sprintf("2a%02x::/16", i) }},
		{600, func(i int) string { return fmt.Sprintf("2a01:%x::/32", i+1) }},
		{600, func(i int) string { return fmt.Sprintf("2a01:4f8:%x::/48", i+1) }},
	} {
		st := open(t, filepath.Join(t.TempDir(), "s"))
		seen := map[string]bool{}
		for i := range c.n {
			_, a := register(t, st, c.name(i), marker.IP)
			asNetwork(t, c.name(i), a)
			if seen[a] {
				t.Fatalf("%s: stand-in %q given twice", c.name(i), a)
			}
			seen[a] = true
		}
	}
}

// What only looks like a network is none: an interface's address with the
// size of its network keeps its host bits, and its stand-in can be
// connected to.
func TestInterfaceAddressKeepsItsPrefix(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for _, v := range []string{"172.16.0.9/12", "10.0.0.5/24", "10.0.0.5/8", "192.168.1.1/32", "2a01:4f8::1/64"} {
		_, a := register(t, st, v, marker.IP)
		p, err := netip.ParsePrefix(a)
		if err != nil || p.Bits() != netip.MustParsePrefix(v).Bits() {
			t.Fatalf("%s: stand-in %q (%v)", v, a, err)
		}
		if !IPv4.Contains(p.Addr()) && !IPv6.Contains(p.Addr()) {
			t.Errorf("%s: stand-in %q is outside the addresses' ranges", v, a)
		}
	}
}

// A store from before has stand-ins with host bits for wide networks, and
// for an IPv6 /32 the documentation range, which projects write themselves
// (plausible's registry has it one line below 2001::/32): the network gets
// a new one. The old one with host bits is still found, for where the
// sandbox has it; the documentation range is nobody's stand-in.
func TestNetworksOfAnOldStore(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for _, c := range []struct {
		value, old string
		found      bool
	}{
		{"100.64.0.0/10", "198.19.238.183/10", true},
		{"2001::/23", "2001:db8:dfa:a6a7:7ec6:cd1c:55f8:8df9/23", true},
		{"2001::/32", "2001:db8::/32", false},
	} {
		id := markerID(t, st, c.value)
		if _, ok := st.SetAlias(id, c.old); !ok {
			t.Fatalf("%s: not recorded", c.old)
		}
		a, ok := For(st, id, marker.IP, c.value, nil)
		if !ok || a == c.old {
			t.Fatalf("%s: stand-in %q", c.value, a)
		}
		asNetwork(t, c.value, a)
		if again, _ := For(st, id, marker.IP, c.value, nil); again != a {
			t.Errorf("%s: stand-in %q, then %q", c.value, a, again)
		}
		var got []string
		for _, m := range FindAll(st, a+" "+c.old+" ") {
			got = append(got, m.ID)
		}
		want := []string{id}
		if c.found {
			want = append(want, id)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: found %q in %q, want %q", c.value, got, a+" "+c.old, want)
		}
	}
	// An address and a network whose stand-ins are right keep them.
	for value, old := range map[string]string{"10.1.2.3": "198.19.7.7", "10.1.2.3/8": "198.19.7.8/8", "10.4.0.0/16": "198.19.0.0/16", "10.4.8.0/24": "198.19.9.0/24"} {
		id := markerID(t, st, value)
		st.SetAlias(id, old)
		if a, _ := For(st, id, marker.IP, value, nil); a != old {
			t.Errorf("%s: stand-in %q became %q", value, old, a)
		}
	}
}

// A project writes networks of IPv6's documentation range on its own, and
// they stay as they are: a stand-in must not be one of the few large ones, or
// the project's example comes back as somebody's network.
func TestNoStandinLikeAnExample(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for bits := 33; bits <= 64; bits++ {
		p := netip.PrefixFrom(netip.MustParseAddr("2a01:4f8::"), bits)
		id, al := register(t, st, p.String(), marker.IP)
		got, err := netip.ParsePrefix(al)
		if err != nil || got != got.Masked() || got.Bits() != bits || IPv6.Contains(got.Addr()) != (bits >= 48) {
			t.Errorf("%s: %s", p, al)
		}
		if ms := FindAll(st, "allow "+al+";"); len(ms) != 1 || ms[0].ID != id {
			t.Errorf("%s: its stand-in %s isn't found: %v", p, al, ms)
		}
	}
}

// A network's stand-in is found as it was made, at the end of a longer dotted
// number too, as an address's is, and nowhere else.
func TestFindNetworks(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	id4, a4 := register(t, st, "10.4.0.0/16", marker.IP)
	id6, a6 := register(t, st, "2a01:4f8::/32", marker.IP)
	for text, want := range map[string]string{
		"allow " + a4 + ";":             id4,
		"x" + a4 + "y":                  id4,
		`"\n` + a4 + `\n"`:              id4,
		"net=" + a4 + "," + a6:          id4 + " " + id6,
		"[" + a6 + "]":                  id6,
		"http://" + a4 + "/x":           id4,
		"1." + a4:                       id4, // a longer dotted number
		"3.6.1." + a4 + ".5":            id4,
		"1" + a4:                        "",
		"3.1" + a4:                      "",
		a4 + "0":                        "", // another prefix length
		a6 + "0":                        "",
		"a" + a6:                        "",
		"1:" + a6:                       "",
		"250.250.0.0/16 4242::/32 0.0/": "",
	} {
		var got []string
		for _, m := range FindAll(st, text) {
			got = append(got, m.ID)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: found %q, want %q", text, got, want)
		}
	}
}

// What a stand-in of a network doesn't keep.
func TestNetworkGaps(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	id, a := register(t, st, "10.4.0.0/16", marker.IP)
	network := asNetwork(t, "10.4.0.0/16", a)
	_, host := register(t, st, "10.4.7.9", marker.IP)
	_, sub := register(t, st, "10.4.7.0/24", marker.IP)
	// A test that asks whether the address is in the network fails
	// (PasswordPusher's trusted_proxies_test.rb has such).
	testkit.Check(t, testkit.Wrong, network.Contains(netip.MustParseAddr(host)), "10.4.7.9 is in 10.4.0.0/16, %s is not in %s", host, a)
	testkit.Check(t, testkit.Wrong, network.Contains(asNetwork(t, "10.4.7.0/24", sub).Addr()), "10.4.7.0/24 is in 10.4.0.0/16, %s is not in %s", sub, a)
	// A program that writes the network without its size, or with a mask,
	// writes something the store doesn't know: it stays as it is.
	addr, _, _ := strings.Cut(a, "/")
	for _, text := range []string{addr, addr + "/255.255.0.0", addr + "/24"} {
		ms := FindAll(st, text)
		testkit.Check(t, testkit.Wrong, len(ms) == 1 && ms[0].ID == id, "%q, made from the stand-in %s, is found as %v", text, a, ms)
	}
}
