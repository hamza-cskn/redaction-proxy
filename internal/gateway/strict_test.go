package gateway

import (
	"net/netip"
	"testing"
)

func v4(a, b, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b, c, d}) }

// The gateway never dials loopback, link-local (the cloud metadata
// endpoint) or unspecified addresses in strict mode (§4.1).
func TestNeverDialed(t *testing.T) {
	for _, a := range []netip.Addr{v4(127, 0, 0, 1), v4(169, 254, 169, 254), v4(0, 0, 0, 0), v4(224, 0, 0, 1),
		netip.IPv6Loopback(), netip.MustParseAddr("fe80::1"), netip.AddrFrom16(v4(169, 254, 169, 254).As16())} {
		if !never(a) {
			t.Errorf("%s may be dialed", a)
		}
	}
	for _, a := range []netip.Addr{v4(10, 0, 0, 5), v4(1, 1, 1, 1), netip.MustParseAddr("2606:4700::1111")} {
		if never(a) {
			t.Errorf("%s may not be dialed", a)
		}
	}
}

func TestNeverExtra(t *testing.T) {
	own := []netip.Addr{v4(172, 20, 0, 1)}
	g := New(Config{Strict: true, Never: func() []netip.Addr { return own }})
	if !g.never(v4(172, 20, 0, 1)) || g.never(v4(172, 20, 0, 9)) {
		t.Fatal("the extra never-dial list is wrong")
	}
	own = append(own, v4(172, 20, 0, 9)) // a network that joins later
	if !g.never(v4(172, 20, 0, 9)) {
		t.Fatal("an address the proxy got after its start may be dialed")
	}
}
