package netutil

import (
	"net/netip"
	"testing"
)

func TestParseSockaddr(t *testing.T) {
	v4 := []byte{2, 0, 0x01, 0xbb, 198, 18, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0}
	if got, err := parseSockaddr(v4); err != nil || got != netip.MustParseAddrPort("198.18.0.7:443") {
		t.Fatalf("v4: %v %v", got, err)
	}
	v6 := make([]byte, 28)
	v6[0], v6[2], v6[3] = 10, 0x15, 0x38 // AF_INET6, port 5432
	copy(v6[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	if got, err := parseSockaddr(v6); err != nil || got != netip.MustParseAddrPort("[2001:db8::1]:5432") {
		t.Fatalf("v6: %v %v", got, err)
	}
	mapped := make([]byte, 28)
	mapped[0], mapped[3] = 10, 80
	copy(mapped[8:24], netip.MustParseAddr("::ffff:10.0.0.1").AsSlice())
	if got, _ := parseSockaddr(mapped); got != netip.MustParseAddrPort("10.0.0.1:80") {
		t.Fatalf("mapped: %v", got)
	}
	for _, bad := range [][]byte{nil, {2, 0, 0}, {10, 0, 0, 80, 0, 0, 0, 0, 1, 2}, {7, 0, 0, 80, 1, 2, 3, 4}} {
		if _, err := parseSockaddr(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
