package sinkhole

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/dns"
	"redactproxy/internal/marker"
)

// harness runs a sinkhole on UDP and TCP and resolves through Go's own DNS
// client, the way a program in the agent container would.
type harness struct {
	srv  *Server
	udp  string
	tcp  string
	logs *syncBuffer
}

// syncBuffer is a log sink the test can read while servers write to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func start(t *testing.T, cfg Config) *harness {
	t.Helper()
	logs := &syncBuffer{}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	srv := New(cfg)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeUDP(pc)
	go srv.ServeTCP(ln)
	t.Cleanup(func() { pc.Close(); ln.Close() })
	return &harness{srv: srv, udp: pc.LocalAddr().String(), tcp: ln.Addr().String(), logs: logs}
}

// resolver returns a Go resolver that talks only to the sinkhole, over
// UDP or over TCP.
func (h *harness) resolver(network string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		if network == "tcp" {
			return d.DialContext(ctx, "tcp", h.tcp)
		}
		return d.DialContext(ctx, "udp", h.udp)
	}}
}

func lookup(t *testing.T, r *net.Resolver, network, name string) ([]netip.Addr, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return r.LookupNetIP(ctx, network, name)
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

var pool = netip.MustParsePrefix("198.18.0.0/16") // the other half is the address stand-ins

func TestEveryNameGetsASyntheticAddress(t *testing.T) {
	h := start(t, Config{})
	r := h.resolver("udp")
	addrs, err := lookup(t, r, "ip", "example.com.")
	if err != nil || len(addrs) != 1 || !pool.Contains(addrs[0]) {
		t.Fatalf("got %v, %v; want one address in %s (no IPv6, D-74)", addrs, err, pool)
	}
	if tg, ok := h.srv.Lookup(addrs[0]); !ok || tg != (Target{Name: "example.com"}) {
		t.Fatalf("Lookup = %+v %v", tg, ok)
	}
	again, _ := lookup(t, r, "ip4", "Example.COM.")
	other, _ := lookup(t, r, "ip4", "other.org.")
	if len(again) != 1 || again[0] != addrs[0] {
		t.Fatalf("same name, different case: %v vs %v", again, addrs)
	}
	if len(other) != 1 || other[0] == addrs[0] {
		t.Fatalf("different names share an address: %v", other)
	}
	if _, err := lookup(t, r, "ip6", "example.com."); err == nil {
		t.Fatal("AAAA lookup returned addresses")
	}
}

func TestOverTCP(t *testing.T) {
	h := start(t, Config{})
	addrs, err := lookup(t, h.resolver("tcp"), "ip4", "example.com.")
	if err != nil || len(addrs) != 1 || !pool.Contains(addrs[0]) {
		t.Fatalf("got %v, %v", addrs, err)
	}
}

func TestMarkerNames(t *testing.T) {
	ipMarker := marker.Format(marker.IP, strings.Repeat("ab", 16))
	hostMarker := marker.Format(marker.Hostname, strings.Repeat("cd", 16))
	unknown := marker.Format(marker.IP, strings.Repeat("ef", 16))
	tokenMarker := marker.Format(marker.Token, strings.Repeat("12", 16))
	known := map[string]bool{ipMarker: true, hostMarker: true, tokenMarker: true}
	h := start(t, Config{MarkerKnown: func(m marker.Match) bool { return known[marker.Format(m.Type, m.ID)] }})
	r := h.resolver("udp")
	for _, mk := range []string{ipMarker, hostMarker} {
		addrs, err := lookup(t, r, "ip", mk+".")
		if err != nil || len(addrs) != 1 || !pool.Contains(addrs[0]) {
			t.Fatalf("%s: got %v, %v", mk, addrs, err)
		}
		if tg, _ := h.srv.Lookup(addrs[0]); tg != (Target{Name: mk, Marker: true}) {
			t.Fatalf("%s: Lookup = %+v", mk, tg)
		}
	}
	// Unregistered markers, and markers that aren't connection targets,
	// don't resolve.
	for _, mk := range []string{unknown, tokenMarker} {
		if _, err := lookup(t, r, "ip4", mk+"."); !notFound(err) {
			t.Fatalf("%s: want NXDOMAIN, got %v", mk, err)
		}
	}
}

// rawQuery builds a query packet independently of package dns.
func rawQuery(id, qtype, qclass uint16, flags uint16, name string) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = append(b, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, qclass)
}

func header(t *testing.T, resp []byte) (rcode, answers int) {
	t.Helper()
	if len(resp) < 12 {
		t.Fatalf("response %x too short", resp)
	}
	return int(resp[3] & 0xf), int(binary.BigEndian.Uint16(resp[6:]))
}

func TestOtherQueries(t *testing.T) {
	h := start(t, Config{})
	for _, c := range []struct {
		name          string
		pkt           []byte
		rcode, answer int
	}{
		{"TXT gets no data", rawQuery(1, 16, dns.ClassIN, 0, "x.example.com"), dns.RcodeSuccess, 0},
		{"MX gets no data", rawQuery(2, 15, dns.ClassIN, 0, "example.com"), dns.RcodeSuccess, 0},
		{"HTTPS gets no data", rawQuery(3, 65, dns.ClassIN, 0, "example.com"), dns.RcodeSuccess, 0},
		{"ANY gets the A record", rawQuery(4, dns.TypeANY, dns.ClassIN, 0, "example.com"), dns.RcodeSuccess, 1},
		{"CHAOS class is refused", rawQuery(5, dns.TypeA, 3, 0, "version.bind"), dns.RcodeRefused, 0},
		{"non-QUERY opcode", rawQuery(6, dns.TypeA, dns.ClassIN, 4<<11, "example.com"), dns.RcodeNotImp, 0},
		{"compression pointer is FORMERR", append(rawQuery(7, dns.TypeA, dns.ClassIN, 0, "a")[:12], 0xc0, 0x0c, 0, 1, 0, 1), dns.RcodeFormatError, 0},
	} {
		rc, an := header(t, h.srv.Answer(c.pkt))
		if rc != c.rcode || an != c.answer {
			t.Errorf("%s: rcode %d answers %d, want %d %d", c.name, rc, an, c.rcode, c.answer)
		}
	}
	// Garbage gets no answer at all, and the server keeps serving.
	for _, junk := range [][]byte{nil, {1, 2, 3}, rawQuery(8, dns.TypeA, dns.ClassIN, 1<<15, "a")} {
		if resp := h.srv.Answer(junk); resp != nil {
			t.Errorf("answered junk %x with %x", junk, resp)
		}
	}
	conn, _ := net.Dial("udp", h.udp)
	conn.Write([]byte{0xff})
	conn.Close()
	if _, err := lookup(t, h.resolver("udp"), "ip4", "still.alive."); err != nil {
		t.Fatalf("server stopped after junk: %v", err)
	}
}

// When every address is taken, the least recently used mapping is reused.
// Using an address (a connection, through Lookup) counts as use.
func TestSmallPoolEvictsLeastRecentlyUsed(t *testing.T) {
	h := start(t, Config{Pool: netip.MustParsePrefix("198.18.0.0/30")})
	r := h.resolver("udp")
	addr := map[string]netip.Addr{}
	for _, n := range []string{"a", "b", "c", "d"} {
		as, err := lookup(t, r, "ip4", n+".test.")
		if err != nil {
			t.Fatal(err)
		}
		addr[n] = as[0]
	}
	if len(map[netip.Addr]bool{addr["a"]: true, addr["b"]: true, addr["c"]: true, addr["d"]: true}) != 4 {
		t.Fatalf("addresses not distinct: %v", addr)
	}
	h.srv.Lookup(addr["a"]) // a is in use, so b is now the oldest
	as, err := lookup(t, r, "ip4", "e.test.")
	if err != nil || as[0] != addr["b"] {
		t.Fatalf("e got %v, %v; want b's address %v", as, err, addr["b"])
	}
	if tg, _ := h.srv.Lookup(addr["b"]); tg.Name != "e.test" {
		t.Fatalf("b's address now maps to %q", tg.Name)
	}
	if tg, _ := h.srv.Lookup(addr["a"]); tg.Name != "a.test" {
		t.Fatalf("a was evicted although in use: %q", tg.Name)
	}
}

// The same name gets the same address after a restart, so a client's cached
// answer still leads to the right place.
func TestAddressesSurviveRestart(t *testing.T) {
	first, _ := lookup(t, start(t, Config{}).resolver("udp"), "ip4", "stable.example.")
	// After the restart, other names are asked for first.
	r := start(t, Config{}).resolver("udp")
	for i := range 5 {
		lookup(t, r, "ip4", fmt.Sprintf("before%d.example.", i))
	}
	second, _ := lookup(t, r, "ip4", "stable.example.")
	if len(first) != 1 || len(second) != 1 || first[0] != second[0] {
		t.Fatalf("%v vs %v", first, second)
	}
}

func TestConcurrentQueries(t *testing.T) {
	h := start(t, Config{})
	var wg sync.WaitGroup
	got := make([]netip.Addr, 64)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			as, err := lookup(t, h.resolver("udp"), "ip4", fmt.Sprintf("host%d.example.", i))
			if err == nil && len(as) == 1 {
				got[i] = as[0]
			}
		}()
	}
	wg.Wait()
	seen := map[netip.Addr]bool{}
	for i, a := range got {
		if !a.IsValid() || seen[a] {
			t.Fatalf("host%d: %v (duplicate or missing)", i, a)
		}
		seen[a] = true
		if tg, _ := h.srv.Lookup(a); tg.Name != fmt.Sprintf("host%d.example", i) {
			t.Fatalf("host%d maps back to %q", i, tg.Name)
		}
	}
}

// Query names can carry data (DNS exfiltration), so logs never hold them (N2).
func TestLogsHoldNoNames(t *testing.T) {
	h := start(t, Config{})
	name := "c2VjcmV0LXZhbHVl.exfil.example."
	lookup(t, h.resolver("udp"), "ip4", name)
	lookup(t, h.resolver("udp"), "ip6", name)
	if strings.Contains(h.logs.String(), "c2VjcmV0") || strings.Contains(h.logs.String(), "exfil") {
		t.Fatalf("log holds the query name: %s", h.logs)
	}
	if !strings.Contains(h.logs.String(), "dns query") {
		t.Fatalf("queries are not logged at all: %s", h.logs)
	}
}

// A host name's stand-in resolves as the marker it is a spelling of, when
// the finder knows stand-ins.
func TestStandinNames(t *testing.T) {
	const alias = "h0123456789abcdef.redacted.test"
	m := marker.Match{Type: marker.Hostname, ID: strings.Repeat("cd", 16)}
	h := start(t, Config{MarkerKnown: func(got marker.Match) bool { return got.ID == m.ID && got.Type == m.Type },
		Find: func(s string) []marker.Match {
			if i := strings.Index(s, alias); i >= 0 {
				return []marker.Match{{Start: i, End: i + len(alias), Type: m.Type, ID: m.ID}}
			}
			return marker.FindAll(s)
		}})
	r := h.resolver("udp")
	addrs, err := lookup(t, r, "ip4", alias+".")
	if err != nil || len(addrs) != 1 || !pool.Contains(addrs[0]) {
		t.Fatalf("got %v, %v", addrs, err)
	}
	if tg, _ := h.srv.Lookup(addrs[0]); tg != (Target{Name: alias, Marker: true}) {
		t.Fatalf("Lookup = %+v", tg)
	}
	// A name under a stand-in is an ordinary name.
	addrs, err = lookup(t, r, "ip4", "www."+alias+".")
	if err != nil || len(addrs) != 1 {
		t.Fatalf("got %v, %v", addrs, err)
	}
	if tg, _ := h.srv.Lookup(addrs[0]); tg.Marker {
		t.Fatalf("Lookup = %+v", tg)
	}
}
