package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/database"
	"redactproxy/internal/marker"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// gwHarness runs a gateway the way the container runs it: the agent's
// programs resolve names through the sinkhole and connect to the address
// they got; iptables would redirect the connection to the gateway, which
// learns the original destination. Here the harness plays iptables.
type gwHarness struct {
	gw      *Gateway
	addr    string
	dns     *sinkhole.Server
	dnsAddr string
	store   *store.Store
	logs    *syncBuffer

	mu    sync.Mutex
	cond  *sync.Cond
	dst   map[string]netip.AddrPort
	hosts map[string]netip.Addr // the proxy's own view of real DNS
}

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

type harnessOpts struct {
	policy  PolicyConfig
	inspect Inspector
	mysql   func(c, up net.Conn, d Destination, refused string)
	strict  bool
	alarm   func(alarm.Event)
	audit   *audit.Log
	sniff   time.Duration                                                     // default 100ms
	dial    func(ctx context.Context, network, addr string) (net.Conn, error) // default: the address as it is

	databases       func() *database.Book
	postgres, redis func(c net.Conn, d Destination, refused string)
}

func newGW(t *testing.T, o harnessOpts) *gwHarness {
	t.Helper()
	h := &gwHarness{dst: map[string]netip.AddrPort{}, hosts: map[string]netip.Addr{}, logs: &syncBuffer{}}
	h.cond = sync.NewCond(&h.mu)
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{4}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	h.store = st
	log := slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.dns = sinkhole.New(sinkhole.Config{Log: log, MarkerKnown: func(m marker.Match) bool {
		e, ok := st.InScope(m.ID)
		return ok && e.Type == m.Type
	}})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go h.dns.ServeUDP(pc)
	t.Cleanup(func() { pc.Close() })
	h.dnsAddr = pc.LocalAddr().String()

	pol, err := ParsePolicy(o.policy)
	if err != nil {
		t.Fatal(err)
	}
	if o.sniff == 0 {
		o.sniff = 100 * time.Millisecond
	}
	if o.dial == nil {
		o.dial = (&net.Dialer{}).DialContext
	}
	h.gw = New(Config{
		Policy: pol, Names: h.dns, Store: st, Log: log, Inspect: o.inspect, MySQL: o.mysql, Strict: o.strict, Alarm: o.alarm, Audit: o.audit,
		OrigDst: h.origDst,
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if a, ok := h.hosts[host]; ok {
				return []netip.Addr{a}, nil
			}
			return nil, errors.New("no such host")
		},
		Dial:         o.dial,
		SniffTimeout: o.sniff,
		Databases:    books(o.databases), Postgres: o.postgres, Redis: o.redis,
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go h.gw.Serve(l)
	t.Cleanup(func() { l.Close() })
	h.addr = l.Addr().String()
	return h
}

func books(of func() *database.Book) *database.Book {
	if of == nil {
		return nil
	}
	return of()
}

// origDst is what SO_ORIGINAL_DST returns in the container.
func (h *gwHarness) origDst(c net.Conn) (netip.AddrPort, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if d, ok := h.dst[c.RemoteAddr().String()]; ok {
			delete(h.dst, c.RemoteAddr().String()) // the next connection from this port goes elsewhere
			return d, nil
		}
		if time.Now().After(deadline) {
			return netip.AddrPort{}, errors.New("no original destination")
		}
		h.mu.Unlock()
		time.Sleep(time.Millisecond)
		h.mu.Lock()
	}
}

// realHost makes name resolve, for the proxy, to 127.0.0.1 (where the test
// upstreams listen).
func (h *gwHarness) realHost(name string) {
	h.mu.Lock()
	h.hosts[name] = netip.MustParseAddr("127.0.0.1")
	h.mu.Unlock()
}

// lookup resolves a name through the sinkhole, like a program in the agent.
func (h *gwHarness) lookup(t *testing.T, name string) netip.Addr {
	t.Helper()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", h.dnsAddr)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	as, err := r.LookupNetIP(ctx, "ip4", name+".")
	if err != nil || len(as) != 1 {
		t.Fatalf("resolve %s: %v %v", name, as, err)
	}
	return as[0]
}

// connect opens a connection as if the agent connected to `to`.
func (h *gwHarness) connect(t *testing.T, to netip.AddrPort) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.dst[c.LocalAddr().String()] = to
	h.mu.Unlock()
	t.Cleanup(func() { c.Close() })
	return c
}

// upstream is a TCP server that counts connections and runs serve on each.
type upstream struct {
	port  uint16
	conns atomic.Int32
}

func startUpstream(t *testing.T, serve func(net.Conn)) *upstream {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	u := &upstream{port: uint16(l.Addr().(*net.TCPAddr).Port)}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			u.conns.Add(1)
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return u
}

func echo(c net.Conn) { io.Copy(c, c) }

func greeter(c net.Conn) {
	io.WriteString(c, "220 ready\r\n")
	line, _ := bufio.NewReader(c).ReadString('\n')
	io.WriteString(c, "got "+line)
}

func roundTrip(t *testing.T, c net.Conn, send, want string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, send); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
		t.Fatalf("got %q, %v; want %q", buf, err, want)
	}
}

// closedWithoutData reports whether the gateway closed c without sending
// anything.
func closedWithoutData(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 64))
	if n != 0 || err == nil || errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		t.Fatalf("connection not closed: read %d bytes, %v", n, err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestRawTCPToAllowedHost(t *testing.T) {
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"echo.test:*"}}})
	up := startUpstream(t, echo)
	h.realHost("echo.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "echo.test"), up.port))
	roundTrip(t, c, "hello\n", "hello\n")
}

// A server-first protocol (SMTP, MySQL): the client sends nothing until the
// server greets, so sniffing must give up and tunnel.
func TestServerFirstProtocol(t *testing.T) {
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"mail.test:*"}}})
	up := startUpstream(t, greeter)
	h.realHost("mail.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "mail.test"), up.port))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	if line, err := r.ReadString('\n'); err != nil || line != "220 ready\r\n" {
		t.Fatalf("greeting %q, %v", line, err)
	}
	io.WriteString(c, "HELO x\n")
	if line, _ := r.ReadString('\n'); line != "got HELO x\n" {
		t.Fatalf("reply %q", line)
	}
}

func TestBlockedDestinations(t *testing.T) {
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"allowed.test:*", "*.anthropic.com:*"}}})
	up := startUpstream(t, echo)
	for _, name := range []string{"not-allowed.test", "api.anthropic.com"} {
		h.realHost(name)
		c := h.connect(t, netip.AddrPortFrom(h.lookup(t, name), up.port))
		io.WriteString(c, "secret payload")
		closedWithoutData(t, c)
	}
	// A real address that isn't allowlisted, and a synthetic address with
	// no mapping (a stale DNS answer).
	for _, to := range []netip.AddrPort{
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), up.port),
		netip.AddrPortFrom(netip.MustParseAddr("198.19.255.254"), up.port),
	} {
		closedWithoutData(t, h.connect(t, to))
	}
	if n := up.conns.Load(); n != 0 {
		t.Fatalf("%d blocked connections reached the upstream", n)
	}
	if strings.Contains(h.logs.String(), "not-allowed") {
		t.Fatalf("log holds a destination name: %s", h.logs)
	}
	if !strings.Contains(h.logs.String(), "connection blocked") {
		t.Fatalf("blocks are not logged: %s", h.logs)
	}
}

func TestIPLiteralDestination(t *testing.T) {
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"127.0.0.1/32:*"}}})
	up := startUpstream(t, echo)
	c := h.connect(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), up.port))
	roundTrip(t, c, "ping\n", "ping\n")
}

// A marker used as a connection target goes to the marker's real value; the
// allowlist is checked against that value (§3.4).
func TestMarkerDestinations(t *testing.T) {
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"127.0.0.1:*", "db.internal:*"}}})
	up := startUpstream(t, echo)
	ipMk, _ := h.store.Register("127.0.0.1", marker.IP, store.Origin{Source: store.SourceSandbox})
	hostMk, _ := h.store.Register("db.internal", marker.Hostname, store.Origin{Source: store.SourceSandbox})
	h.realHost("db.internal")
	for _, mk := range []string{ipMk, hostMk} {
		c := h.connect(t, netip.AddrPortFrom(h.lookup(t, mk), up.port))
		roundTrip(t, c, "via marker\n", "via marker\n")
	}
	// The real value must itself be allowed.
	other, _ := h.store.Register("other.internal", marker.Hostname, store.Origin{Source: store.SourceSandbox})
	h.realHost("other.internal")
	closedWithoutData(t, h.connect(t, netip.AddrPortFrom(h.lookup(t, other), up.port)))
}

// Pinned tools: TLS reaches the real server undecrypted (D-44).
func TestTLSPassthrough(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "real server") }))
	t.Cleanup(srv.Close)
	port := uint16(srv.Listener.Addr().(*net.TCPAddr).Port)
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"pinned.test:*"}, Passthrough: []string{"pinned.test"}}})
	h.realHost("pinned.test")
	to := netip.AddrPortFrom(h.lookup(t, "pinned.test"), port)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"},
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return h.connect(t, to), nil },
	}}
	resp, err := client.Get(fmt.Sprintf("https://pinned.test:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "real server" {
		t.Fatalf("got %q", b)
	}
}

// HTTP and TLS are inspected; without an inspector they are refused, never
// tunneled unscanned (fail closed, N4).
func TestInspectedTrafficFailsClosed(t *testing.T) {
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"web.test:*"}}})
	up := startUpstream(t, echo)
	h.realHost("web.test")
	for _, first := range []string{"GET / HTTP/1.1\r\nHost: web.test\r\n\r\n", "\x16\x03\x01\x00\x05hello"} {
		c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "web.test"), up.port))
		io.WriteString(c, first)
		closedWithoutData(t, c)
	}
	if n := up.conns.Load(); n != 0 {
		t.Fatalf("%d unscanned connections reached the upstream", n)
	}
}

// The inspector receives the connection with its sniffed bytes intact and
// the resolved destination.
func TestInspectorGetsConnection(t *testing.T) {
	got := make(chan string, 1)
	h := newGW(t, harnessOpts{
		policy: PolicyConfig{Allow: []string{"web.test:*"}},
		inspect: func(c net.Conn, d Destination, k Kind) {
			line, _ := bufio.NewReader(c).ReadString('\n')
			got <- fmt.Sprintf("%s|%s|%t|%d|%q", d.Host, d.Asked, k == KindHTTP, d.Port, line)
			c.Close()
		},
	})
	h.realHost("web.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "web.test"), 8080))
	io.WriteString(c, "POST /x HTTP/1.1\r\n")
	select {
	case s := <-got:
		if s != `web.test|web.test|true|8080|"POST /x HTTP/1.1\r\n"` {
			t.Fatalf("inspector got %s", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("inspector not called")
	}
}

type fakeNames map[netip.Addr]sinkhole.Target

func (f fakeNames) Lookup(a netip.Addr) (sinkhole.Target, bool) { t, ok := f[a]; return t, ok }

// The gateway re-checks a marker target against the store, independently
// of the sinkhole: only markers issued in this container, under their own
// type, lead anywhere (§4.1).
func TestDestinationChecksMarkerScope(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{4}, 32)
	other, _ := store.Open(filepath.Join(dir, "s"), key, "c0")
	foreign, _ := other.Register("10.9.9.9", marker.IP, store.Origin{Source: store.SourceSandbox})
	other.Flush()
	st, _ := store.Open(filepath.Join(dir, "s"), key, "c1")
	own, _ := st.Register("10.1.1.1", marker.IP, store.Origin{Source: store.SourceSandbox})
	asHost := marker.Format(marker.Hostname, marker.FindAll(own)[0].ID)
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	g := New(Config{Store: st, Names: fakeNames{
		a("198.18.0.1"): {Name: own, Marker: true},
		a("198.18.0.2"): {Name: foreign, Marker: true},
		a("198.18.0.3"): {Name: asHost, Marker: true},
		a("198.18.0.4"): {Name: "example.com"},
	}})
	if d, err := g.destination(netip.MustParseAddrPort("198.18.0.1:5432")); err != nil || d.Host != "10.1.1.1" || d.Asked != own {
		t.Fatalf("own marker: %+v %v", d, err)
	}
	for _, addr := range []string{"198.18.0.2:5432", "198.18.0.3:5432", "198.18.0.9:5432"} {
		if d, err := g.destination(netip.MustParseAddrPort(addr)); err == nil {
			t.Errorf("%s: resolved to %+v", addr, d)
		}
	}
	if d, _ := g.destination(netip.MustParseAddrPort("198.18.0.4:443")); d.Host != "example.com" || d.Marker {
		t.Errorf("name: %+v", d)
	}
	if d, _ := g.destination(netip.MustParseAddrPort("[::ffff:10.0.0.1]:22")); d.Host != "10.0.0.1" || d.Asked != "" {
		t.Errorf("IP literal: %+v", d)
	}
}

// Real DNS answering with a synthetic address must not make the proxy
// connect back into its own address pool.
func TestNeverDialsSyntheticAddresses(t *testing.T) {
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"loop.test:*"}}})
	h.mu.Lock()
	h.hosts["loop.test"] = netip.MustParseAddr("198.18.0.5")
	h.mu.Unlock()
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "loop.test"), 9))
	closedWithoutData(t, c)
}

// A connection to an address's stand-in goes to the real address, when the
// stand-in is one of this container's; a host name's stand-in leads to the
// real name like its marker.
func TestDestinationMapsStandins(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{4}, 32)
	alias := func(st *store.Store, value string, typ marker.Type) string {
		mk, _ := st.Register(value, typ, store.Origin{Source: store.SourceSandbox})
		a, ok := standin.For(st, marker.FindAll(mk)[0].ID, typ, value, nil)
		if !ok {
			t.Fatalf("no stand-in for %s", typ)
		}
		return a
	}
	other, _ := store.Open(filepath.Join(dir, "s"), key, "c0")
	foreign := alias(other, "10.9.9.9", marker.IP)
	other.Flush()
	st, _ := store.Open(filepath.Join(dir, "s"), key, "c1")
	own, network, name := alias(st, "10.1.1.1", marker.IP), alias(st, "10.2.0.0/24", marker.IP), alias(st, "db.corp.internal", marker.Hostname)
	g := New(Config{Store: st, Names: fakeNames{netip.MustParseAddr("198.18.0.1"): {Name: name, Marker: true}}})
	if d, err := g.destination(netip.MustParseAddrPort(own + ":5432")); err != nil || d != (Destination{Host: "10.1.1.1", Port: 5432, Asked: own, Marker: true}) {
		t.Fatalf("own stand-in: %+v %v", d, err)
	}
	if d, err := g.destination(netip.MustParseAddrPort("198.18.0.1:443")); err != nil || d.Host != "db.corp.internal" || d.Asked != name || !d.Marker {
		t.Fatalf("host name's stand-in: %+v %v", d, err)
	}
	unused := "198.19.0.1"
	for unused == own {
		unused = "198.19.0.2"
	}
	for _, addr := range []string{foreign, strings.TrimSuffix(network, "/24"), unused, "2001:db8::1"} {
		if d, err := g.destination(netip.AddrPortFrom(netip.MustParseAddr(addr), 5432)); err == nil {
			t.Errorf("%s: resolved to %+v", addr, d)
		}
	}
}

// A Postgres client's first packet is told from other raw traffic by its
// first eight bytes: a length, then a request code or protocol version 3.
func TestPostgresFirstBytes(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		want bool
	}{
		{[]byte{0, 0, 0, 8, 4, 210, 22, 47}, true},   // SSLRequest
		{[]byte{0, 0, 0, 8, 4, 210, 22, 48}, true},   // GSSENCRequest
		{[]byte{0, 0, 0, 16, 4, 210, 22, 46}, true},  // CancelRequest
		{[]byte{0, 0, 1, 12, 4, 210, 22, 46}, true},  // CancelRequest with the longest key
		{[]byte{0, 0, 0, 32, 0, 3, 0, 0}, true},      // startup, version 3.0; its length holds a space
		{[]byte{0, 0, 0, 86, 0, 3, 0, 2}, true},      // startup, version 3.2
		{[]byte{0, 0, 0, 9, 4, 210, 22, 47}, false},  // SSLRequest of another length
		{[]byte{0, 0, 0, 12, 4, 210, 22, 46}, false}, // CancelRequest without a key
		{[]byte{0, 0, 1, 13, 4, 210, 22, 46}, false}, // CancelRequest with too long a key
		{[]byte{0, 0, 39, 17, 0, 3, 0, 0}, false},    // startup longer than a server takes
		{[]byte{0, 0, 0, 32, 0, 2, 0, 0}, false},     // protocol version 2
		{[]byte{0, 0, 0, 32, 0, 3, 0}, false},        // seven bytes
		{[]byte("GET / HT"), false},
	} {
		if got := postgres(c.b); got != c.want {
			t.Errorf("%v: %v", c.b, got)
		}
	}
}

// A Redis client's command is told from other raw traffic by its first
// eight bytes: an array of bulk strings, both lengths written strictly.
func TestRedisFirstBytes(t *testing.T) {
	for _, c := range []struct {
		b    string
		want bool
	}{
		{"*1\r\n$4\r\n", true},   // PING
		{"*2\r\n$4\r\n", true},   // AUTH password
		{"*7\r\n$5\r\n", true},   // HELLO 3 AUTH user password SETNAME name
		{"*12\r\n$4\r", true},    // two digits of arguments
		{"*2\r\n$12\r", true},    // a long first argument
		{"*12\r\n$12", true},     // both
		{"*123\r\n$1", true},     //
		{"*1\r\n$4\r", false},    // seven bytes
		{"*0\r\n$4\r\n", false},  // no arguments
		{"*01\r\n$4\r", false},   // a leading zero
		{"*1\r\n$0\r\n", false},  // a command without a name
		{"*1\r\n$04\r", false},   //
		{"*-1\r\n$4\r", false},   //
		{"*1\n$4\nPI", false},    // line feeds alone
		{"*1\r\n+PIN", false},    // no bulk string
		{"*1\r\n$4\rP", false},   //
		{"*1\r\n$4 \r", false},   //
		{"*1234567", false},      // a number and no end
		{"*1234\r\n$", false},    //
		{"PING\r\n\r\n", false},  // the inline form
		{"* OK IMAP", false},     //
		{"GET / HT", false},      //
		{"$4\r\nPING", false},    //
		{"*1\r\n$4\r\nP", false}, // nine bytes: the sniffer reads eight
		{"\x00\x00\x00\x08\x04\xd2\x16\x2f", false},
	} {
		if got := redis([]byte(c.b)); got != c.want {
			t.Errorf("%q: %v", c.b, got)
		}
	}
}
