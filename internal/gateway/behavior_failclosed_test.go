package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/netproxy"
	"redactproxy/internal/testkit"
)

// rig is a gateway whose every connection has the same original
// destination, with an inspector and an upstream that record what reaches
// them. A client writes, half-closes and reads to the end: by then the
// outcome is settled, so no case waits on a timer.
type rig struct {
	addr string
	logs *syncBuffer

	mu        sync.Mutex
	inspected []Kind
	upstream  bytes.Buffer // what the upstream received
	dials     []string
}

type rigOpts struct {
	policy  PolicyConfig
	sniff   time.Duration
	orig    func(up netip.AddrPort) (netip.AddrPort, error) // nil: the upstream's address
	names   Names
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	reply   string // what the upstream answers once the client is done
	proxy   *netproxy.Proxy
}

func newRig(t *testing.T, o rigOpts) *rig {
	t.Helper()
	r := &rig{logs: &syncBuffer{}}
	up := startUpstream(t, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		r.mu.Lock()
		r.upstream.Write(b)
		r.mu.Unlock()
		io.WriteString(c, o.reply)
	})
	upAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), up.port)
	pol, err := ParsePolicy(o.policy)
	if err != nil {
		t.Fatal(err)
	}
	if o.sniff == 0 {
		o.sniff = 5 * time.Second
	}
	if o.names == nil {
		o.names = fakeNames{}
	}
	if o.resolve == nil {
		o.resolve = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
	}
	realDial := (&net.Dialer{}).DialContext
	if o.dial == nil {
		o.dial = realDial
	}
	gw := New(Config{
		Policy: pol, Names: o.names, SniffTimeout: o.sniff,
		Log: slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		OrigDst: func(net.Conn) (netip.AddrPort, error) {
			if o.orig != nil {
				return o.orig(upAddr)
			}
			return upAddr, nil
		},
		Resolve: o.resolve,
		Proxy:   o.proxy,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			r.mu.Lock()
			r.dials = append(r.dials, addr)
			r.mu.Unlock()
			return o.dial(ctx, network, addr)
		},
		Inspect: func(c net.Conn, _ Destination, k Kind) {
			defer c.Close()
			r.mu.Lock()
			r.inspected = append(r.inspected, k)
			r.mu.Unlock()
			io.Copy(io.Discard, c)
		},
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gw.Serve(l)
	t.Cleanup(func() { l.Close() })
	r.addr = l.Addr().String()
	return r
}

// send plays one client: it writes, half-closes, and returns what came back.
func (r *rig) send(t *testing.T, data string) string {
	t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, data)
	c.(*net.TCPConn).CloseWrite()
	b, err := io.ReadAll(c)
	if err != nil && !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "reset") {
		t.Fatalf("client read: %v", err)
	}
	return string(b)
}

// outcome names what the gateway did with the connection.
func (r *rig) outcome() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case len(r.inspected) == 1 && r.inspected[0] == KindHTTP:
		return "inspected as HTTP"
	case len(r.inspected) == 1 && r.inspected[0] == KindTLS:
		return "inspected as TLS"
	case len(r.inspected) > 0:
		return "inspected"
	case r.upstream.Len() > 0:
		return "tunnelled uninspected"
	case len(r.dials) > 0:
		return "tunnelled, nothing sent"
	}
	return "closed"
}

var loopbackOnly = PolicyConfig{Allow: []string{"127.0.0.1:*"}}

// clientHello is the start of a TLS handshake record.
const clientHello = "\x16\x03\x01\x00\x05hello-tls-bytes"

// What the gateway makes of a connection's first bytes. HTTP and TLS to an
// allowed host must reach the inspector: whatever is tunnelled leaves
// unchecked and comes back unredacted.
func TestBehaviorFirstBytes(t *testing.T) {
	for _, c := range []struct {
		name  string
		data  string
		sniff time.Duration // 0: a patient gateway
		want  string
		gap   testkit.Gap
	}{
		{"TLS handshake", clientHello, 0, "inspected as TLS", testkit.Works},
		{"GET", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"POST", "POST /upload HTTP/1.1\r\nHost: x\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"PUT", "PUT /f HTTP/1.1\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"HEAD", "HEAD / HTTP/1.1\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"DELETE", "DELETE /f HTTP/1.1\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"PATCH", "PATCH /f HTTP/1.1\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"OPTIONS", "OPTIONS * HTTP/1.1\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"TRACE", "TRACE / HTTP/1.1\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"CONNECT", "CONNECT evil.example:443 HTTP/1.1\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"HTTP/1.0", "GET / HTTP/1.0\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		// Protocols that aren't HTTP or TLS pass as raw TCP, by design (§3.3).
		{"SSH banner", "SSH-2.0-OpenSSH_9.6\r\n", 0, "tunnelled uninspected", testkit.Works},
		{"Postgres startup", "\x00\x00\x00\x08\x04\xd2\x16\x2f", 0, "tunnelled uninspected", testkit.Works},

		// HTTP that the method list doesn't know is HTTP all the same: a real
		// server answers it. It is tunnelled today, so a request the inspector
		// would block leaves unchecked.
		{"WebDAV method", "PROPFIND /secret-here HTTP/1.1\r\nHost: x\r\n\r\n", 0, "inspected as HTTP", testkit.Leak},
		{"made-up method", "EXFIL /secret-here HTTP/1.1\r\nHost: x\r\n\r\n", 0, "inspected as HTTP", testkit.Leak},
		{"QUERY method", "QUERY /search HTTP/1.1\r\nHost: x\r\n\r\n", 0, "inspected as HTTP", testkit.Leak},
		{"HTTP/2 with prior knowledge", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 0, "inspected as HTTP", testkit.Works},
		{"empty line before the request", "\r\nGET /secret-here HTTP/1.1\r\nHost: x\r\n\r\n", 0, "inspected as HTTP", testkit.Leak},
		// Lower-case methods: most servers refuse them, some don't.
		{"lower-case method", "get /secret-here HTTP/1.1\r\nHost: x\r\n\r\n", 0, "inspected as HTTP", testkit.Leak},

		// A client that waits past the sniff timeout is taken for a
		// server-first protocol and tunnelled (§3.3). Nothing looks at what it
		// sends afterwards, so waiting 300 ms turns inspection off for any
		// allowed host. Debatable: the design accepts raw TCP; wanted here is
		// that HTTP and TLS are still recognised when they come late.
		{"late TLS handshake", clientHello, time.Nanosecond, "inspected as TLS", testkit.Leak},
		{"late HTTP request", "POST /secret-here HTTP/1.1\r\nHost: x\r\n\r\n", time.Nanosecond, "inspected as HTTP", testkit.Leak},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, rigOpts{policy: loopbackOnly, sniff: c.sniff})
			r.send(t, c.data)
			got := r.outcome()
			testkit.Check(t, c.gap, got == c.want, "%s, want %s", got, c.want)
		})
	}
}

// Passthrough is for TLS only: plain HTTP to a pinned host is inspected.
func TestBehaviorPassthroughIsTLSOnly(t *testing.T) {
	names := fakeNames{netip.MustParseAddr("198.18.0.9"): {Name: "pinned.example.com"}}
	orig := func(up netip.AddrPort) (netip.AddrPort, error) {
		return netip.AddrPortFrom(netip.MustParseAddr("198.18.0.9"), up.Port()), nil
	}
	pol := PolicyConfig{Allow: []string{"pinned.example.com:*"}, Passthrough: []string{"pinned.example.com"}}
	for _, c := range []struct{ name, data, want string }{
		{"TLS is tunnelled", clientHello, "tunnelled uninspected"},
		{"HTTP is inspected", "GET / HTTP/1.1\r\n\r\n", "inspected as HTTP"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, rigOpts{policy: pol, names: names, orig: orig})
			r.send(t, c.data)
			if got := r.outcome(); got != c.want {
				t.Errorf("%s, want %s", got, c.want)
			}
		})
	}
}

// Whatever goes wrong before the upstream is reached, the connection is
// closed: nothing is dialed, nothing is sent, nothing comes back.
func TestBehaviorFailsClosed(t *testing.T) {
	const secretName = "build-secrets.corp.example"
	synthetic := netip.MustParseAddr("198.18.0.5")
	named := fakeNames{synthetic: {Name: secretName}}
	toSynthetic := func(up netip.AddrPort) (netip.AddrPort, error) { return netip.AddrPortFrom(synthetic, up.Port()), nil }
	for _, c := range []struct {
		name string
		o    rigOpts
		want string // "closed", or "tunnelled, nothing sent" when a dial was tried
	}{
		{"no original destination", rigOpts{policy: loopbackOnly,
			orig: func(netip.AddrPort) (netip.AddrPort, error) { return netip.AddrPort{}, errors.New("getsockopt failed") }}, "closed"},
		{"synthetic address nobody resolved", rigOpts{policy: PolicyConfig{Allow: []string{"*.example:*", "198.18.0.0/15:*"}},
			orig: toSynthetic}, "closed"},
		{"IPv4-mapped form of a synthetic address", rigOpts{policy: PolicyConfig{Allow: []string{"*.example:*", "198.18.0.0/15:*", "::/0:*"}},
			orig: func(up netip.AddrPort) (netip.AddrPort, error) {
				return netip.AddrPortFrom(netip.MustParseAddr("::ffff:198.18.0.5"), up.Port()), nil
			}}, "closed"},
		{"name not on the allowlist", rigOpts{policy: loopbackOnly, names: named, orig: toSynthetic}, "closed"},
		{"address not on the allowlist", rigOpts{policy: PolicyConfig{Allow: []string{"10.0.0.0/8:*"}}}, "closed"},
		{"port not on the allowlist", rigOpts{policy: PolicyConfig{Allow: []string{"127.0.0.1:1"}}}, "closed"},
		{"empty policy", rigOpts{policy: PolicyConfig{}}, "closed"},
		{"anthropic by name, though allowlisted", rigOpts{policy: PolicyConfig{Allow: []string{"*.anthropic.com:*", "api.anthropic.com:*"}},
			names: fakeNames{synthetic: {Name: "api.anthropic.com"}}, orig: toSynthetic}, "closed"},
		{"marker name the store doesn't know", rigOpts{policy: PolicyConfig{Allow: []string{"*.example:*"}},
			names: fakeNames{synthetic: {Name: "not-a-marker", Marker: true}}, orig: toSynthetic}, "closed"},
		{"the proxy can't resolve the name", rigOpts{policy: PolicyConfig{Allow: []string{secretName + ":*"}}, names: named, orig: toSynthetic,
			resolve: func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }}, "closed"},
		{"the name resolves to nothing", rigOpts{policy: PolicyConfig{Allow: []string{secretName + ":*"}}, names: named, orig: toSynthetic,
			resolve: func(context.Context, string) ([]netip.Addr, error) { return nil, nil }}, "closed"},
		{"the name really resolves to a synthetic address", rigOpts{policy: PolicyConfig{Allow: []string{secretName + ":*"}}, names: named, orig: toSynthetic,
			resolve: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("198.19.255.255"), netip.MustParseAddr("::ffff:198.18.0.1")}, nil
			}}, "closed"},
		{"the upstream refuses the connection", rigOpts{policy: loopbackOnly,
			dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }}, "tunnelled, nothing sent"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, c.o)
			back := r.send(t, "SSH-2.0-client with a payload\r\n")
			if got := r.outcome(); got != c.want {
				t.Errorf("%s, want %s", got, c.want)
			}
			if back != "" {
				t.Errorf("the client got %q back", back)
			}
			// Names may be secrets or carry data: logs hold a hash (N2).
			if logs := r.logs.String(); strings.Contains(logs, secretName) || strings.Contains(logs, "payload") {
				t.Errorf("the log holds the name or the data: %s", logs)
			}
			if !strings.Contains(r.logs.String(), "level=WARN") {
				t.Errorf("a blocked connection left no warning in the log: %q", r.logs.String())
			}
		})
	}
}

// The upstream is dialed at the address and port the agent asked for, and
// a name is resolved by the proxy, never taken from the agent.
func TestBehaviorDialsTheRealDestination(t *testing.T) {
	synthetic := netip.MustParseAddr("198.18.0.5")
	var resolved []string
	r := newRig(t, rigOpts{
		policy: PolicyConfig{Allow: []string{"db.example:*"}},
		names:  fakeNames{synthetic: {Name: "db.example"}},
		orig:   func(up netip.AddrPort) (netip.AddrPort, error) { return netip.AddrPortFrom(synthetic, up.Port()), nil },
		resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			resolved = append(resolved, host)
			// A synthetic answer is skipped, the next address is used.
			return []netip.Addr{netip.MustParseAddr("198.18.3.3"), netip.MustParseAddr("127.0.0.1")}, nil
		},
		reply: "server says hi",
	})
	back := r.send(t, "SSH-2.0-client\r\n")
	if back != "server says hi" {
		t.Errorf("after a half-close the client got %q, want the upstream's answer", back)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(resolved) != 1 || resolved[0] != "db.example" {
		t.Errorf("resolved %q, want db.example once", resolved)
	}
	if len(r.dials) != 1 || !strings.HasPrefix(r.dials[0], "127.0.0.1:") {
		t.Errorf("dialed %q, want the real address only", r.dials)
	}
	if got := r.upstream.String(); got != "SSH-2.0-client\r\n" {
		t.Errorf("the upstream received %q", got)
	}
}

// DialDestination never connects to a synthetic address, in any spelling.
func TestBehaviorDialDestination(t *testing.T) {
	var dialed []string
	gw := New(Config{
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "fails.example" {
				return nil, errors.New("no such host")
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("stop here")
		},
	})
	for _, c := range []struct {
		name string
		d    Destination
		want string // the address dialed, "" for none
	}{
		{"address literal", Destination{Host: "203.0.113.5", Port: 443}, "203.0.113.5:443"},
		{"IPv6 literal", Destination{Host: "2001:db8::5", Port: 8443}, "[2001:db8::5]:8443"},
		{"name", Destination{Host: "api.example", Port: 80}, "203.0.113.9:80"},
		{"synthetic literal", Destination{Host: "198.18.0.1", Port: 443}, ""},
		{"last synthetic address", Destination{Host: "198.19.255.255", Port: 443}, ""},
		{"IPv4-mapped synthetic literal", Destination{Host: "::ffff:198.18.0.1", Port: 443}, ""},
		{"name that doesn't resolve", Destination{Host: "fails.example", Port: 443}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dialed = nil
			conn, err := gw.DialDestination(context.Background(), c.d)
			if err == nil {
				conn.Close()
				t.Fatal("no error from a dial that can't succeed")
			}
			got := strings.Join(dialed, ",")
			if got != c.want {
				t.Errorf("dialed %q, want %q", got, c.want)
			}
		})
	}
}

// Many connections at once: each gets its own destination and its own bytes.
func TestBehaviorConcurrentConnections(t *testing.T) {
	up := startUpstream(t, echo)
	h := newGW(t, harnessOpts{policy: loopbackOnly})
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", h.addr)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			h.mu.Lock()
			h.dst[c.LocalAddr().String()] = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), up.port)
			h.mu.Unlock()
			msg := "SSH-2.0-conn-" + strings.Repeat("x", i) + "\n"
			c.SetDeadline(time.Now().Add(10 * time.Second))
			io.WriteString(c, msg)
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
				t.Errorf("connection %d: got %q, %v", i, buf, err)
			}
		}()
	}
	wg.Wait()
}
