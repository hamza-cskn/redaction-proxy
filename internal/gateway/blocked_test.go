package gateway

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/alarm"
)

// events collects what the gateway tells the console.
type events struct {
	mu sync.Mutex
	es []alarm.Event
}

func (e *events) raise(ev alarm.Event) {
	e.mu.Lock()
	e.es = append(e.es, ev)
	e.mu.Unlock()
}

func (e *events) all() []alarm.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]alarm.Event(nil), e.es...)
}

// A blocked connection is told to the console once per host and port, with
// the name in clear, its true reason, and the command that allows it only
// where allowing would help. The log keeps the hash.
func TestBlockedNotice(t *testing.T) {
	var ev events
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"raw.test:*"}}, strict: true, alarm: ev.raise})
	up := startUpstream(t, echo)
	block := func(name string, port uint16) {
		t.Helper()
		h.realHost(name)
		c := h.connect(t, netip.AddrPortFrom(h.lookup(t, name), port))
		io.WriteString(c, "GET / HTTP/1.1\r\n\r\n")
		closedWithoutData(t, c)
	}
	block("github.test", 443)
	block("github.test", 443) // again: no second line
	block("github.test", 8443)
	block("api.anthropic.com", 443)
	closedWithoutData(t, h.connect(t, netip.AddrPortFrom(netip.MustParseAddr("169.254.169.254"), 80)))
	closedWithoutData(t, h.connect(t, netip.AddrPortFrom(netip.MustParseAddr("10.9.8.7"), 5432)))
	// Raw TCP in strict mode to an allowed host that is not uninspected.
	h.realHost("raw.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "raw.test"), up.port))
	io.WriteString(c, "\x01\x02\x03 binary")
	closedWithoutData(t, c)

	got := ev.all()
	want := []struct{ dest, reason, hint string }{
		{"github.test:443", "not in the policy's allow list", "allow github.test"},
		{"github.test:8443", "not in the policy's allow list", "allow github.test:8443"},
		{"api.anthropic.com:443", "Anthropic's hosts", ""},
		{"169.254.169.254:80", "never connects to", ""},
		{"10.9.8.7:5432", "not in the policy's allow list", "allow 10.9.8.7:5432"},
		{fmt.Sprintf("raw.test:%d", up.port), "uninspected", `"uninspected"`},
	}
	if len(got) != len(want) {
		t.Fatalf("%d notices, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Severity != alarm.Notice || g.Face != "gateway" || !g.ConsoleOnly || g.Dest != w.dest || !strings.Contains(g.Kind, w.reason) ||
			!strings.Contains(g.Detail, w.hint) || (w.hint == "" && g.Detail != "") || (w.hint != `"uninspected"` && strings.Contains(g.Detail, "type: allow ") != (w.hint != "")) {
			t.Errorf("notice %d: %+v, want %+v", i, g, w)
		}
	}
	if strings.Contains(h.logs.String(), "github") {
		t.Errorf("the log holds a destination name: %s", h.logs)
	}
	// What the hint says to type is taken, and opens the destination.
	if err := h.gw.cfg.Policy.Allow("github.test:8443"); err != nil || !h.gw.cfg.Policy.Allowed("github.test", 8443) {
		t.Fatalf("the hinted entry: %v", err)
	}
}

// A file that was held back is told once for each host, with what lets it in:
// not "allow", which the host has already. An entry of that list can't name every
// address, and who keeps a host's files out by "data_hosts" isn't told how to open it.
func TestHeldBackNotice(t *testing.T) {
	for _, c := range []struct {
		d          Destination
		dest, hint string
	}{
		{Destination{Host: "files.test", Port: 443, Asked: "files.test"}, "files.test:443", `add files.test to "registries" in the policy file and start again`},
		{Destination{Host: "10.9.8.7", Port: 8443}, "10.9.8.7:8443", `add 10.9.8.7 to "registries" in the policy file and start again`},
		{Destination{Host: "2a00:1450:4001:80f::201b", Port: 443}, "2a00:1450:4001:80f::201b:443", ""},
		{Destination{Host: "data.test", Port: 443, Asked: "data.test"}, "data.test:443", `"data_hosts" in the policy file keeps them out`},
		{Destination{Host: "secret.test", Port: 443, Asked: "h0123456789abcdef.redacted.test", Marker: true}, "h0123456789abcdef.redacted.test:443", `add that value's real name to "registries"`},
	} {
		var ev events
		g := New(Config{Strict: true, Policy: mustPolicy(t, PolicyConfig{Allow: []string{"*.test"}, DataHosts: []string{"data.test"}}), Alarm: ev.raise})
		for range 2 {
			g.HeldBack(c.d)
		}
		got := ev.all()
		if len(got) != 1 || got[0].Severity != alarm.Notice || !got[0].ConsoleOnly || got[0].Dest != c.dest || !strings.Contains(got[0].Kind, "held back") ||
			!strings.Contains(got[0].Detail, c.hint) || c.hint == "" && got[0].Detail != "" || strings.Contains(got[0].Detail, "type: allow") {
			t.Errorf("%s: %+v", c.dest, got)
		}
		if s := fmt.Sprintf("%+v", got); c.d.Marker && strings.Contains(s, c.d.Host) {
			t.Errorf("the console shows a hidden name: %s", s)
		}
	}
}

// The console may tell of several blocked hosts at once only where each has a
// public name, a port of the web's, and is blocked for no more than that the allow
// list doesn't hold it. Anything else has its line: an address, a value of the
// store, what the proxy would hide, another port, a host with a reason of its own.
func TestToldTogether(t *testing.T) {
	hides := func(name string) bool { return strings.HasSuffix(name, ".internal") }
	for _, c := range []struct {
		d     Destination
		hides func(string) bool
		allow string
	}{
		{Destination{Host: "crl3.digicert.com", Port: 80}, hides, "crl3.digicert.com"},
		{Destination{Host: "telemetry.nextjs.org", Port: 443}, hides, "telemetry.nextjs.org"},
		{Destination{Host: "telemetry.nextjs.org", Port: 443}, nil, ""}, // nobody says what is hidden
		{Destination{Host: "metadata.google.internal", Port: 80}, hides, ""},
		{Destination{Host: "secret.test", Asked: "h0123456789abcdef.redacted.test", Marker: true, Port: 443}, hides, ""},
		{Destination{Host: "93.184.216.34", Port: 443}, hides, ""},
		{Destination{Host: "10.9.8.7", Port: 443}, hides, ""},
		{Destination{Host: "169.254.169.254", Port: 80}, hides, ""},
		{Destination{Host: "2a00:1450:4001:80f::201b", Port: 443}, hides, ""},
		{Destination{Host: "smtp.example.com", Port: 1025}, hides, ""},
		{Destination{Host: "nodots", Port: 80}, hides, ""},
		{Destination{Host: strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".test", Port: 443}, hides, ""}, // not shown whole
		{Destination{Host: "approve-0.test", Port: 443}, hides, ""},
		{Destination{Host: "api.anthropic.com", Port: 443}, hides, ""},
		{Destination{Host: "github.com", Port: 443}, hides, ""},
	} {
		var ev events
		g := New(Config{Strict: true, Alarm: ev.raise, Hides: c.hides, Policy: mustPolicy(t, PolicyConfig{PublicGitHub: true})})
		g.notAllowed(c.d)
		if got := ev.all(); len(got) != 1 || got[0].Allow != c.allow || c.allow != "" && got[0].Detail != "to allow it, type: allow "+c.allow {
			t.Errorf("%s:%d: %+v, want allow %q", c.d.Host, c.d.Port, got, c.allow)
		}
	}
	// A request that is no download, to a host that is open for downloads, would send something.
	var ev events
	g := New(Config{Strict: true, Alarm: ev.raise, Hides: hides, Policy: mustPolicy(t, PolicyConfig{PublicGitHub: true})})
	g.NotADownload(Destination{Host: "api.github.com", Port: 443})
	g.HeldBack(Destination{Host: "files.test", Port: 443})
	if got := ev.all(); len(got) != 2 || got[0].Allow != "" || got[1].Allow != "" {
		t.Errorf("%+v", got)
	}
}

// Where GitHub is open for downloads, TLS to port 443 goes to the inspector,
// which looks at each request, and nothing else gets anywhere: what is blocked
// says what is open there. Without an inspector nobody could look, so all is.
func TestOnlyTLSToGitHub(t *testing.T) {
	for _, c := range []struct {
		name, host string
		port       uint16
		sent       string
		blind, in  bool
		hint       string
	}{
		{name: "TLS", host: "github.com", port: 443, sent: clientHello, in: true},
		{name: "TLS to the API", host: "api.github.com", port: 443, sent: clientHello, in: true},
		{name: "nobody looks", host: "github.com", port: 443, sent: clientHello, blind: true, hint: "allow github.com"},
		{name: "in clear", host: "github.com", port: 80, sent: "GET / HTTP/1.1\r\n\r\n", hint: "allow github.com"},
		{name: "in clear on the port for TLS", host: "github.com", port: 443, sent: "GET / HTTP/1.1\r\n\r\n", hint: "allow github.com"},
		{name: "a protocol that nobody knows", host: "github.com", port: 443, sent: "\x01\x02\x03 binary", hint: "allow github.com"},
		{name: "SSH", host: "github.com", port: 22, sent: "SSH-2.0-OpenSSH_9.6\r\n", hint: "allow github.com:22"},
		{name: "TLS on another port", host: "github.com", port: 8443, sent: clientHello, hint: "allow github.com:8443"},
		{name: "another host of GitHub's", host: "uploads.github.com", port: 443, sent: clientHello, hint: "allow uploads.github.com"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var ev events
			inspected := make(chan Destination, 1)
			o := harnessOpts{strict: true, alarm: ev.raise, policy: PolicyConfig{PublicGitHub: true},
				inspect: func(c net.Conn, d Destination, _ Kind) { inspected <- d; c.Close() }}
			if c.blind {
				o.inspect = nil
			}
			h := newGW(t, o)
			h.realHost(c.host)
			conn := h.connect(t, netip.AddrPortFrom(h.lookup(t, c.host), c.port))
			io.WriteString(conn, c.sent)
			closedWithoutData(t, conn)
			if got := len(inspected) == 1; got != c.in {
				t.Errorf("inspected: %v", got)
			}
			es := ev.all()
			if c.in {
				if len(es) != 0 {
					t.Errorf("the console is told %+v", es)
				}
				return
			}
			if len(es) != 1 || es[0].Detail != "to allow it, type: "+c.hint || strings.HasSuffix(es[0].Kind, OnlyDownloads) != (c.host == "github.com") {
				t.Errorf("the console is told %+v", es)
			}
		})
	}
}

// A client that is only slow, as on a busy machine, is not taken for one that
// waits for the server to speak, and blocked with a word about databases.
// Where such a one is let through, it doesn't pay for that.
func TestSlowClientIsNotBlocked(t *testing.T) {
	var ev events
	inspected := make(chan Kind, 1)
	mail := startUpstream(t, greeter)
	h := newGW(t, harnessOpts{strict: true, alarm: ev.raise, sniff: time.Millisecond,
		policy:  PolicyConfig{Allow: []string{"web.test:*", "mail.test:*"}, Uninspected: []string{"mail.test"}},
		inspect: func(c net.Conn, _ Destination, k Kind) { inspected <- k; c.Close() },
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", mail.port))
		}})
	h.mu.Lock() // strict mode dials no loopback address
	h.hosts["web.test"], h.hosts["mail.test"] = v4(10, 9, 9, 9), v4(10, 9, 9, 9)
	h.mu.Unlock()
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "web.test"), 443))
	time.Sleep(200 * time.Millisecond)
	io.WriteString(c, clientHello)
	select {
	case k := <-inspected:
		if k != KindTLS || len(ev.all()) != 0 {
			t.Errorf("inspected as %v; the console was told %+v", k, ev.all())
		}
	case <-time.After(20 * time.Second):
		t.Errorf("not inspected; the console was told %+v", ev.all())
	}

	c = h.connect(t, netip.AddrPortFrom(h.lookup(t, "mail.test"), 25))
	c.SetDeadline(time.Now().Add(patience / 2))
	if b, err := io.ReadAll(io.LimitReader(c, 3)); string(b) != "220" {
		t.Errorf("the server's greeting: %q, %v", b, err)
	}
}

// Nor is one that is slow to speak to an uninspected host taken for a protocol the
// proxy doesn't know, where the port says that the client speaks first: a login's
// marker would go to the server as it is.
func TestSlowClientOfAnUninspectedHost(t *testing.T) {
	got := make(chan Kind, 1)
	login := func(k Kind) func(net.Conn, Destination, string) {
		return func(c net.Conn, _ Destination, _ string) { got <- k; c.Close() }
	}
	h := newGW(t, harnessOpts{strict: true, sniff: time.Millisecond, postgres: login(KindPostgres), redis: login(KindRedis),
		policy:  PolicyConfig{Allow: []string{"db.test:*"}, Uninspected: []string{"db.test"}},
		inspect: func(c net.Conn, _ Destination, k Kind) { got <- k; c.Close() },
		dial:    func(context.Context, string, string) (net.Conn, error) { got <- KindRaw; return nil, io.EOF }})
	h.mu.Lock()
	h.hosts["db.test"] = v4(10, 9, 9, 9)
	h.mu.Unlock()
	for _, c := range []struct {
		port  uint16
		first string
		want  Kind
	}{
		{5432, "\x00\x00\x00\x08\x04\xd2\x16\x2f", KindPostgres},
		{6379, "*1\r\n$4\r\nPING\r\n", KindRedis},
		{443, clientHello, KindTLS},
		{80, "GET / HTTP/1.1\r\n\r\n", KindHTTP},
	} {
		conn := h.connect(t, netip.AddrPortFrom(h.lookup(t, "db.test"), c.port))
		time.Sleep(200 * time.Millisecond)
		io.WriteString(conn, c.first)
		if k := <-got; k != c.want {
			t.Errorf("port %d: taken for %v, want %v", c.port, k, c.want)
		}
	}
}

// A name is the sandbox's text: nothing of it reaches the console but
// letters, digits and the signs of a name, cut to a length, and only so
// many destinations are told at all.
func TestBlockedNoticeUntrusted(t *testing.T) {
	var ev events
	g := New(Config{Alarm: ev.raise, Policy: mustPolicy(t, PolicyConfig{})})
	g.blocked(Destination{Host: "evil\x1b[2J\r\n12:00:00 ALARM forged.test", Port: 443}, "r", "")
	g.blocked(Destination{Host: strings.Repeat("a", 500) + ".test", Port: 443}, "r", "")
	got := ev.all()
	if len(got) != 2 || strings.ContainsAny(got[0].Dest, "\x1b\r\n []") || !strings.HasPrefix(got[0].Dest, "evil") || len(got[1].Dest) > maxName+len("…:443") {
		t.Fatalf("%+v", got)
	}
	// Nor does a name answer one of the console's questions, or look like
	// another's by how it begins; none of these comes with a command to type.
	for host, want := range map[string]string{
		"type-approve-0-now.registry.test":                        "type-(misleading)-now.registry.test:443",
		"Approve.0.registry.test":                                 "(misleading).registry.test:443",
		strings.Repeat("deny0.", 40) + "x.test":                   "….(misleading).x.test:443",
		"registry.npmjs.org." + strings.Repeat("a", 90) + ".test": strings.Repeat("a", 90) + ".test:443",
	} {
		var ev events
		g := New(Config{Alarm: ev.raise, Policy: mustPolicy(t, PolicyConfig{})})
		g.notAllowed(Destination{Host: host, Port: 443})
		got := ev.all()
		if len(got) != 1 || !strings.HasSuffix(got[0].Dest, strings.TrimPrefix(want, "…")) || answerRE.MatchString(got[0].Dest+got[0].Detail) ||
			strings.HasPrefix(got[0].Dest, "registry") || strings.Contains(got[0].Detail, "type: allow") || len(got[0].Dest) > maxName+len("…:443") {
			t.Errorf("%s: %+v", host, got)
		}
	}
	for i := range 1000 {
		g.blocked(Destination{Host: fmt.Sprintf("h%d.test", i), Port: 443}, "r", "")
	}
	got = ev.all()
	if len(got) != maxTold+1 || !strings.Contains(got[maxTold].Kind, "not shown") || got[maxTold].Dest != "" {
		t.Fatalf("%d notices, the last %+v", len(got), got[len(got)-1])
	}
	// Later, a destination that is still blocked is told again.
	g.mu.Lock()
	for k := range g.told {
		g.told[k] = time.Now().Add(-retell)
	}
	g.mu.Unlock()
	g.blocked(Destination{Host: "h1.test", Port: 443}, "r", "")
	if got = ev.all(); len(got) != maxTold+2 || got[maxTold+1].Dest != "h1.test:443" {
		t.Fatalf("after a while: %d notices", len(got))
	}
}

func mustPolicy(t *testing.T, c PolicyConfig) *Policy {
	t.Helper()
	p, err := ParsePolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// allow on the console: the policy's own validation, an allow entry and
// nothing else, safe beside connections that read the policy.
func TestPolicyAllowLive(t *testing.T) {
	p := mustPolicy(t, PolicyConfig{Allow: []string{"example.com"}})
	for _, bad := range []string{"", "*", "nodots", "example.com:0", "example.com:https", "exa mple.com", "example.com/x", "evil\x1b[2J.test",
		"api.anthropic.com", "claude.ai:443", "http://example.com"} {
		if err := p.Allow(bad); err == nil {
			t.Errorf("%q was allowed", bad)
		}
	}
	if p.Allowed("api.anthropic.com", 443) || p.Uninspected("example.com") || p.Passthrough("example.com") {
		t.Fatal("a refused entry changed the policy")
	}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(2)
		go func() { defer wg.Done(); p.Allowed("github.com", 443) }()
		go func() {
			defer wg.Done()
			if err := p.Allow(fmt.Sprintf("h%d.example:8443", i)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := p.Allow("GitHub.com"); err != nil {
		t.Fatal(err)
	}
	if !p.Allowed("github.com", 443) || !p.Allowed("github.com", 80) || p.Allowed("github.com", 22) || !p.Allowed("h7.example", 8443) || p.Allowed("h7.example", 443) {
		t.Fatal("the allow list is not what was typed")
	}
	// Still an allow entry only.
	if p.Uninspected("github.com") || p.Passthrough("github.com") || p.DataHost("github.com") || p.Allowed("api.anthropic.com", 443) {
		t.Fatal("allow widened something else")
	}
}
