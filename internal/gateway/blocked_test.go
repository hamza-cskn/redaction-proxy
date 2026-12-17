package gateway

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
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

// A blocked stand-in whose real entry allow would take is told under a
// number, with where its value was found: the console never has the real
// value, and the number gives back the entry that allows it. Nothing else
// is numbered.
func TestBlockedStandinNumbered(t *testing.T) {
	var ev events
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), bytes.Repeat([]byte{4}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	alias := func(value string) Destination {
		mk, err := st.Register(value, marker.IP, store.Origin{Source: store.SourceFile, Ref: ".kube/config"})
		if err != nil {
			t.Fatal(err)
		}
		a, ok := standin.For(st, marker.FindAll(mk)[0].ID, marker.IP, value, nil)
		if !ok {
			t.Fatalf("no stand-in for %s", value)
		}
		return Destination{Host: value, Port: 6443, Asked: a, Marker: true}
	}
	real := netip.AddrFrom4([4]byte{10, 20, 30, 40}).String()
	g := New(Config{Alarm: ev.raise, Policy: mustPolicy(t, PolicyConfig{}), Store: st, Strict: true,
		Origin: func(e store.Entry) string { return "first found in the file " + e.Ref }})
	g.notAllowed(alias(real))
	g.notAllowed(alias(netip.AddrFrom4([4]byte{127, 0, 0, 1}).String()))                        // never dialed
	g.notAllowed(Destination{Host: "api.anthropic.com", Port: 443, Asked: "x", Marker: true})   // Anthropic's
	g.notAllowed(Destination{Host: netip.AddrFrom4([4]byte{10, 9, 9, 9}).String(), Port: 6443}) // no stand-in
	got := ev.all()
	if len(got) != 4 {
		t.Fatalf("%d notices: %+v", len(got), got)
	}
	if d := got[0].Detail; !strings.HasSuffix(d, "type: allow #1") || !strings.Contains(d, "first found in the file .kube/config") ||
		strings.Contains(d+got[0].Dest+got[0].Kind, real) {
		t.Fatalf("the stand-in's notice: %+v", got[0])
	}
	for _, e := range got[1:] {
		if strings.Contains(e.Detail, "#") {
			t.Errorf("numbered: %+v", e)
		}
	}
	n, ok := g.Numbered(1)
	if !ok || n.Entry != real+":6443" {
		t.Fatalf("number 1: %+v %v", n, ok)
	}
	if e, ok := st.Lookup(n.ID); !ok || e.Value != real {
		t.Fatalf("number 1's value: %+v", e)
	}
	if err := g.cfg.Policy.Allow(n.Entry); err != nil || !g.cfg.Policy.Allowed(real, 6443) {
		t.Fatalf("the numbered entry: %v", err)
	}
	for _, bad := range []int{0, 2, -1} {
		if _, ok := g.Numbered(bad); ok {
			t.Errorf("number %d", bad)
		}
	}
	// Only so many are kept: the oldest go.
	g.mu.Lock()
	for i := range 2 * maxTold {
		g.number(Numbered{Entry: fmt.Sprintf("h%d.test", i)})
	}
	kept := len(g.numbered)
	g.mu.Unlock()
	if _, ok := g.Numbered(1); ok || kept != maxTold {
		t.Fatalf("%d kept, number 1 still there: %v", kept, ok)
	}
	if n, ok := g.Numbered(2*maxTold + 1); !ok || n.Entry != fmt.Sprintf("h%d.test", 2*maxTold-1) {
		t.Fatalf("the last: %+v %v", n, ok)
	}
}
