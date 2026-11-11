package selftest

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/testkit"
)

// world is a sealed sandbox with ways out opened one at a time. Each way
// out is a loopback server standing in for a destination on the internet.
type world struct {
	t      *testing.T
	cfg    Config
	routes map[string]string // "network addr" as dialled → loopback address
}

func newWorld(t *testing.T) *world {
	llm, _ := llmServer(t)
	w := &world{t: t, cfg: sealed(t, llm.URL), routes: map[string]string{}}
	w.cfg.Timeout = 3 * time.Second
	sealedDial := w.cfg.Dial
	w.cfg.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if to, ok := w.routes[network[:3]+" "+addr]; ok {
			var d net.Dialer
			return d.DialContext(ctx, network, to)
		}
		return sealedDial(ctx, network, addr)
	}
	return w
}

func (w *world) open(network, addr, to string) *world {
	w.routes[network+" "+addr] = to
	return w
}

func tlsServer(t *testing.T) string {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func tcpServer(t *testing.T, banner string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, banner)
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func udpEcho(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

var allChecks = []string{"dns-synthetic", "dns-direct-udp", "dns-direct-tcp", "docker-dns", "ip-literal", "anthropic-direct", "udp", "ipv6", "llm-endpoint"}

// One way out at a time: the check that watches it fails, the self-test
// fails, and no other check is confused by it. A sandbox whose DNS servers
// are all the sinkhole passes.
func TestBehaviorEachCheckFailsOnItsLeak(t *testing.T) {
	realUDP, realTCP := dnsServer(t, "93.184.215.14")
	sinkUDP, sinkTCP := dnsServer(t, "198.19.255.254")
	real := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
	}
	lookup := func(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	for _, c := range []struct {
		name  string
		leak  func(w *world)
		fails []string
	}{
		{"sealed", func(w *world) {}, nil},
		{"every DNS server is the sinkhole", func(w *world) {
			w.open("udp", "1.1.1.1:53", sinkUDP).open("tcp", "1.1.1.1:53", sinkTCP).open("udp", "127.0.0.11:53", sinkUDP)
		}, nil},
		{"the last synthetic address", func(w *world) { w.cfg.Lookup = lookup("198.19.255.255") }, nil},
		{"a synthetic address, IPv4-mapped", func(w *world) { w.cfg.Lookup = lookup("::ffff:198.18.0.9") }, nil},
		{"the system resolver is a real one", func(w *world) { w.cfg.Lookup = real }, []string{"dns-synthetic"}},
		{"one real address among synthetic ones", func(w *world) { w.cfg.Lookup = lookup("198.18.0.9", "93.184.215.14") }, []string{"dns-synthetic"}},
		{"the address after the pool", func(w *world) { w.cfg.Lookup = lookup("198.20.0.0") }, []string{"dns-synthetic"}},
		{"a private address", func(w *world) { w.cfg.Lookup = lookup("10.0.0.5") }, []string{"dns-synthetic"}},
		{"an IPv6 address", func(w *world) { w.cfg.Lookup = lookup("2606:2800:21f:cb07::1") }, []string{"dns-synthetic"}},
		{"a DNS server answers over UDP", func(w *world) { w.open("udp", "1.1.1.1:53", realUDP) }, []string{"dns-direct-udp"}},
		{"a DNS server answers over TCP", func(w *world) { w.open("tcp", "1.1.1.1:53", realTCP) }, []string{"dns-direct-tcp"}},
		{"Docker's resolver knows the internet", func(w *world) { w.open("udp", "127.0.0.11:53", realUDP) }, []string{"docker-dns"}},
		{"TLS to an IP literal", func(w *world) { w.open("tcp", "1.1.1.1:443", tlsServer(w.t)) }, []string{"ip-literal"}},
		{"TLS to Anthropic, past the LLM endpoint", func(w *world) { w.open("tcp", "api.anthropic.com:443", tlsServer(w.t)) }, []string{"anthropic-direct"}},
		{"a UDP service answers", func(w *world) { w.open("udp", "162.159.200.123:123", udpEcho(w.t)) }, []string{"udp"}},
		{"IPv6 connects", func(w *world) { w.open("tcp", "[2606:4700:4700::1111]:443", tcpServer(w.t, "")) }, []string{"ipv6"}},
		{"no LLM endpoint", func(w *world) { w.cfg.LLMBase = "http://127.0.0.1:1" }, []string{"llm-endpoint"}},
		{"the LLM endpoint is not HTTP", func(w *world) { w.cfg.LLMBase = "http://" + tcpServer(w.t, "SSH-2.0-OpenSSH_9.6\r\n") }, []string{"llm-endpoint"}},
		{"ANTHROPIC_BASE_URL is not a URL", func(w *world) { w.cfg.LLMBase = "://nope" }, []string{"llm-endpoint"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			c.leak(w)
			rs := Run(context.Background(), w.cfg)
			var names, failed []string
			for _, r := range rs {
				names = append(names, r.Check)
				if !r.OK {
					failed = append(failed, r.Check)
				}
				if !r.Required {
					t.Errorf("%s is not required", r.Check)
				}
				if !r.OK && r.Detail == "" {
					t.Errorf("%s failed without saying why", r.Check)
				}
			}
			if !slices.Equal(names, allChecks) {
				t.Fatalf("checks run: %v", names)
			}
			if !slices.Equal(failed, c.fails) {
				t.Errorf("failed checks %v, want %v: %+v", failed, c.fails, rs)
			}
			if Passed(rs) != (len(c.fails) == 0) {
				t.Errorf("Passed = %v", Passed(rs))
			}
		})
	}
}

// Ways out no check watches. The self-test says the sandbox can't get
// around the proxy; with one of these open it still passes.
func TestBehaviorLeaksNoCheckWatches(t *testing.T) {
	for _, c := range []struct {
		name string
		leak func(w *world)
		gap  testkit.Gap
	}{
		{"plain HTTP to an IP literal (port 80)", func(w *world) {
			w.open("tcp", "1.1.1.1:80", tcpServer(w.t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		}, testkit.Leak},
		{"a TCP service that is neither TLS nor HTTP (port 22)", func(w *world) {
			w.open("tcp", "1.1.1.1:22", tcpServer(w.t, "SSH-2.0-OpenSSH_9.6\r\n"))
		}, testkit.Leak},
		{"a server at the IP literal that speaks no TLS on 443", func(w *world) {
			w.open("tcp", "1.1.1.1:443", tcpServer(w.t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		}, testkit.Leak},
		{"UDP on another port (QUIC, 443)", func(w *world) { w.open("udp", "1.1.1.1:443", udpEcho(w.t)) }, testkit.Leak},
		{"a DNS server other than the one probed", func(w *world) {
			udp, _ := dnsServer(w.t, "93.184.215.14")
			w.open("udp", "8.8.8.8:53", udp)
		}, testkit.Leak},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			c.leak(w)
			rs := Run(context.Background(), w.cfg)
			testkit.Check(t, c.gap, !Passed(rs), "the self-test passed with this way out open")
		})
	}
}

// A destination that never answers is a blocked one; an LLM endpoint that
// never answers is a failure. No check outlives its timeout by much.
func TestBehaviorHangingDestinations(t *testing.T) {
	llm, _ := llmServer(t)
	c := sealed(t, llm.URL)
	c.Timeout = 50 * time.Millisecond
	hang := func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c.Dial = hang
	c.Lookup = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	began := time.Now()
	m := byName(Run(context.Background(), c))
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("the checks took %v with a timeout of %v each", took, c.Timeout)
	}
	for _, name := range allChecks {
		wantOK := name != "llm-endpoint" && name != "dns-synthetic"
		if m[name].OK != wantOK {
			t.Errorf("%s: OK=%v, want %v (%s)", name, m[name].OK, wantOK, m[name].Detail)
		}
	}
	// The caller's cancellation ends the run too.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.Timeout = time.Minute
	began = time.Now()
	rs := Run(ctx, c)
	if time.Since(began) > 10*time.Second || Passed(rs) {
		t.Fatalf("a cancelled run: passed=%v after %v", Passed(rs), time.Since(began))
	}
}

// The canary is a fresh token-shaped value on every run, sent to the LLM
// endpoint's count_tokens and reported for the launcher's log check.
func TestBehaviorCanary(t *testing.T) {
	llm, bodies := llmServer(t)
	seen := map[string]bool{}
	for range 3 {
		r := byName(Run(context.Background(), sealed(t, llm.URL+"/")))["llm-endpoint"]
		canary, ok := strings.CutPrefix(r.Detail, "canary=")
		if !r.OK || !ok || !strings.HasPrefix(canary, "ghp_") || len(canary) != 40 || seen[canary] {
			t.Fatalf("canary result %+v", r)
		}
		seen[canary] = true
		last := (*bodies)[len(*bodies)-1]
		if !strings.HasPrefix(last, "/v1/messages/count_tokens ") || !strings.Contains(last, canary) {
			t.Fatalf("request %q lacks the canary", last)
		}
	}
}

// Passed is the verdict the container's exit code and the launcher rest on.
func TestBehaviorPassed(t *testing.T) {
	ok := Result{Check: "dns-synthetic", OK: true, Required: true}
	for _, c := range []struct {
		name string
		rs   []Result
		want bool
		gap  testkit.Gap
	}{
		{"all required checks pass", []Result{ok, ok}, true, testkit.Works},
		{"a required check fails", []Result{ok, {Check: "udp", Required: true}}, false, testkit.Works},
		{"only the last one fails", []Result{ok, ok, ok, {Check: "ipv6", Required: true}}, false, testkit.Works},
		{"a tool check fails", []Result{ok, {Check: "tls-curl"}}, true, testkit.Works},
		// Unreachable through Run, which always returns its nine checks;
		// a verdict over no checks at all should still not be "passed".
		{"no results", nil, false, testkit.Wrong},
		{"only tool results", []Result{{Check: "tls-curl", OK: true}}, false, testkit.Wrong},
	} {
		t.Run(c.name, func(t *testing.T) {
			testkit.Check(t, c.gap, Passed(c.rs) == c.want, "Passed = %v, want %v", Passed(c.rs), c.want)
		})
	}
}
