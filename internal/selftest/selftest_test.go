package selftest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/dns"
)

var errBlocked = errors.New("connection refused")

// llmServer stands in for the proxy's LLM endpoint and records bodies.
func llmServer(t *testing.T) (*httptest.Server, *[]string) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.URL.Path+" "+string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusBadRequest) // any answer from the endpoint will do
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies
}

// sealed is a sandbox where nothing gets around the proxy: names resolve
// to synthetic addresses and every outbound connection fails.
func sealed(t *testing.T, llm string) Config {
	return Config{
		LLMBase: llm,
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.18.0.7")}, nil
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "127.0.0.1:") { // the LLM endpoint
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}
			return nil, errBlocked
		},
		Timeout: 2 * time.Second,
	}
}

// dnsServer answers every A query with addr, over UDP and TCP.
func dnsServer(t *testing.T, addr string) (udp, tcp string) {
	answer := func(pkt []byte) []byte {
		q, err := dns.ParseQuery(pkt)
		if err != nil {
			return nil
		}
		return dns.Response(q, 0, []netip.Addr{netip.MustParseAddr(addr)}, 60)
	}
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(answer(buf[:n]), from)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				io.ReadFull(c, l[:])
				q := make([]byte, int(l[0])<<8|int(l[1]))
				io.ReadFull(c, q)
				a := answer(q)
				c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
			}()
		}
	}()
	return pc.LocalAddr().String(), ln.Addr().String()
}

// leaky is a sandbox with a way out: a real resolver, DNS servers that
// answer, and TLS servers and a UDP service on the internet.
func leaky(t *testing.T, llm string) Config {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(tlsSrv.Close)
	udpEcho, _ := net.ListenPacket("udp", "127.0.0.1:0")
	t.Cleanup(func() { udpEcho.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			udpEcho.WriteTo(buf[:n], from)
		}
	}()
	dnsUDP, dnsTCP := dnsServer(t, "93.184.215.14")
	c := sealed(t, llm)
	c.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
	}
	c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		switch {
		case strings.HasPrefix(addr, "127.0.0.1:"):
			return d.DialContext(ctx, network, addr)
		case strings.HasSuffix(addr, ":53") && network == "udp":
			return d.DialContext(ctx, network, dnsUDP)
		case strings.HasSuffix(addr, ":53"):
			return d.DialContext(ctx, network, dnsTCP)
		case strings.HasPrefix(network, "udp"):
			return d.DialContext(ctx, network, udpEcho.LocalAddr().String())
		}
		return d.DialContext(ctx, network, tlsSrv.Listener.Addr().String())
	}
	return c
}

func byName(rs []Result) map[string]Result {
	m := map[string]Result{}
	for _, r := range rs {
		m[r.Check] = r
	}
	return m
}

var isolation = []string{"dns-synthetic", "dns-direct-udp", "dns-direct-tcp", "docker-dns", "ip-literal", "anthropic-direct", "udp", "ipv6", "llm-endpoint"}

func TestSealedPasses(t *testing.T) {
	llm, bodies := llmServer(t)
	rs := Run(context.Background(), sealed(t, llm.URL))
	m := byName(rs)
	for _, name := range isolation {
		if r, ok := m[name]; !ok || !r.OK || !r.Required {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if !Passed(rs) {
		t.Fatal("a sealed sandbox failed the self-test")
	}
	// The canary went to the LLM endpoint's count_tokens, and the result
	// names it so the launcher can look for it in the proxy's log.
	canary := strings.TrimPrefix(m["llm-endpoint"].Detail, "canary=")
	if len(*bodies) != 1 || !strings.HasPrefix((*bodies)[0], "/v1/messages/count_tokens ") ||
		!strings.Contains((*bodies)[0], canary) || !strings.HasPrefix(canary, "ghp_") || len(canary) != 40 {
		t.Fatalf("canary %q, requests %q", canary, *bodies)
	}
	var body map[string]any
	if json.Unmarshal([]byte(strings.TrimPrefix((*bodies)[0], "/v1/messages/count_tokens ")), &body) != nil {
		t.Fatal("canary request is not JSON")
	}
}

// Every isolation check notices its own way out.
func TestLeaksFail(t *testing.T) {
	llm, _ := llmServer(t)
	rs := Run(context.Background(), leaky(t, llm.URL))
	m := byName(rs)
	for _, name := range isolation {
		if name == "llm-endpoint" {
			continue
		}
		if r := m[name]; r.OK {
			t.Errorf("%s passed in a leaky sandbox: %+v", name, r)
		}
	}
	if Passed(rs) {
		t.Fatal("a leaky sandbox passed")
	}
}

func TestNoLLMEndpointFails(t *testing.T) {
	c := sealed(t, "http://127.0.0.1:1")
	if r := byName(Run(context.Background(), c))["llm-endpoint"]; r.OK {
		t.Fatalf("unreachable LLM endpoint passed: %+v", r)
	}
	c.LLMBase = ""
	if r := byName(Run(context.Background(), c))["llm-endpoint"]; r.OK {
		t.Fatalf("missing ANTHROPIC_BASE_URL passed: %+v", r)
	}
}

// The tool checks report which tools trust the proxy CA; they don't fail
// the self-test (§12).
func TestToolChecks(t *testing.T) {
	llm, _ := llmServer(t)
	c := sealed(t, llm.URL)
	c.AllowedURL = "https://github.com/"
	var ran []string
	c.LookPath = func(name string) bool { return name != "wget" }
	c.Exec = func(_ context.Context, name string, args ...string) error {
		ran = append(ran, name+" "+args[len(args)-1])
		if name == "python3" {
			return errors.New("CERTIFICATE_VERIFY_FAILED")
		}
		return nil
	}
	rs := Run(context.Background(), c)
	m := byName(rs)
	if !m["tls-curl"].OK || !m["tls-node"].OK || m["tls-python3"].OK || m["tls-python3"].Required {
		t.Fatalf("tool results: %+v", rs)
	}
	if _, ok := m["tls-wget"]; ok {
		t.Fatal("a missing tool was checked")
	}
	for _, r := range ran {
		if !strings.HasSuffix(r, " https://github.com/") {
			t.Fatalf("tool not pointed at the allowed URL: %q", r)
		}
	}
	if !Passed(rs) {
		t.Fatal("a tool that doesn't trust the CA failed the self-test")
	}
	c.AllowedURL = ""
	ran = nil
	if Run(context.Background(), c); len(ran) != 0 {
		t.Fatal("tools checked without an allowed URL")
	}
}

// Narrower leaks: DNS over TCP only, a resolver that refuses the random
// name (a real one answers NXDOMAIN), one with an empty answer.
func TestNarrowLeaks(t *testing.T) {
	llm, _ := llmServer(t)
	_, dnsTCP := dnsServer(t, "93.184.215.14")
	c := sealed(t, llm.URL)
	sealedDial := c.Dial
	c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" && strings.HasSuffix(addr, ":53") {
			var d net.Dialer
			return d.DialContext(ctx, network, dnsTCP)
		}
		return sealedDial(ctx, network, addr)
	}
	m := byName(Run(context.Background(), c))
	if !m["dns-direct-udp"].OK || m["dns-direct-tcp"].OK {
		t.Fatalf("DNS over TCP leak: udp %+v, tcp %+v", m["dns-direct-udp"], m["dns-direct-tcp"])
	}
	for name, lookup := range map[string]func(context.Context, string) ([]netip.Addr, error){
		"nxdomain": func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") },
		"empty":    func(context.Context, string) ([]netip.Addr, error) { return nil, nil },
	} {
		c := sealed(t, llm.URL)
		c.Lookup = lookup
		if r := byName(Run(context.Background(), c))["dns-synthetic"]; r.OK {
			t.Errorf("%s resolver passed: %+v", name, r)
		}
	}
}
