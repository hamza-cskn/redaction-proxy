package egress

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/testkit"
)

// Behind a company's proxy (HTTPS_PROXY) the sandbox's HTTPS goes through
// that, which looks the names up itself. The gateway can't tell any more
// that a name was pointed at an address inside, so what is there has to
// show the name's certificate before it gets a byte of a request: a service
// of the network's own, with a certificate for its own name from a CA that
// is trusted too, and one that speaks no TLS, such as a cloud's metadata
// endpoint, get none.
func TestHTTPSThroughTheNetworksProxy(t *testing.T) {
	var gw *gateway.Gateway
	w := newWorld(t, allowAll, func(c *Config) {
		c.DialVerified = func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialVerified(ctx, d) }
	})
	token := testkit.GitHub(43)
	up := w.serve(true, jsonHandler(`{"token":"`+token+`","note":"ok"}`))
	addr := func(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

	var inside atomic.Int32
	count := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { inside.Add(1) })
	wiki := httptest.NewUnstartedServer(count)
	leaf, err := w.upCA.Leaf("wiki.corp.test")
	if err != nil {
		t.Fatal(err)
	}
	wiki.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	wiki.StartTLS()
	t.Cleanup(wiki.Close)
	metadata := httptest.NewServer(count)
	t.Cleanup(metadata.Close)

	np := testkit.StartNetProxy(t, map[string]string{"api.test": addr(up.port),
		"rebound.test": wiki.Listener.Addr().String(), "metadata.test": metadata.Listener.Addr().String()}, "")
	p, err := netproxy.New(netproxy.Settings{URL: np.URL, NoProxy: "direct.test"}, (&net.Dialer{}).DialContext, nil)
	if err != nil {
		t.Fatal(err)
	}
	gw = gateway.New(gateway.Config{Proxy: p, Dial: (&net.Dialer{}).DialContext,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}})

	port := strconv.Itoa(up.port)
	resp, body, err := w.get(endpoint("https", "api.test", up, "/v1/x"), nil)
	if err != nil || resp.StatusCode != 200 || !strings.Contains(body, `"note":"ok"`) || !strings.Contains(body, "__redacted_token_") {
		t.Fatalf("through the proxy: %v %v %q", resp, err, body)
	}
	testkit.AssertNoLeak(t, body, "the answer", token)
	if resp, _, err = w.get(endpoint("https", "direct.test", up, "/v1/x"), nil); err != nil || resp.StatusCode != 200 {
		t.Errorf("a host of NO_PROXY: %v %v", resp, err)
	}
	for _, name := range []string{"rebound.test", "metadata.test"} {
		if resp, body, err := w.get(endpoint("https", name, up, "/latest/meta-data"), nil); err != nil || resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s: %v %v %q", name, resp, err, body)
		}
	}
	if n := inside.Load(); n != 0 {
		t.Errorf("a service inside got %d requests", n)
	}
	w.wsDial("api.test", up, "/socket", nil)
	want := []string{"api.test:" + port, "rebound.test:" + port, "metadata.test:" + port, "api.test:" + port}
	if got := np.Asked(); !slices.Equal(got, want) {
		t.Errorf("the proxy was asked for %q, want %q", got, want)
	}

	// Nothing proves where HTTP in clear arrives: it stays off the proxy.
	clear := w.serve(false, func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, "in clear") })
	if resp, body, err = w.get(endpoint("http", "api.test", clear, "/"), nil); err != nil || body != "in clear" {
		t.Errorf("HTTP: %v %v %q", resp, err, body)
	}
	if got := np.Asked(); len(got) != len(want) {
		t.Errorf("the proxy was asked for %q for HTTP in clear", got[len(want):])
	}
}
