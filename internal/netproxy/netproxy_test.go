package netproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/testkit"
)

func TestFromEnv(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want Settings
	}{
		{nil, Settings{}},
		{map[string]string{"HTTP_PROXY": "http://p:1", "NO_PROXY": "a.example"}, Settings{NoProxy: "a.example"}},
		{map[string]string{"https_proxy": " http://p:1 ", "no_proxy": "a.example"}, Settings{URL: "http://p:1", NoProxy: "a.example"}},
		{map[string]string{"HTTPS_PROXY": "http://p:1", "https_proxy": "http://q:1"}, Settings{URL: "http://p:1"}},
	} {
		if got := FromEnv(func(k string) string { return c.env[k] }); got != c.want {
			t.Errorf("%v: %+v, want %+v", c.env, got, c.want)
		}
	}
}

func TestCovers(t *testing.T) {
	for _, c := range []struct {
		noProxy, host string
		port          uint16
		want          bool
	}{
		{"", "api.example.com", 443, true},
		{"", "10.1.2.3", 6443, true},
		{"", "localhost", 443, false},
		{"", "LOCALHOST.", 443, false},
		{"", "127.0.0.2", 443, false},
		{"", "::1", 443, false},
		{"*", "api.example.com", 443, false},
		{"localhost,127.0.0.1", "api.example.com", 443, true},
		{"example.com", "example.com", 443, false},
		{"example.com", "API.Example.com.", 443, false},
		{"example.com", "badexample.com", 443, true},
		{"example.com", "example.com.evil.test", 443, true},
		{".example.com", "api.example.com", 443, false},
		{".example.com", "example.com", 443, true},
		{"*.example.com", "api.example.com", 443, false},
		{"*.example.com", "example.com", 443, true},
		{"a.test, Example.COM b.test", "b.test", 443, false},
		{"a.test, Example.COM b.test", "api.example.com", 443, false},
		{"example.com:8443", "example.com", 8443, false},
		{"example.com:8443", "example.com", 443, true},
		{"10.0.0.0/8", "10.1.2.3", 443, false},
		{"10.0.0.0/8", "11.1.2.3", 443, true},
		{"10.0.0.0/8", "10.example.com", 443, true},
		{"10.1.2.3", "10.1.2.3", 443, false},
		{"10.1.2.3", "::ffff:10.1.2.3", 443, false},
		{"10.1.2.3:443", "10.1.2.3", 6443, true},
		{"[2001:db8::1]:443", "2001:db8::1", 443, false},
		{"2001:db8::/32", "2001:db8::1", 443, false},
		{",, .,", "api.example.com", 443, true},
	} {
		p, err := New(Settings{URL: "http://proxy.example:3128", NoProxy: c.noProxy}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Covers(c.host, c.port); got != c.want {
			t.Errorf("NO_PROXY=%q, %s:%d: through the proxy %v, want %v", c.noProxy, c.host, c.port, got, c.want)
		}
	}
	if (*Proxy)(nil).Covers("api.example.com", 443) {
		t.Error("a network without a proxy has one")
	}
}

func TestNew(t *testing.T) {
	for url, addr := range map[string]string{
		"http://proxy.example:3128": "proxy.example:3128", "proxy.example:3128": "proxy.example:3128", "http://proxy.example": "proxy.example:80",
		"https://proxy.example/": "proxy.example:443", "HTTP://me:it@[::1]:3128": "[::1]:3128", "http://me:p%40ss%23@proxy.example:3128": "proxy.example:3128",
	} {
		if p, err := New(Settings{URL: url}, nil, nil); err != nil || p.Addr() != addr {
			t.Errorf("%s: %v, %v", url, p, err)
		}
	}
	password := testkit.Entropy(12, 3)
	for _, url := range []string{"socks5://me:" + password + "@proxy.example:1080", "http://me:" + password + "#1@proxy.example:3128",
		"http://me:" + password + "@", "http://me:" + password + "%zz@proxy.example:3128", "://" + password} {
		if _, err := New(Settings{URL: url}, nil, nil); err == nil {
			t.Errorf("%s: accepted", url)
		} else if strings.Contains(err.Error(), password) {
			t.Errorf("the error shows the password: %v", err)
		}
	}
}

// echo is a server that a tunnel leads to.
func echo(t *testing.T) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello "+r.Host) }))
	t.Cleanup(srv.Close)
	return srv
}

// get asks the server at addr through p.
func get(t *testing.T, p *Proxy, roots *x509.CertPool, addr string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := p.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: "example.com", RootCAs: roots})
	io.WriteString(tc, "GET / HTTP/1.0\r\nHost: there\r\n\r\n")
	b, err := io.ReadAll(tc)
	_, body, _ := strings.Cut(string(b), "\r\n\r\n")
	return body, err
}

func pool(srv *httptest.Server) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(srv.Certificate())
	return p
}

func TestTunnel(t *testing.T) {
	srv := echo(t)
	password := testkit.Entropy(12, 4) + "%2F"
	np := testkit.StartNetProxy(t, map[string]string{"example.com": srv.Listener.Addr().String()}, "me:"+strings.TrimSuffix(password, "%2F")+"/")
	dial := (&net.Dialer{}).DialContext
	as := func(login string) *Proxy {
		p, err := New(Settings{URL: "http://" + login + np.Listener.Addr().String(), NoProxy: "direct.example"}, dial, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got, err := get(t, as("me:"+password+"@"), pool(srv), "example.com:443"); err != nil || got != "hello there" {
		t.Errorf("through the proxy: %q, %v", got, err)
	}
	if got := np.Asked(); len(got) != 1 || got[0] != "example.com:443" {
		t.Errorf("the proxy was asked for %q", got)
	}
	for _, c := range []struct {
		login, addr string
		status      Refused
		hint        string
	}{
		{"", "example.com:443", 407, "NAME:PASSWORD"},
		{"me:other@", "example.com:443", 407, "NAME:PASSWORD"},
		{"me:" + password + "@", "forbidden.example:443", 403, "decides"},
		{"me:" + password + "@", "unknown.example:443", 502, "doesn't reach"},
	} {
		_, err := get(t, as(c.login), pool(srv), c.addr)
		var refused Refused
		if !errors.As(err, &refused) || refused != c.status || !strings.Contains(refused.Hint(), c.hint) {
			t.Errorf("%s as %q: %v (%s), want a refusal with %d", c.addr, c.login, err, refused.Hint(), c.status)
		}
	}
	// A host the proxy isn't for is dialed as ever.
	asked := len(np.Asked())
	if got, err := get(t, as(""), pool(srv), srv.Listener.Addr().String()); err != nil || got != "hello there" || len(np.Asked()) != asked {
		t.Errorf("a direct host: %q, %v; the proxy was asked for %q", got, err, np.Asked()[asked:])
	}
}

// A proxy that is itself reached over TLS is verified.
func TestTunnelOverTLS(t *testing.T) {
	srv := echo(t)
	np := testkit.StartNetProxy(t, map[string]string{"example.com": srv.Listener.Addr().String()}, "")
	front := httptest.NewUnstartedServer(np.Config.Handler)
	front.StartTLS()
	t.Cleanup(front.Close)
	for _, c := range []struct {
		roots *x509.CertPool
		ok    bool
	}{{pool(front), true}, {x509.NewCertPool(), false}} {
		p, err := New(Settings{URL: "https://" + front.Listener.Addr().String()}, (&net.Dialer{}).DialContext, c.roots)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := get(t, p, pool(srv), "example.com:443"); (err == nil && got == "hello there") != c.ok {
			t.Errorf("trusted %v: %q, %v", c.ok, got, err)
		}
	}
	if n := len(np.Asked()); n != 1 {
		t.Errorf("the proxy was asked %d times, want once: nothing goes to one that isn't verified", n)
	}
}

// A proxy that says nothing, or something else, doesn't hold a connection up.
func TestTunnelBadProxy(t *testing.T) {
	for name, answer := range map[string]string{"silent": "", "not HTTP": "SSH-2.0-OpenSSH_9\r\n\r\n", "talks on": "HTTP/1.1 200 OK\r\n\r\nand more"} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				t.Cleanup(func() { c.Close() })
				http.ReadRequest(bufio.NewReader(c))
				io.WriteString(c, answer)
			}
		}()
		p, _ := New(Settings{URL: l.Addr().String()}, (&net.Dialer{}).DialContext, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		start := time.Now()
		c, err := p.DialContext(ctx, "tcp", "example.com:443")
		cancel()
		if err == nil {
			c.Close()
			t.Errorf("%s: connected", name)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// A proxy on the host's loopback is reached through the launcher's socket,
// and where that leads nowhere, by the name Docker Desktop has for the host.
func TestLoopbackProxy(t *testing.T) {
	srv := echo(t)
	np := testkit.StartNetProxy(t, map[string]string{"example.com": srv.Listener.Addr().String()}, "")
	_, port, _ := net.SplitHostPort(np.Listener.Addr().String())
	socket := filepath.Join(t.TempDir(), "s")
	var dialed []string
	p, err := New(Settings{URL: "http://localhost:" + port, Socket: socket}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, network+" "+addr)
		if addr == "host.docker.internal:"+port {
			addr = np.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Loopback() {
		t.Error("localhost isn't taken for the loopback")
	}
	if got, err := get(t, p, pool(srv), "example.com:443"); err != nil || got != "hello there" {
		t.Errorf("without the socket: %q, %v", got, err)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go http.Serve(l, np.Config.Handler)
	if got, err := get(t, p, pool(srv), "example.com:443"); err != nil || got != "hello there" {
		t.Errorf("through the socket: %q, %v", got, err)
	}
	if want := "unix " + socket + ",tcp host.docker.internal:" + port + ",unix " + socket; strings.Join(dialed, ",") != want {
		t.Errorf("dialed %q", dialed)
	}
}
