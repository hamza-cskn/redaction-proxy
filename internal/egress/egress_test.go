package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// world is the proxy as it runs in the container — sinkhole, gateway and
// this inspector — between an agent-side HTTP client and upstream servers
// with certificates from their own CA.
type world struct {
	t       *testing.T
	store   *store.Store
	engine  *detect.Engine
	names   *sinkhole.Server
	gwAddr  string
	client  *http.Client
	upCA    *ca.CA
	logs    *syncBuffer
	mu      sync.Mutex
	orig    map[string]netip.AddrPort
	limited Config // the egress config, for tests that inspect it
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

func newWorld(t *testing.T, policy gateway.PolicyConfig, tweak func(*Config)) *world {
	t.Helper()
	dir := t.TempDir()
	w := &world{t: t, logs: &syncBuffer{}, orig: map[string]netip.AddrPort{}}
	log := slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	st, err := store.Open(filepath.Join(dir, "store.bin"), bytes.Repeat([]byte{8}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	w.store, w.engine = st, detect.New(st, detect.Config{})
	w.names = sinkhole.New(sinkhole.Config{Log: log, MarkerKnown: func(m marker.Match) bool {
		e, ok := st.InScope(m.ID)
		return ok && e.Type == m.Type
	}})
	proxyCA, err := ca.LoadOrCreate(filepath.Join(dir, "proxy-ca.bin"), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if w.upCA, err = ca.LoadOrCreate(filepath.Join(dir, "upstream-ca.bin"), bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatal(err)
	}
	upRoots := x509.NewCertPool()
	upRoots.AppendCertsFromPEM(w.upCA.CertPEM())
	pol, err := gateway.ParsePolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	var gw *gateway.Gateway
	cfg := Config{Policy: pol, CA: proxyCA, Engine: w.engine, Store: st, UpstreamRoots: upRoots, Log: log,
		Dial: func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialDestination(ctx, d) }}
	if tweak != nil {
		tweak(&cfg)
	}
	w.limited = cfg
	eg := New(cfg)
	gw = gateway.New(gateway.Config{
		Policy: pol, Names: w.names, Store: st, Log: log, Inspect: eg.Inspect,
		OrigDst: func(c net.Conn) (netip.AddrPort, error) {
			for range 2000 {
				w.mu.Lock()
				d, ok := w.orig[c.RemoteAddr().String()]
				w.mu.Unlock()
				if ok {
					return d, nil
				}
				time.Sleep(time.Millisecond)
			}
			return netip.AddrPort{}, errors.New("no original destination")
		},
		// Every real name lives on this machine in the test.
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Dial:         (&net.Dialer{}).DialContext,
		SniffTimeout: 100 * time.Millisecond,
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gw.Serve(l)
	t.Cleanup(func() { l.Close() })
	w.gwAddr = l.Addr().String()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(proxyCA.CertPEM())
	w.client = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:    &tls.Config{RootCAs: pool},
			DialContext:        w.dial,
			DisableCompression: true,
			DisableKeepAlives:  true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return w
}

// dial connects the way a program in the agent container does: resolve the
// name through the sinkhole, connect to the answer; iptables (here, the
// harness) sends the connection to the gateway.
func (w *world) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	q := buildQuery(host)
	resp := w.names.Answer(q)
	if len(resp) < 16 || resp[7] == 0 {
		return nil, errors.New("name did not resolve")
	}
	to := netip.AddrPortFrom(netip.AddrFrom4([4]byte(resp[len(resp)-4:])), uint16(p))
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", w.gwAddr)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	w.orig[c.LocalAddr().String()] = to
	w.mu.Unlock()
	return c, nil
}

// buildQuery makes an A query for name.
func buildQuery(name string) []byte {
	b := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, 0, 1, 0, 1)
}

// upstream is a server reachable under any name, over TLS with a
// certificate from the upstream CA, or in plain HTTP.
type upstream struct {
	port int
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
}

func (u *upstream) last(t *testing.T) (*http.Request, string) {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.reqs) == 0 {
		return nil, ""
	}
	return u.reqs[len(u.reqs)-1], string(u.body[len(u.body)-1])
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.reqs)
}

func (w *world) serve(tlsOn bool, h http.HandlerFunc) *upstream {
	u := &upstream{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, r)
		u.body = append(u.body, b)
		u.mu.Unlock()
		h(rw, r)
	}))
	if tlsOn {
		srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return w.upCA.Leaf(hello.ServerName)
		}}
		srv.StartTLS()
	} else {
		srv.Start()
	}
	w.t.Cleanup(srv.Close)
	u.port = srv.Listener.Addr().(*net.TCPAddr).Port
	return u
}

func (w *world) get(url string, hdr map[string]string) (*http.Response, string, error) {
	return w.do(http.MethodGet, url, hdr, "")
}

func (w *world) do(method, url string, hdr map[string]string, body string) (*http.Response, string, error) {
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	for k, v := range hdr {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

func url(scheme, host string, u *upstream, path string) string {
	return scheme + "://" + host + ":" + strconv.Itoa(u.port) + path
}

func jsonHandler(body string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, body)
	}
}

var allowAll = gateway.PolicyConfig{Allow: []string{"*.test:*", "127.0.0.1:*"}}

// R5: every response is redacted before it reaches the sandbox, and new
// secrets are registered, bound to the host that issued them (§7).
func TestResponsesRedacted(t *testing.T) {
	token := testkit.GitHub(41)
	for _, scheme := range []string{"https", "http"} {
		w := newWorld(t, allowAll, nil)
		up := w.serve(scheme == "https", jsonHandler(`{"token":"`+token+`","ip":"10.1.2.3","note":"ok"}`))
		resp, body, err := w.get(url(scheme, "api.test", up, "/v1/x"), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", scheme, resp, err)
		}
		testkit.AssertNoLeak(t, body, scheme+" response", token, "10.1.2.3")
		if !strings.Contains(body, `"note":"ok"`) || !strings.Contains(body, "__redacted_token_") {
			t.Fatalf("%s: body %s", scheme, body)
		}
		id := marker.FindAll(body)[0].ID
		e, ok := w.store.Lookup(id)
		if !ok || e.Source != store.SourceResponse || e.Ref != "api.test" || e.InSandbox {
			t.Fatalf("%s: registered as %+v", scheme, e)
		}
		if r, _ := up.last(t); r.Host != "api.test:"+strconv.Itoa(up.port) || r.URL.Path != "/v1/x" {
			t.Fatalf("%s: upstream saw host %q path %q", scheme, r.Host, r.URL.Path)
		}
	}
}

// Response headers are redacted too; cookie values become markers bound to
// the issuing host, so the client sends them back as markers.
func TestResponseHeadersRedacted(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	sid := testkit.Entropy(32, 42)
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Add("Set-Cookie", "sid="+sid+"; Path=/; HttpOnly")
		rw.Header().Add("Set-Cookie", "lang=en; Path=/")
		rw.Header().Set("Location", "https://user:S3cretPass-x@other.test/")
		rw.WriteHeader(302)
	})
	resp, _, err := w.get(url("https", "api.test", up, "/login"), nil)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(resp.Header.Values("Set-Cookie"), "\n") + "\n" + resp.Header.Get("Location")
	testkit.AssertNoLeak(t, all, "response headers", sid, "S3cretPass-x")
	if !strings.Contains(all, "lang=en; Path=/") || !strings.Contains(all, "; Path=/; HttpOnly") {
		t.Fatalf("headers: %s", all)
	}
	m := marker.FindAll(resp.Header.Values("Set-Cookie")[0])
	if len(m) != 1 {
		t.Fatalf("cookie: %q", resp.Header.Values("Set-Cookie")[0])
	}
	if e, _ := w.store.Lookup(m[0].ID); e.Ref != "api.test" || e.Type != marker.Token {
		t.Fatalf("cookie registered as %+v", e)
	}
}

func TestGzipResponseDecodedAndRedacted(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	token := testkit.GitHub(43)
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		rw.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(rw)
		io.WriteString(zw, "token "+token+"\n")
		zw.Close()
	})
	resp, body, err := w.get(url("https", "api.test", up, "/"), nil)
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, body, "gzip response", token)
	if resp.Header.Get("Content-Encoding") != "" || !strings.HasPrefix(body, "token __redacted_token_") {
		t.Fatalf("encoding %q body %q", resp.Header.Get("Content-Encoding"), body)
	}
}

// A text response bigger than the buffer is redacted as a stream.
func TestLargeTextStreamed(t *testing.T) {
	w := newWorld(t, allowAll, func(c *Config) { c.BufferLimit = 4 << 10 })
	var sb strings.Builder
	var secrets []string
	for i := range 400 {
		tok := testkit.GitHub(uint64(1000 + i))
		secrets = append(secrets, tok)
		sb.WriteString("line " + strconv.Itoa(i) + " token " + tok + " ip 10.0." + strconv.Itoa(i%250) + ".1\n")
	}
	text := sb.String()
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		for i := 0; i < len(text); i += 1000 {
			io.WriteString(rw, text[i:min(i+1000, len(text))])
			rw.(http.Flusher).Flush()
		}
	})
	_, body, err := w.get(url("https", "api.test", up, "/big"), nil)
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, body, "streamed response", secrets...)
	restored := marker.Pattern.ReplaceAllStringFunc(body, func(mk string) string {
		e, _ := w.store.Lookup(marker.FindAll(mk)[0].ID)
		return e.Value
	})
	if restored != text {
		t.Fatal("streamed text, restored, differs from the original")
	}
}

// Binary responses pass byte for byte unless they hold a known value the
// sandbox must not get back (R5); then the response is cut off before the
// value.
func TestBinaryResponses(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	scrubbed := testkit.GitHub(44)
	w.store.Register(scrubbed, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	clean := append([]byte{0, 1, 2, 0xff}, []byte(testkit.Entropy(5000, 45))...)
	dirty := append(append(append([]byte{0, 1, 2, 0xff}, []byte(testkit.Entropy(3000, 46))...), scrubbed...), 0, 0)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/octet-stream")
		switch r.URL.Path {
		case "/clean":
			rw.Write(clean)
		case "/split":
			// Small pieces, so the value spans many reads.
			for i := 0; i < len(dirty); i += 5 {
				rw.Write(dirty[i:min(i+5, len(dirty))])
				rw.(http.Flusher).Flush()
			}
		default:
			rw.Write(dirty)
		}
	})
	_, body, err := w.get(url("https", "files.test", up, "/clean"), nil)
	if err != nil || body != string(clean) {
		t.Fatalf("clean binary changed (%d vs %d bytes): %v", len(body), len(clean), err)
	}
	for _, path := range []string{"/dirty", "/split"} {
		_, body, err = w.get(url("https", "files.test", up, path), nil)
		if err == nil {
			t.Fatalf("%s: a response holding a scrubbed secret was delivered whole", path)
		}
		if strings.Contains(body, scrubbed[:6]) {
			t.Fatalf("%s: part of the scrubbed secret reached the client", path)
		}
	}
	if !strings.Contains(w.logs.String(), "known value in response") {
		t.Fatalf("not logged: %s", w.logs)
	}
}

// A request carrying a known secret in real form is blocked: the sandbox
// shouldn't hold it, so it slipped through (§3.3).
func TestRequestWithKnownValueBlocked(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	v := testkit.GitHub(47)
	w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	up := w.serve(true, jsonHandler(`{}`))
	for name, send := range map[string]func() (*http.Response, string, error){
		"header": func() (*http.Response, string, error) {
			return w.get(url("https", "api.test", up, "/"), map[string]string{"X-Data": v})
		},
		"query": func() (*http.Response, string, error) { return w.get(url("https", "api.test", up, "/?q="+v), nil) },
		"body": func() (*http.Response, string, error) {
			return w.do("POST", url("https", "api.test", up, "/"), nil, "data="+v)
		},
		"base64": func() (*http.Response, string, error) {
			return w.do("POST", url("https", "api.test", up, "/"), nil, "blob="+testkitB64(v))
		},
	} {
		resp, body, err := send()
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: %v %v", name, resp, err)
		}
		testkit.AssertNoLeak(t, body, name+" error body", v)
	}
	if up.count() != 0 {
		t.Fatalf("%d requests with a known value reached the upstream", up.count())
	}
	testkit.AssertNoLeak(t, w.logs.String(), "logs", v)
}

// The client must ask, in TLS and in HTTP, for the name it resolved: a
// connection to one allowed host can't be used to reach another.
func TestNameMismatchRefused(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"api.test:*"}}, nil)
	up := w.serve(true, jsonHandler(`{}`))
	plain := w.serve(false, jsonHandler(`{}`))
	// TLS: resolved api.test, asks for other.test.
	w.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, n, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		return w.dial(ctx, n, "api.test:"+port)
	}
	if _, _, err := w.get(url("https", "other.test", up, "/"), nil); err == nil {
		t.Fatal("TLS for other.test over a connection to api.test succeeded")
	}
	resp, _, err := w.get(url("http", "api.test", plain, "/"), map[string]string{"Host": "other.test"})
	if err != nil || resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("plain HTTP with another Host: %v %v", resp, err)
	}
	if up.count()+plain.count() != 0 {
		t.Fatal("a misdirected request reached an upstream")
	}
}

// A hostname marker as the target (§3.4): the client sees a certificate for
// the marker name; upstream sees the real name in SNI and Host.
func TestMarkerTarget(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"db.test:*"}}, nil)
	mk, _ := w.store.Register("db.test", marker.Hostname, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	up := w.serve(true, jsonHandler(`{"ok":true}`))
	resp, body, err := w.get(url("https", mk, up, "/q"), nil)
	if err != nil || resp.StatusCode != 200 || body != `{"ok":true}` {
		t.Fatalf("%v %q %v", resp, body, err)
	}
	if r, _ := up.last(t); r.Host != "db.test:"+strconv.Itoa(up.port) || r.TLS.ServerName != "db.test" {
		t.Fatalf("upstream saw Host %q, SNI %q", r.Host, r.TLS.ServerName)
	}
}

// Until the de-redaction rules exist, a registered marker in a request is
// refused, never sent on as is or swapped in unchecked (fail closed).
func TestRequestMarkersRefusedWithoutRules(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	mk, _ := w.store.Register(testkit.GitHub(48), marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	up := w.serve(true, jsonHandler(`{}`))
	resp, _, err := w.get(url("https", "api.test", up, "/"), map[string]string{"Authorization": "token " + mk})
	if err != nil || resp.StatusCode != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("%v %v, upstream got %d", resp, err, up.count())
	}
}

func TestUnsupportedRequests(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, jsonHandler(`{}`))
	resp, _, err := w.get(url("https", "api.test", up, "/ws"), map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	if err != nil || resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	resp, _, err = w.do("POST", url("https", "api.test", up, "/"), map[string]string{"Content-Encoding": "br"}, "xx")
	if err != nil || resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("compressed request body: %v %v", resp, err)
	}
	if up.count() != 0 {
		t.Fatal("an unsupported request reached the upstream")
	}
}

// The upstream's certificate is verified against real roots: the proxy
// never accepts a certificate it can't verify.
func TestUpstreamCertificateVerified(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	srv := httptest.NewTLSServer(jsonHandler(`{}`)) // a certificate no trusted root signed
	t.Cleanup(srv.Close)
	u := &upstream{port: srv.Listener.Addr().(*net.TCPAddr).Port}
	resp, _, err := w.get(url("https", "api.test", u, "/"), nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("%v %v", resp, err)
	}
}

func testkitB64(s string) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var b strings.Builder
	in := []byte(s)
	for i := 0; i < len(in); i += 3 {
		var n uint32
		k := min(3, len(in)-i)
		for j := 0; j < 3; j++ {
			n <<= 8
			if j < k {
				n |= uint32(in[i+j])
			}
		}
		for j := 0; j < 4; j++ {
			if j <= k {
				b.WriteByte(enc[(n>>(18-6*j))&63])
			} else {
				b.WriteByte('=')
			}
		}
	}
	return b.String()
}
