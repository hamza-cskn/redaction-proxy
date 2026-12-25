package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	neturl "net/url"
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
	"redactproxy/internal/netutil"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/standin"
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
	caPEM   []byte // the proxy CA certificate, as the agent's trust stores hold it

	storePath string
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
	return newSeededWorld(t, policy, tweak, nil)
}

// newSeededWorld runs seed on the store file before the proxy (container
// c1) opens it.
func newSeededWorld(t *testing.T, policy gateway.PolicyConfig, tweak func(*Config), seed func(path string, key []byte)) *world {
	t.Helper()
	dir := t.TempDir()
	w := &world{t: t, logs: &syncBuffer{}, orig: map[string]netip.AddrPort{}}
	log := slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if seed != nil {
		seed(filepath.Join(dir, "store.bin"), bytes.Repeat([]byte{8}, 32))
	}
	w.storePath = filepath.Join(dir, "store.bin")
	st, err := store.Open(w.storePath, bytes.Repeat([]byte{8}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	w.store, w.engine = st, detect.New(st, detect.Config{})
	w.names = sinkhole.New(sinkhole.Config{Log: log, MarkerKnown: func(m marker.Match) bool {
		e, ok := st.InScope(m.ID)
		return ok && e.Type == m.Type
	}, Find: func(s string) []marker.Match { return standin.FindAll(st, s) }})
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
	// The proxy writes its store after the client has its answer: the
	// test's directory is removed only once each connection is done.
	var open sync.WaitGroup
	var conns sync.Map
	gw = gateway.New(gateway.Config{
		Policy: pol, Names: w.names, Store: st, Log: log,
		Inspect: func(c net.Conn, d gateway.Destination, k gateway.Kind) {
			open.Add(1)
			defer open.Done()
			conns.Store(c, nil)
			defer conns.Delete(c)
			eg.Inspect(c, d, k)
		},
		OrigDst: func(c net.Conn) (netip.AddrPort, error) {
			for range 2000 {
				w.mu.Lock()
				d, ok := w.orig[c.RemoteAddr().String()]
				delete(w.orig, c.RemoteAddr().String()) // the next connection from this port goes elsewhere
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
		SniffTimeout: 10 * time.Second, // every client here speaks first, git on a busy machine after more than 100 ms
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gw.Serve(l)
	t.Cleanup(func() {
		l.Close()
		conns.Range(func(c, _ any) bool { c.(net.Conn).Close(); return true })
		done := make(chan struct{})
		go func() { open.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
		}
	})
	w.gwAddr = l.Addr().String()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(proxyCA.CertPEM())
	w.caPEM = proxyCA.CertPEM()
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
		r.Body = io.NopCloser(bytes.NewReader(b)) // the handler reads it again
		h(rw, r)
	}))
	if tlsOn {
		srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return w.upCA.Leaf(hello.ServerName)
		}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" {
				return nil, nil
			}
			leaf, err := w.upCA.Leaf("127.0.0.1") // reached by its address
			if err != nil {
				return nil, err
			}
			return &tls.Config{Certificates: []tls.Certificate{*leaf}}, nil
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

func endpoint(scheme, host string, u *upstream, path string) string {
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
		resp, body, err := w.get(endpoint(scheme, "api.test", up, "/v1/x"), nil)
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

// A base64 value that holds text, such as the kubeconfig a cloud API
// answers with, reaches the sandbox as base64 of the redacted text: the
// client decodes it and finds the server, and the token as a marker.
func TestResponseBase64TextStaysBase64(t *testing.T) {
	token := testkit.Entropy(48, 43)
	kubeconfig := "apiVersion: v1\nkind: Config\nclusters:\n- name: aks\n  cluster:\n    server: https://aks-1a2b.hcp.westeurope.azmk8s.io:443\n" +
		"users:\n- name: clusterUser\n  user:\n    token: " + token + "\n"
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, jsonHandler(`{"kubeconfigs":[{"name":"clusterUser","value":"`+base64.StdEncoding.EncodeToString([]byte(kubeconfig))+`"}]}`))
	resp, body, err := w.get(endpoint("https", "api.test", up, "/credential"), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	var out struct {
		Kubeconfigs []struct{ Value string }
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || len(out.Kubeconfigs) != 1 {
		t.Fatalf("body %s (%v)", body, err)
	}
	dec, err := base64.StdEncoding.DecodeString(out.Kubeconfigs[0].Value)
	if err != nil {
		t.Fatalf("the value is not base64: %s", body)
	}
	testkit.AssertNoLeak(t, body+string(dec), "response", token)
	if !strings.Contains(string(dec), "server: https://aks-1a2b.hcp.westeurope.azmk8s.io:443\n") || !strings.Contains(string(dec), "    token: __redacted_") {
		t.Errorf("decoded value:\n%s", dec)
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
	resp, _, err := w.get(endpoint("https", "api.test", up, "/login"), nil)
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
	resp, body, err := w.get(endpoint("https", "api.test", up, "/"), nil)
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
	_, body, err := w.get(endpoint("https", "api.test", up, "/big"), nil)
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, body, "streamed response", secrets...)
	restored := marker.Pattern.ReplaceAllStringFunc(standin.Markers(w.store, body), func(mk string) string {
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
	_, body, err := w.get(endpoint("https", "files.test", up, "/clean"), nil)
	if err != nil || body != string(clean) {
		t.Fatalf("clean binary changed (%d vs %d bytes): %v", len(body), len(clean), err)
	}
	for _, path := range []string{"/dirty", "/split"} {
		_, body, err = w.get(endpoint("https", "files.test", up, path), nil)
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
			return w.get(endpoint("https", "api.test", up, "/"), map[string]string{"X-Data": v})
		},
		"query": func() (*http.Response, string, error) { return w.get(endpoint("https", "api.test", up, "/?q="+v), nil) },
		"body": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "api.test", up, "/"), nil, "data="+v)
		},
		"base64": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "api.test", up, "/"), nil, "blob="+testkitB64(v))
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
	if _, _, err := w.get(endpoint("https", "other.test", up, "/"), nil); err == nil {
		t.Fatal("TLS for other.test over a connection to api.test succeeded")
	}
	resp, _, err := w.get(endpoint("http", "api.test", plain, "/"), map[string]string{"Host": "other.test"})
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
	resp, body, err := w.get(endpoint("https", mk, up, "/q"), nil)
	if err != nil || resp.StatusCode != 200 || body != `{"ok":true}` {
		t.Fatalf("%v %q %v", resp, body, err)
	}
	if r, _ := up.last(t); r.Host != "db.test:"+strconv.Itoa(up.port) || r.TLS.ServerName != "db.test" {
		t.Fatalf("upstream saw Host %q, SNI %q", r.Host, r.TLS.ServerName)
	}
}

// echoHandler answers with what it received, so tests see what left.
func echoHandler(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "text/plain")
	io.WriteString(rw, "auth="+r.Header.Get("Authorization")+"\nquery="+r.URL.Query().Get("q")+"\npath="+r.URL.Path+"\n")
}

// A password found in a URL has its signs in escapes there, and so has the marker's value.
// A program takes it from the URL and sends it without them; in a URL it keeps them.
func TestPasswordOfAURL(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, echoHandler)
	pw := "Zq7/" + testkit.Entropy(12, 50) + "@%4"
	inURL := url.PathEscape(pw)
	mk, _ := w.store.Register(inURL, marker.Password, store.Origin{Source: store.SourceFile, Rule: "url-password"})
	at := endpoint("https", "api.test", up, "/a?plain="+mk+"&db="+url.QueryEscape("postgres://app:")+mk+url.QueryEscape("@db.test/app"))
	resp, body, err := w.do("POST", at, map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("app:"+mk)), "Content-Type": "application/json"},
		`{"password":"`+mk+`","url":"postgres://app:`+mk+`@db.test/app"}`)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	r, sent := up.last(t)
	if _, got, _ := r.BasicAuth(); got != pw {
		t.Errorf("Basic: %q", got)
	}
	if q := r.URL.Query(); q.Get("plain") != pw || q.Get("db") != "postgres://app:"+inURL+"@db.test/app" {
		t.Errorf("query: %q", r.URL.RawQuery)
	}
	var got struct{ Password, URL string }
	if err := json.Unmarshal([]byte(sent), &got); err != nil || got.Password != pw || got.URL != "postgres://app:"+inURL+"@db.test/app" {
		t.Errorf("body %q: %v", sent, err)
	}
	testkit.AssertNoLeak(t, body, "echoed response", pw, inURL)
	testkit.AssertNoLeak(t, w.logs.String(), "logs", pw, inURL)
}

// Markers are de-redacted at egress (§3.3, R4): the upstream gets the real
// value, properly encoded for where it sits, and whatever it echoes comes
// back as the marker again (R5).
func TestMarkersDeRedacted(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	token := testkit.GitHub(49)
	tokMk, _ := w.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	pw := `pa"ss\w&rd 1/2`
	pwMk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Rule: "assignment"})
	up := w.serve(true, echoHandler)

	resp, body, err := w.do("POST", endpoint("https", "api.test", up, "/a/"+pwMk+"/b?q="+pwMk),
		map[string]string{"Authorization": "token " + tokMk, "Content-Type": "application/json"},
		`{"password":"`+pwMk+`","n":1}`)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	r, sent := up.last(t)
	if r.Header.Get("Authorization") != "token "+token {
		t.Fatalf("auth header: %q", r.Header.Get("Authorization"))
	}
	// The "/" in the value is escaped: it doesn't split the path.
	if r.URL.Query().Get("q") != pw || r.URL.Path != "/a/"+pw+"/b" || !strings.Contains(r.URL.EscapedPath(), "1%2F2") {
		t.Fatalf("url: path %q (%q) query %q", r.URL.Path, r.URL.EscapedPath(), r.URL.Query().Get("q"))
	}
	var got struct{ Password string }
	if err := json.Unmarshal([]byte(sent), &got); err != nil || got.Password != pw {
		t.Fatalf("JSON body %q: %v", sent, err)
	}
	testkit.AssertNoLeak(t, body, "echoed response", token, pw)
	if !strings.Contains(body, tokMk) {
		t.Fatalf("echo did not come back as the marker: %q", body)
	}
	testkit.AssertNoLeak(t, w.logs.String(), "logs", token, pw)
	if !strings.Contains(w.logs.String(), "marker de-redacted") {
		t.Fatalf("de-redaction not logged: %s", w.logs)
	}

	// Form bodies and Basic auth (git, curl user:pass@host) carry markers
	// encoded; they are decoded, de-redacted and encoded again.
	req, _ := http.NewRequest("POST", endpoint("https", "api.test", up, "/form"), strings.NewReader("pw="+pwMk+"&x=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("x-access-token", tokMk)
	if resp, err := w.client.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	r, sent = up.last(t)
	if u, p, ok := r.BasicAuth(); !ok || u != "x-access-token" || p != token {
		t.Fatalf("basic auth: %q %q", u, p)
	}
	if vals, _ := neturl.ParseQuery(sent); vals.Get("pw") != pw || vals.Get("x") != "1" {
		t.Fatalf("form body %q", sent)
	}
	// So does a registry's (docker login, npm's _auth): a plain user name.
	req, _ = http.NewRequest("GET", endpoint("https", "api.test", up, "/v2/"), nil)
	req.SetBasicAuth("deploy", tokMk)
	if resp, err := w.client.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if r, _ = up.last(t); r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("deploy:"+token)) {
		t.Fatalf("basic auth: %q", r.Header.Get("Authorization"))
	}
}

// A value learned as part of a URL's path (a webhook's) goes back into a
// path as the path it is: each segment escaped, the "/" between them
// kept, so the request reaches the path the URL named. Any other value
// stays one segment (TestMarkersDeRedacted).
func TestPathValuePutBackAsPath(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	hook := "T0" + testkit.Entropy(8, 61) + "/B0" + testkit.Entropy(8, 62) + "/" + testkit.Entropy(24, 63) + " x"
	hookMk, _ := w.store.Register(hook, marker.Token, store.Origin{Source: store.SourceFile, Rule: "slack-webhook"})
	up := w.serve(true, echoHandler)
	resp, _, err := w.do("POST", endpoint("https", "hooks.test", up, "/services/"+hookMk), map[string]string{"Content-Type": "application/json"}, `{"text":"done"}`)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	r, _ := up.last(t)
	if want := "/services/" + strings.ReplaceAll(hook, " ", "%20"); r.URL.EscapedPath() != want {
		t.Fatalf("path %q, want %q", r.URL.EscapedPath(), want)
	}
	// In a query it is one value, escaped whole.
	if resp, _, err = w.get(endpoint("https", "hooks.test", up, "/?q="+hookMk), nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if r, _ = up.last(t); r.URL.Query().Get("q") != hook || !strings.Contains(r.URL.RawQuery, "%2F") {
		t.Fatalf("query %q", r.URL.RawQuery)
	}
}

func TestMarkersRefused(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*", "api.github.com:*"}}, nil)
	token := testkit.GitHub(50)
	tokMk, _ := w.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	emailMk, _ := w.store.Register("alice@example.org", marker.Email, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	crlf, _ := w.store.Register("x\r\nX-Injected: 1", marker.Password, store.Origin{Source: store.SourceFile})
	up := w.serve(true, echoHandler)
	for name, send := range map[string]func() (*http.Response, string, error){
		// Public surfaces get markers in auth headers only (§6).
		"public surface body": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "api.github.com", up, "/gists"), nil, `{"content":"`+tokMk+`"}`)
		},
		// Personal data is never de-redacted (R6).
		"personal data": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "api.test", up, "/"), nil, "to="+emailMk)
		},
		// A value that would break the header apart.
		"header injection": func() (*http.Response, string, error) {
			return w.get(endpoint("https", "api.test", up, "/"), map[string]string{"X-Key": crlf})
		},
		// A marker in a binary body can't be rewritten safely.
		"binary body": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "api.test", up, "/"), map[string]string{"Content-Type": "application/octet-stream"}, "\x00\x01"+tokMk)
		},
	} {
		resp, body, err := send()
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: %v %v", name, resp, err)
		}
		testkit.AssertNoLeak(t, body, name, token, "alice@example.org")
	}
	if up.count() != 0 {
		t.Fatalf("%d refused requests reached the upstream", up.count())
	}
	// The same token in an auth header of the public surface is fine.
	resp, _, err := w.get(endpoint("https", "api.github.com", up, "/user"), map[string]string{"Authorization": "token " + tokMk})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("auth header to the public surface: %v %v", resp, err)
	}
}

// Paranoid mode: a provider's secret goes only to the provider's hosts.
func TestParanoidBinding(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Mode: gateway.ModeParanoid, Allow: []string{"*.test:*", "api.github.com:*"}}, nil)
	tokMk, _ := w.store.Register(testkit.GitHub(51), marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	up := w.serve(true, echoHandler)
	hdr := map[string]string{"Authorization": "token " + tokMk}
	if resp, _, err := w.get(endpoint("https", "api.github.com", up, "/user"), hdr); err != nil || resp.StatusCode != 200 {
		t.Fatalf("to its provider: %v %v", resp, err)
	}
	if resp, _, err := w.get(endpoint("https", "api.test", up, "/user"), hdr); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("to another host: %v %v", resp, err)
	}
}

// A repository secret (class 3) may leave in real form to its own host and
// field, and is blocked anywhere else (§9).
func TestRepositorySecretsInRealForm(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*", "api.github.com:*"}}, nil)
	token := testkit.GitHub(52)
	w.store.Register(token, marker.Token, store.Origin{Source: store.SourceSandbox, InSandbox: true, Rule: "github-token"})
	up := w.serve(true, echoHandler)
	hdr := map[string]string{"Authorization": "token " + token}
	if resp, _, err := w.get(endpoint("https", "api.github.com", up, "/user"), hdr); err != nil || resp.StatusCode != 200 {
		t.Fatalf("to its own host: %v %v", resp, err)
	}
	if resp, _, err := w.get(endpoint("https", "api.test", up, "/user"), hdr); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("to another host: %v %v", resp, err)
	}
}

// Only markers issued in this container are de-redacted (§4.1). A
// marker-shaped string the store doesn't know is plain text (D-80).
func TestMarkerScope(t *testing.T) {
	var foreign string
	w := newSeededWorld(t, allowAll, nil, func(path string, key []byte) {
		other, _ := store.Open(path, key, "c0")
		foreign, _ = other.Register(testkit.GitHub(53), marker.Token, store.Origin{Source: store.SourceFile})
		other.Flush()
	})
	up := w.serve(true, echoHandler)
	resp, _, err := w.get(endpoint("https", "api.test", up, "/"), map[string]string{"Authorization": "token " + foreign})
	if err != nil || resp.StatusCode != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("another container's marker: %v %v", resp, err)
	}
	unknown := marker.Format(marker.Token, strings.Repeat("ab", 16))
	resp, _, err = w.get(endpoint("https", "api.test", up, "/"), map[string]string{"Authorization": "token " + unknown})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("unregistered marker: %v %v", resp, err)
	}
	if r, _ := up.last(t); r.Header.Get("Authorization") != "token "+unknown {
		t.Fatalf("got %q", r.Header.Get("Authorization"))
	}
}

func TestUnsupportedRequests(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, jsonHandler(`{}`))
	resp, _, err := w.get(endpoint("https", "api.test", up, "/ws"), map[string]string{"Connection": "Upgrade", "Upgrade": "SPDY/3.1"})
	if err != nil || resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	resp, _, err = w.do("POST", endpoint("https", "api.test", up, "/"), map[string]string{"Content-Encoding": "br"}, "xx")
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
	var told []string
	w := newWorld(t, allowAll, func(c *Config) {
		c.Unreached = func(d gateway.Destination, err error) string {
			told = append(told, d.Host)
			return netutil.Why(err.Error())
		}
	})
	srv := httptest.NewTLSServer(jsonHandler(`{}`)) // a certificate no trusted root signed
	t.Cleanup(srv.Close)
	u := &upstream{port: srv.Listener.Addr().(*net.TCPAddr).Port}
	resp, body, err := w.get(endpoint("https", "api.test", u, "/"), nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("%v %v", resp, err)
	}
	// The sandbox is told why, and the console is told of which host.
	if !strings.Contains(string(body), "the host can't be reached: its certificate isn't trusted") || strings.Contains(string(body), "api.test") || len(told) != 1 || told[0] != "api.test" {
		t.Errorf("said %q, told of %q", body, told)
	}
	if strings.Contains(w.logs.String(), "api.test") {
		t.Errorf("the log holds the host's name: %s", w.logs)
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

// A blocked de-redaction is queued with its facts; once the user approves
// it between sessions, the same request goes through (§8).
func TestApprovalCycle(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Mode: gateway.ModeParanoid, Allow: []string{"*.test:*"}}, nil)
	pw := "Adm1n-" + testkit.Entropy(10, 55)
	pwMk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "assignment"})
	up := w.serve(true, echoHandler)
	req := func() int {
		resp, _, err := w.get(endpoint("https", "db.test", up, "/"), map[string]string{"Authorization": "Bearer " + pwMk})
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if req() != http.StatusForbidden || req() != http.StatusForbidden {
		t.Fatal("an unbound secret was de-redacted in paranoid mode")
	}
	p := w.store.Pending()
	if len(p) != 1 || p[0].Host != "db.test" || p[0].Position != "auth" || p[0].Type != marker.Password || p[0].Count != 2 {
		t.Fatalf("queue: %+v", p)
	}
	if err := w.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	if code := req(); code != 200 {
		t.Fatalf("approved request: status %d", code)
	}
	if r, _ := up.last(t); r.Header.Get("Authorization") != "Bearer "+pw {
		t.Fatalf("upstream got %q", r.Header.Get("Authorization"))
	}
	// The approval covers that field only.
	resp, _, _ := w.do("POST", endpoint("https", "db.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, pwMk)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approval for the auth field allowed the body: %d", resp.StatusCode)
	}
}

// A gzip request body is decoded, checked and de-redacted like any other,
// and sent on decoded.
func TestGzipRequestBody(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	scrubbed := testkit.GitHub(56)
	w.store.Register(scrubbed, marker.Token, store.Origin{Source: store.SourceFile})
	pw := "Pw-" + testkit.Entropy(12, 57)
	pwMk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile})
	up := w.serve(true, echoHandler)
	gz := func(s string) string {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		io.WriteString(zw, s)
		zw.Close()
		return b.String()
	}
	hdr := map[string]string{"Content-Encoding": "gzip", "Content-Type": "application/json"}
	resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/"), hdr, gz(`{"k":"`+scrubbed+`"}`))
	if err != nil || resp.StatusCode != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("gzip body with a scrubbed secret: %v %v", resp, err)
	}
	resp, _, err = w.do("POST", endpoint("https", "api.test", up, "/"), hdr, gz(`{"k":"`+pwMk+`"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("gzip body with a marker: %v %v", resp, err)
	}
	if r, body := up.last(t); body != `{"k":"`+pw+`"}` || r.Header.Get("Content-Encoding") != "" {
		t.Fatalf("upstream got %q (encoding %q)", body, r.Header.Get("Content-Encoding"))
	}
}
