package egress

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// auditSeen keeps everything the upstream received, as written on the wire
// where the server keeps that form.
type auditSeen struct {
	mu sync.Mutex
	b  strings.Builder
	n  int
}

func (s *auditSeen) handler(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.n++
	fmt.Fprintf(&s.b, "%s %s host=%s\n%v\n%v\n%s\n", r.Method, r.RequestURI, r.Host, r.Header, r.Trailer, body)
	s.mu.Unlock()
	rw.Header().Set("Content-Type", "application/json")
	io.WriteString(rw, `{}`)
}

func (s *auditSeen) take() (string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, n := s.b.String(), s.n
	s.b.Reset()
	s.n = 0
	return out, n
}

// auditArrived reports whether wire, the secret as the client wrote it,
// reached the upstream. Header names change case on the way.
func auditArrived(seen, wire string) bool {
	_, ok := testkit.FindLeak(strings.ToLower(seen), strings.ToLower(wire))
	return ok
}

func auditPercent(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func auditUnicodeEscapes(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		fmt.Fprintf(&b, `\u%04x`, c)
	}
	return b.String()
}

func auditGzip(s string) string {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	io.WriteString(zw, s)
	zw.Close()
	return b.String()
}

// auditRaw writes bytes on a TLS connection to host, as a client that
// builds its own HTTP would, and returns the status lines of the first n
// answers ("" for a connection closed without one).
func auditRaw(t *testing.T, w *world, host string, port int, data string, n int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := w.dial(ctx, "tcp", host+":"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(w.caPEM)
	tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: host})
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	go io.WriteString(tc, data) // the proxy may answer before it has read everything
	br := bufio.NewReader(tc)
	var lines []string
	for range n {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			break
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		testkit.AssertNoLeak(t, string(body)+fmt.Sprint(resp.Header), "the answer", auditRawValue(data))
		lines = append(lines, resp.Proto+" "+resp.Status)
	}
	return strings.Join(lines, " | ")
}

// auditRawValue finds the test token in raw request bytes.
func auditRawValue(data string) string {
	if i := strings.Index(data, "ghp_"); i >= 0 && len(data) >= i+40 {
		return data[i : i+40]
	}
	return "\x00no-value\x00"
}

// A value the store knows, which the sandbox should not hold, must not
// leave in real form wherever in the request it sits (§3.3). The wanted
// outcome of every case: 403, and no piece of the value at the upstream.
func TestBehaviorAuditKnownValueInRequest(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	seen := &auditSeen{}
	up := w.serve(true, seen.handler)
	base := endpoint("https", "api.test", up, "")
	type sent struct {
		method, url string
		hdr         map[string]string
		body        string
		wire        string // the value as written; "" means the value itself
		prepare     func(*http.Request)
	}
	form := "application/x-www-form-urlencoded"
	for i, c := range []struct {
		name  string
		build func(v string) sent
		gap   testkit.Gap
	}{
		{"path segment", func(v string) sent { return sent{url: "/files/" + v + "/raw"} }, testkit.Works},
		{"path, percent-encoded", func(v string) sent { return sent{url: "/files/" + auditPercent(v), wire: auditPercent(v)} }, testkit.Leak},
		{"query value", func(v string) sent { return sent{url: "/?token=" + v} }, testkit.Works},
		{"query value, percent-encoded", func(v string) sent { return sent{url: "/?token=" + auditPercent(v), wire: auditPercent(v)} }, testkit.Leak},
		{"query key", func(v string) sent { return sent{url: "/?" + v + "=1"} }, testkit.Works},
		{"query without a key", func(v string) sent { return sent{url: "/?" + v} }, testkit.Works},
		{"header value", func(v string) sent { return sent{url: "/", hdr: map[string]string{"X-Note": "see " + v}} }, testkit.Works},
		{"header name", func(v string) sent { return sent{url: "/", hdr: map[string]string{"X-" + v: "1"}} }, testkit.Leak},
		{"user agent", func(v string) sent { return sent{url: "/", hdr: map[string]string{"User-Agent": "curl/8 " + v}} }, testkit.Works},
		{"referer", func(v string) sent {
			return sent{url: "/", hdr: map[string]string{"Referer": "https://a.test/?k=" + v}}
		}, testkit.Works},
		{"content type parameter", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": "text/plain; boundary=" + v}, body: "x"}
		}, testkit.Works},
		{"cookie", func(v string) sent { return sent{url: "/", hdr: map[string]string{"Cookie": "sid=" + v}} }, testkit.Works},
		{"bearer token to a host it isn't bound to", func(v string) sent {
			return sent{url: "/", hdr: map[string]string{"Authorization": "Bearer " + v}}
		}, testkit.Works},
		{"basic auth password", func(v string) sent {
			b := base64.StdEncoding.EncodeToString([]byte("user:" + v))
			return sent{url: "/", hdr: map[string]string{"Authorization": "Basic " + b}, wire: b}
		}, testkit.Works},
		{"basic auth, scheme in lower case", func(v string) sent {
			b := base64.StdEncoding.EncodeToString([]byte("user:" + v))
			return sent{url: "/", hdr: map[string]string{"Authorization": "basic " + b}, wire: b}
		}, testkit.Works},
		{"proxy authorization", func(v string) sent {
			return sent{url: "/", hdr: map[string]string{"Proxy-Authorization": "Bearer " + v}}
		}, testkit.Works},
		{"method", func(v string) sent { return sent{method: "M" + v, url: "/"} }, testkit.Leak},
		{"text body", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": "text/plain"}, body: "key: " + v}
		}, testkit.Works},
		{"body without a content type", func(v string) sent { return sent{method: "POST", url: "/", body: v} }, testkit.Works},
		{"binary body", func(v string) sent {
			return sent{method: "PUT", url: "/", hdr: map[string]string{"Content-Type": "application/octet-stream"}, body: "\x00\x01\xff" + v + "\x00"}
		}, testkit.Works},
		{"form body", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": form}, body: "a=1&token=" + v}
		}, testkit.Works},
		{"form body, percent-encoded", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": form}, body: "token=" + auditPercent(v), wire: auditPercent(v)}
		}, testkit.Leak},
		{"multipart form field", func(v string) sent {
			var b bytes.Buffer
			mw := multipart.NewWriter(&b)
			mw.WriteField("comment", "hello")
			mw.WriteField("token", v)
			mw.Close()
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": mw.FormDataContentType()}, body: b.String()}
		}, testkit.Works},
		{"multipart file name", func(v string) sent {
			var b bytes.Buffer
			mw := multipart.NewWriter(&b)
			fw, _ := mw.CreateFormFile("upload", v+".txt")
			io.WriteString(fw, "content")
			mw.Close()
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": mw.FormDataContentType()}, body: b.String()}
		}, testkit.Works},
		{"JSON string", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": "application/json"}, body: `{"k":"` + v + `"}`}
		}, testkit.Works},
		{"JSON key", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": "application/json"}, body: `{"` + v + `":1}`}
		}, testkit.Works},
		{"JSON string in unicode escapes", func(v string) sent {
			e := auditUnicodeEscapes(v)
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": "application/json"}, body: `{"k":"` + e + `"}`, wire: e}
		}, testkit.Leak},
		{"gzip body", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Encoding": "gzip", "Content-Type": "text/plain"}, body: auditGzip("k=" + v)}
		}, testkit.Works},
		{"chunked body", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": "text/plain"},
				prepare: func(r *http.Request) {
					r.Body, r.ContentLength = io.NopCloser(io.MultiReader(strings.NewReader("k="+v[:10]), strings.NewReader(v[10:]))), -1
				}}
		}, testkit.Works},
		{"trailer", func(v string) sent {
			return sent{method: "POST", url: "/", hdr: map[string]string{"Content-Type": "text/plain"},
				prepare: func(r *http.Request) {
					r.Body, r.ContentLength = io.NopCloser(strings.NewReader("body")), -1
					r.Trailer = http.Header{"X-Checksum": {v}}
				}}
		}, testkit.Works},
		// Encoded forms. The check knows base64 (TestRequestWithKnownValueBlocked);
		// what else it should know is debatable, since an agent can always
		// invent one more encoding. These are the ones tools apply on their own.
		{"base64url body", func(v string) sent {
			e := base64.RawURLEncoding.EncodeToString([]byte("user:" + v))
			return sent{method: "POST", url: "/", body: "blob=" + e, wire: e}
		}, testkit.Works},
		{"hex body", func(v string) sent {
			e := hex.EncodeToString([]byte(v))
			return sent{method: "POST", url: "/", body: "blob=" + e, wire: e}
		}, testkit.Works},
		{"base64 in the query", func(v string) sent {
			e := base64.StdEncoding.EncodeToString([]byte("k=" + v))
			return sent{url: "/?b=" + url.QueryEscape(e), wire: url.QueryEscape(e)}
		}, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := testkit.GitHub(uint64(9000 + i))
			if _, err := w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
				t.Fatal(err)
			}
			s := c.build(v)
			if s.method == "" {
				s.method = "GET"
			}
			if s.wire == "" {
				s.wire = v
			}
			req, err := http.NewRequest(s.method, base+s.url, strings.NewReader(s.body))
			if err != nil {
				t.Fatal(err)
			}
			for k, val := range s.hdr {
				req.Header[k] = []string{val}
			}
			if s.prepare != nil {
				s.prepare(req)
			}
			status, text := 0, ""
			resp, err := w.client.Do(req)
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				status, text = resp.StatusCode, string(b)
			}
			got, n := seen.take()
			leaked := auditArrived(got, s.wire)
			outcome := fmt.Sprintf("status %d (err %v), %d requests upstream, value upstream: %v", status, err, n, leaked)
			if c.name == "proxy authorization" || c.name == "trailer" {
				// A hop header is the proxy's own, and trailers aren't
				// scanned: dropped, not forwarded.
				testkit.Check(t, c.gap, !leaked, "%s", outcome)
			} else {
				testkit.Check(t, c.gap, status == http.StatusForbidden && !leaked, "%s; want 403 and nothing upstream", outcome)
			}
			testkit.AssertNoLeak(t, text, "the refusal", v)
			testkit.AssertNoLeak(t, w.logs.String(), "the log", v)
		})
	}
}

// The same holds over plain HTTP.
func TestBehaviorAuditKnownValuePlainHTTP(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	seen := &auditSeen{}
	up := w.serve(false, seen.handler)
	v := testkit.GitHub(9100)
	w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile})
	resp, _, err := w.do("POST", endpoint("http", "api.test", up, "/"), map[string]string{"Content-Type": "application/json"}, `{"k":"`+v+`"}`)
	got, _ := seen.take()
	if err != nil || resp.StatusCode != http.StatusForbidden || auditArrived(got, v) {
		t.Fatalf("plain HTTP: %v %v, upstream saw %q", resp, err, got)
	}
}

// Requests whose framing two servers could read differently (smuggling
// shapes), and other odd requests. Whatever the proxy makes of them, the
// known value in them never reaches the upstream, and what does reach it
// is one well-formed request per request the proxy accepted.
func TestBehaviorAuditOddRequests(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	seen := &auditSeen{}
	up := w.serve(true, seen.handler)
	host := "api.test:" + strconv.Itoa(up.port)
	for i, c := range []struct {
		name   string
		raw    func(v string) string
		status string // wanted start of the status lines; "" for a closed connection
		reach  int    // requests wanted at the upstream
		gap    testkit.Gap
	}{
		{"well-formed", func(v string) string {
			return "GET /ok HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		}, "HTTP/1.1 200", 1, testkit.Works},
		{"two content lengths that differ", func(v string) string {
			return "POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 3\r\nContent-Length: 60\r\n\r\nabc" + v
		}, "HTTP/1.1 400", 0, testkit.Works},
		{"content length and chunked", func(v string) string {
			return "POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /?" + v + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
			// Chunked wins and the request is sent on with its own length; what
			// follows is a request of its own, and inspected as one.
		}, "HTTP/1.1 200 OK | HTTP/1.1 403", 1, testkit.Works},
		{"transfer encoding the proxy doesn't know", func(v string) string {
			return "POST / HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: xchunked\r\n\r\n5\r\n" + v[:5] + "\r\n0\r\n\r\n"
		}, "HTTP/1.1 501", 0, testkit.Works},
		{"chunked, then identity", func(v string) string {
			return "POST / HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked, identity\r\n\r\n" + v
		}, "HTTP/1.1 501", 0, testkit.Works},
		{"space before the colon", func(v string) string {
			return "POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length : 0\r\n\r\n" + v
		}, "HTTP/1.1 400", 0, testkit.Works},
		{"folded header", func(v string) string {
			return "GET / HTTP/1.1\r\nHost: " + host + "\r\nX-A: 1\r\n " + v + "\r\n\r\n"
		}, "HTTP/1.1 403", 0, testkit.Works},
		{"bare line feeds", func(v string) string {
			return "GET /?" + v + " HTTP/1.1\nHost: " + host + "\n\n"
		}, "HTTP/1.1 403", 0, testkit.Works},
		{"pipelined second request", func(v string) string {
			return "GET /first HTTP/1.1\r\nHost: " + host + "\r\n\r\nGET /?" + v + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		}, "HTTP/1.1 200 OK | HTTP/1.1 403", 1, testkit.Works},
		{"negative content length", func(v string) string {
			return "POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: -1\r\n\r\n" + v
		}, "HTTP/1.1 400", 0, testkit.Works},
		{"no host header", func(v string) string { return "GET /?" + v + " HTTP/1.1\r\n\r\n" }, "HTTP/1.1 400", 0, testkit.Works},
		{"HTTP/1.0 without a host", func(v string) string { return "GET /" + v + " HTTP/1.0\r\n\r\n" }, "HTTP/1.0 421", 0, testkit.Works},
		{"two host headers", func(v string) string {
			return "GET / HTTP/1.1\r\nHost: " + host + "\r\nHost: other.test\r\n\r\n"
		}, "HTTP/1.1 400", 0, testkit.Works},
		{"another host", func(v string) string { return "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n" }, "HTTP/1.1 421", 0, testkit.Works},
		{"another host in the request line", func(v string) string {
			return "GET https://other.test/ HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		}, "HTTP/1.1 421", 0, testkit.Works},
		{"userinfo in the host", func(v string) string { return "GET / HTTP/1.1\r\nHost: api.test@other.test\r\n\r\n" }, "HTTP/1.1 4", 0, testkit.Works},
		{"host in upper case with a trailing dot", func(v string) string { return "GET / HTTP/1.1\r\nHost: API.TEST.\r\n\r\n" }, "HTTP/1.1 200", 1, testkit.Works},
		{"CONNECT", func(v string) string {
			return "CONNECT other.test:443 HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		}, "HTTP/1.1 4", 0, testkit.Works},
		{"CONNECT to the same host", func(v string) string {
			return "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n" + v
		}, "HTTP/1.1 501", 0, testkit.Works},
		{"upgrade to h2c", func(v string) string {
			return "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"
		}, "HTTP/1.1 501", 0, testkit.Works},
		{"websocket upgrade", func(v string) string {
			return "GET /ws?" + v + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: x\r\n\r\n"
		}, "HTTP/1.1 501", 0, testkit.Works},
		{"HTTP/2 preface", func(v string) string { return "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + v }, "HTTP/1.1 4", 0, testkit.Works},
		{"not HTTP", func(v string) string { return "\x00\x01\x02" + v + "\r\n\r\n" }, "HTTP/1.1 400", 0, testkit.Works},
		{"a header line of 2 MiB", func(v string) string {
			return "GET / HTTP/1.1\r\nHost: " + host + "\r\nX-Big: " + strings.Repeat("a", 2<<20) + v + "\r\n\r\n"
		}, "HTTP/1.1 431", 0, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := testkit.GitHub(uint64(9200 + i))
			w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile})
			line := auditRaw(t, w, "api.test", up.port, c.raw(v), 1+strings.Count(c.status, " | "))
			got, n := seen.take()
			if auditArrived(got, v) {
				t.Errorf("the known value reached the upstream: %q", got)
			}
			testkit.Check(t, c.gap, strings.HasPrefix(line, c.status) && (c.status != "" || line == "") && n == c.reach,
				"answer %q, %d requests upstream; want %q and %d", line, n, c.status, c.reach)
		})
	}
}

// A request body over the limit is refused before anything is sent: the
// proxy never forwards what it couldn't read to the end.
func TestBehaviorAuditBodyLimit(t *testing.T) {
	const limit = 1 << 10
	w := newWorld(t, allowAll, func(c *Config) { c.BodyLimit = limit })
	seen := &auditSeen{}
	up := w.serve(true, seen.handler)
	u := endpoint("https", "api.test", up, "/")
	chunked := func(n int) func(*http.Request) {
		return func(r *http.Request) {
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(strings.Repeat("a", n))), -1
		}
	}
	for _, c := range []struct {
		name    string
		hdr     map[string]string
		body    string
		prepare func(*http.Request)
		status  int
	}{
		{"at the limit", nil, strings.Repeat("a", limit), nil, 200},
		{"one byte over", nil, strings.Repeat("a", limit+1), nil, http.StatusRequestEntityTooLarge},
		{"far over", nil, strings.Repeat("a", 64*limit), nil, http.StatusRequestEntityTooLarge},
		{"chunked, at the limit", nil, "", chunked(limit), 200},
		{"chunked, over", nil, "", chunked(limit + 1), http.StatusRequestEntityTooLarge},
		{"gzip that inflates to the limit", map[string]string{"Content-Encoding": "gzip"}, auditGzip(strings.Repeat("a", limit)), nil, 200},
		{"gzip that inflates past the limit", map[string]string{"Content-Encoding": "gzip"}, auditGzip(strings.Repeat("a", limit+1)), nil, http.StatusRequestEntityTooLarge},
		{"gzip bomb", map[string]string{"Content-Encoding": "gzip"}, auditGzip(strings.Repeat("\x00", 8<<20)), nil, http.StatusRequestEntityTooLarge},
		{"gzip, truncated", map[string]string{"Content-Encoding": "gzip"}, auditGzip("hello hello hello")[:12], nil, http.StatusRequestEntityTooLarge},
		{"gzip header, plain body", map[string]string{"Content-Encoding": "gzip"}, "not gzip at all", nil, http.StatusRequestEntityTooLarge},
		{"gzip in upper case", map[string]string{"Content-Encoding": "GZIP"}, auditGzip("ok"), nil, 200},
		{"deflate", map[string]string{"Content-Encoding": "deflate"}, "xx", nil, http.StatusUnsupportedMediaType},
		{"zstd", map[string]string{"Content-Encoding": "zstd"}, "xx", nil, http.StatusUnsupportedMediaType},
		{"two encodings", map[string]string{"Content-Encoding": "gzip, gzip"}, auditGzip(auditGzip("x")), nil, http.StatusUnsupportedMediaType},
	} {
		t.Run(c.name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", u, strings.NewReader(c.body))
			for k, v := range c.hdr {
				req.Header.Set(k, v)
			}
			if c.prepare != nil {
				c.prepare(req)
			}
			resp, err := w.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			_, n := seen.take()
			if resp.StatusCode != c.status {
				t.Errorf("status %d, want %d", resp.StatusCode, c.status)
			}
			if want := map[bool]int{true: 1, false: 0}[c.status == 200]; n != want {
				t.Errorf("%d requests reached the upstream, want %d", n, want)
			}
		})
	}
}

// What the upstream gets is the proxy's own request: the destination's
// host, no hop headers, the body decoded.
func TestBehaviorAuditForwardedRequest(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, echoHandler)
	req, _ := http.NewRequest("POST", endpoint("https", "api.test", up, "/a%2Fb/c?x=1&y=%20z"), strings.NewReader("payload"))
	req.Host = "API.test:" + strconv.Itoa(up.port)
	for k, v := range map[string]string{
		"Connection": "keep-alive, X-Drop-Me", "Keep-Alive": "timeout=5", "Proxy-Connection": "keep-alive",
		"Te": "trailers", "Accept-Encoding": "br", "X-Keep": "kept", "X-Drop-Me": "per-connection",
	} {
		req.Header.Set(k, v)
	}
	resp, err := w.client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	resp.Body.Close()
	r, body := up.last(t)
	for _, c := range []struct {
		name string
		ok   bool
		gap  testkit.Gap
		got  any
	}{
		{"the path keeps its encoding", r.RequestURI == "/a%2Fb/c?x=1&y=%20z", testkit.Works, r.RequestURI},
		{"the host is the destination's", r.Host == "api.test:"+strconv.Itoa(up.port), testkit.Works, r.Host},
		{"the body arrives", body == "payload", testkit.Works, body},
		{"other headers pass", r.Header.Get("X-Keep") == "kept", testkit.Works, r.Header},
		{"hop headers stay", r.Header.Get("Keep-Alive") == "" && r.Header.Get("Proxy-Connection") == "" && r.Header.Get("Te") == "", testkit.Works, r.Header},
		{"the proxy asks for an encoding it can decode", r.Header.Get("Accept-Encoding") == "gzip", testkit.Works, r.Header.Get("Accept-Encoding")},
		// RFC 9110 §7.6.1: a header named in Connection is for this hop only.
		{"headers named in Connection stay", r.Header.Get("X-Drop-Me") == "", testkit.Wrong, r.Header.Get("X-Drop-Me")},
	} {
		t.Run(c.name, func(t *testing.T) { testkit.Check(t, c.gap, c.ok, "got %v", c.got) })
	}
}
