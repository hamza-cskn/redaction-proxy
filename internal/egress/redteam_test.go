package egress

// Red-team findings, in the strict world the proxy runs: a request trailer
// that carried a known value out unscanned, and a secret the upstream
// reflects compressed in a binary response.

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A known value in a request trailer: a trailer arrives after the body
// and isn't forwarded, but a value in one is a leak attempt all the same,
// so the request is refused and the alarm raised. A request whose trailer
// holds nothing known goes on without it.
func TestRedteamKnownValueInRequestTrailer(t *testing.T) {
	for _, c := range []struct {
		name      string
		key, val  func(v string) string
		wantBlock bool
	}{
		{"value", func(string) string { return "X-Trailer" }, func(v string) string { return v }, true},
		{"name", func(v string) string { return "X-" + v }, func(string) string { return "1" }, true},
		{"nothing known", func(string) string { return "X-Checksum" }, func(string) string { return "abc123" }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, bus := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
			v := testkit.GitHub(2001)
			w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
			up := w.serve(true, jsonHandler(`{}`))

			pr, pw := io.Pipe()
			req, _ := http.NewRequest("POST", endpoint("https", "api.test", up, "/"), pr)
			req.Header.Set("Content-Type", "text/plain")
			k := http.CanonicalHeaderKey(c.key(v))
			req.Trailer = http.Header{k: nil}
			go func() {
				io.WriteString(pw, "body-data")
				req.Trailer.Set(k, c.val(v))
				pw.Close()
			}()
			resp, err := w.client.Do(req)
			if err != nil {
				t.Fatalf("send: %v", err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			testkit.AssertNoLeak(t, string(b), "the refusal", v)
			r, body := up.last(t)
			if c.wantBlock {
				if resp.StatusCode != http.StatusForbidden || r != nil {
					t.Fatalf("status %d, request upstream: %v; want 403 and nothing upstream", resp.StatusCode, r != nil)
				}
				if len(bus.Recent(0)) == 0 {
					t.Error("no alarm")
				}
				return
			}
			if r == nil || body != "body-data" {
				t.Fatalf("status %d: the request didn't arrive whole (%q)", resp.StatusCode, body)
			}
			if len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
				t.Fatalf("trailer %v, transfer encoding %v forwarded", r.Trailer, r.TransferEncoding)
			}
		})
	}
}

// Content-Encoding on two header lines, or a list of codings: the body
// must not go on unscanned. A value in a body the scanner can't decode
// whole would leave in clear, compressed.
func TestRedteamStackedContentEncoding(t *testing.T) {
	v := testkit.GitHub(2002)
	gz := func(s string) string {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		io.WriteString(zw, s)
		zw.Close()
		return b.String()
	}
	for _, c := range []struct {
		name string
		enc  []string
		body string
	}{
		{"identity, then gzip", []string{"identity", "gzip"}, gz("k=" + v)},
		{"gzip twice, two lines", []string{"gzip", "gzip"}, gz(gz("k=" + v))},
		{"gzip twice, one line", []string{"gzip, gzip"}, gz(gz("k=" + v))},
		{"gzip, then br", []string{"gzip", "br"}, gz("k=" + v)},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, bus := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
			w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
			up := w.serve(true, jsonHandler(`{}`))
			req, _ := http.NewRequest("POST", endpoint("https", "api.test", up, "/"), strings.NewReader(c.body))
			req.Header.Set("Content-Type", "text/plain")
			req.Header["Content-Encoding"] = c.enc
			resp, err := w.client.Do(req)
			if err != nil {
				t.Fatalf("send: %v", err)
			}
			resp.Body.Close()
			r, body := up.last(t)
			if len(c.enc) > 1 && (resp.StatusCode != http.StatusForbidden || len(bus.Recent(0)) == 0) {
				t.Errorf("status %d, %d alarms; want 403 and an alarm", resp.StatusCode, len(bus.Recent(0)))
			}
			if r == nil {
				return // refused
			}
			// It arrived: whatever it is, no layer of it holds the value.
			for i := 0; i < 3; i++ {
				testkit.AssertNoLeak(t, body, "the body upstream", v)
				zr, err := gzip.NewReader(strings.NewReader(body))
				if err != nil {
					break
				}
				d, _ := io.ReadAll(zr)
				body = string(d)
			}
		})
	}
}

// reflectCompressed answers with the Authorization token the upstream
// received, compressed and served as an opaque binary.
func reflectCompressed(compress func(io.Writer) io.WriteCloser) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "token ")
		var b bytes.Buffer
		zw := compress(&b)
		io.WriteString(zw, "secret="+got+"\n")
		zw.Close()
		rw.Header().Set("Content-Type", "application/octet-stream")
		rw.Write(b.Bytes())
	}
}

var redteamCompressors = []struct {
	name     string
	compress func(io.Writer) io.WriteCloser
	inflate  func(io.Reader) (io.Reader, error)
}{
	{"zlib", func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) },
		func(r io.Reader) (io.Reader, error) { return zlib.NewReader(r) }},
	{"raw deflate", func(w io.Writer) io.WriteCloser { fw, _ := flate.NewWriter(w, flate.BestCompression); return fw },
		func(r io.Reader) (io.Reader, error) { return flate.NewReader(r), nil }},
}

// bindToken registers a token and binds it to host's auth field, so its
// marker resolves toward host.
func bindToken(t *testing.T, w *world, host string, seed uint64) (token, mk string) {
	t.Helper()
	token = testkit.GitHub(seed)
	mk, err := w.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	if err != nil {
		t.Fatal(err)
	}
	w.store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: host, Position: "auth", Ref: ".env"})
	return token, mk
}

// A bound token goes out resolved; the upstream reflects it compressed. To
// an ordinary host strict mode refuses the binary answer, so nothing of it
// reaches the sandbox.
func TestRedteamCompressedReflectionRefused(t *testing.T) {
	for i, c := range redteamCompressors {
		t.Run(c.name, func(t *testing.T) {
			w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
			token, mk := bindToken(t, w, "api.test", uint64(2003+i))
			up := w.serve(true, reflectCompressed(c.compress))
			resp, body, err := w.get(endpoint("https", "api.test", up, "/"), map[string]string{"Authorization": "token " + mk})
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if req, _ := up.last(t); req == nil || req.Header.Get("Authorization") != "token "+token {
				t.Fatal("the bound token wasn't resolved toward its host")
			}
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status %d, want 502", resp.StatusCode)
			}
			if zr, err := c.inflate(strings.NewReader(body)); err == nil {
				plain, _ := io.ReadAll(zr)
				testkit.AssertNoLeak(t, string(plain), "inflated answer", token)
			}
			testkit.AssertNoLeak(t, body, "answer", token)
		})
	}
}

// A public registry's binaries go through the known-value scan on their raw
// bytes only: a token reflected compressed isn't seen there.
func TestRedteamCompressedReflectionFromRegistry(t *testing.T) {
	for i, c := range redteamCompressors {
		t.Run(c.name, func(t *testing.T) {
			w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}, Registries: []string{"reg.test"}})
			token, mk := bindToken(t, w, "reg.test", uint64(2005+i))
			up := w.serve(true, reflectCompressed(c.compress))
			_, body, err := w.get(endpoint("https", "reg.test", up, "/"), map[string]string{"Authorization": "token " + mk})
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if req, _ := up.last(t); req == nil || req.Header.Get("Authorization") != "token "+token {
				t.Fatal("the bound token wasn't resolved toward its host")
			}
			var plain []byte
			if zr, err := c.inflate(strings.NewReader(body)); err == nil {
				plain, _ = io.ReadAll(zr)
			}
			testkit.Check(t, testkit.Leak, !strings.Contains(string(plain), token),
				"the sandbox inflates the registry's answer and reads the real token")
		})
	}
}

// A secret reflected in a response trailer doesn't reach the sandbox: relay
// copies headers only.
func TestRedteamResponseTrailerDropped(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	token, mk := bindToken(t, w, "api.test", 2002)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "token ")
		rw.Header().Set("Trailer", "X-Echo")
		rw.Header().Set("Content-Type", "text/plain")
		rw.WriteHeader(200)
		io.WriteString(rw, "hello\n")
		rw.(http.Flusher).Flush()
		rw.Header().Set("X-Echo", got)
	})
	resp, body, err := w.get(endpoint("https", "api.test", up, "/"), map[string]string{"Authorization": "token " + mk})
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	all := body + "\n" + strings.Join(resp.Trailer.Values("X-Echo"), "\n")
	testkit.AssertNoLeak(t, all, "response trailer", token)
}
