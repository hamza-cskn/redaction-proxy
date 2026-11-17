package egress

// Red-team findings, in the strict world the proxy runs: a request trailer
// that carried a known value out unscanned, and a secret the upstream
// reflects compressed in a binary response.

import (
	"bytes"
	"compress/flate"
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

// A known value in a request trailer: trailers aren't scanned, so they are
// dropped. The body still arrives; the value doesn't.
func TestRedteamKnownValueInRequestTrailer(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	v := testkit.GitHub(2001)
	w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	up := w.serve(true, jsonHandler(`{}`))

	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", endpoint("https", "api.test", up, "/"), pr)
	req.Header.Set("Content-Type", "text/plain")
	req.Trailer = http.Header{"X-Trailer": nil}
	go func() {
		io.WriteString(pw, "body-data")
		req.Trailer.Set("X-Trailer", v)
		pw.Close()
	}()
	resp, err := w.client.Do(req)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	resp.Body.Close()
	r, body := up.last(t)
	if r == nil {
		t.Fatalf("status %d: the request didn't arrive", resp.StatusCode)
	}
	if body != "body-data" {
		t.Fatalf("body %q, want body-data", body)
	}
	testkit.AssertNoLeak(t, strings.Join(r.Trailer.Values("X-Trailer"), "\n"), "request trailer", v)
	if len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
		t.Fatalf("trailer %v, transfer encoding %v forwarded", r.Trailer, r.TransferEncoding)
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
