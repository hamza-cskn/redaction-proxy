package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// auditUTF16 encodes s as UTF-16LE with a byte order mark.
func auditUTF16(s string) string {
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

// A secret the upstream sends must not reach the sandbox in real form (R5),
// whatever the response calls itself. Each case sends a fresh token no
// store knows; wanted is a body without it.
func TestBehaviorAuditResponseBodies(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	var ct, body atomic.Value
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		if c := ct.Load().(string); c != "-" {
			rw.Header().Set("Content-Type", c)
		} else {
			rw.Header()["Content-Type"] = nil // no sniffing by the test server
		}
		io.WriteString(rw, body.Load().(string))
	})
	text := func(tok string) string { return "export GITHUB_TOKEN=" + tok + "\n" }
	for i, c := range []struct {
		name string
		ct   string
		body func(tok string) string
		wire func(tok string) string // the token as the body holds it; nil: as is
		gap  testkit.Gap
	}{
		{"text/plain", "text/plain; charset=utf-8", text, nil, testkit.Works},
		{"text/html", "text/html", text, nil, testkit.Works},
		{"text/csv", "text/csv", text, nil, testkit.Works},
		{"application/json", "application/json", func(tok string) string { return `{"token":"` + tok + `"}` }, nil, testkit.Works},
		{"a +json type", "application/vnd.api+json", func(tok string) string { return `{"token":"` + tok + `"}` }, nil, testkit.Works},
		{"application/xml", "application/xml", func(tok string) string { return "<token>" + tok + "</token>" }, nil, testkit.Works},
		{"image/svg+xml", "image/svg+xml", func(tok string) string { return "<svg><!-- " + tok + " --></svg>" }, nil, testkit.Works},
		{"yaml", "application/yaml", func(tok string) string { return "token: " + tok + "\n" }, nil, testkit.Works},
		{"form", "application/x-www-form-urlencoded", func(tok string) string { return "access_token=" + tok + "&a=1" }, nil, testkit.Works},
		{"ndjson", "application/x-ndjson", func(tok string) string { return `{"token":"` + tok + `"}` + "\n" }, nil, testkit.Works},
		{"no content type, text", "-", text, nil, testkit.Works},
		{"octet-stream that is text", "application/octet-stream", text, nil, testkit.Works},
		{"content type that doesn't parse", "text/plain; charset", text, nil, testkit.Works},
		{"type in upper case", "TEXT/PLAIN", text, nil, testkit.Works},

		// Text under a type the proxy takes for binary: only values the store
		// already knows are looked for there, so a new secret passes.
		{"application/javascript, old name", "application/x-javascript", func(tok string) string { return `const token = "` + tok + `";` }, nil, testkit.Leak},
		{"shell script", "application/x-sh", text, nil, testkit.Leak},
		{"application/sql", "application/sql", func(tok string) string { return "INSERT INTO t VALUES ('" + tok + "');" }, nil, testkit.Leak},
		{"application/toml", "application/toml", func(tok string) string { return `token = "` + tok + `"` + "\n" }, nil, testkit.Leak},
		{"PEM file", "application/x-pem-file", func(tok string) string { return testkit.PrivateKey("RSA", tok+tok) + "\n" }, nil, testkit.Leak},
		{"multipart", "multipart/mixed; boundary=b", func(tok string) string {
			return "--b\r\nContent-Type: text/plain\r\n\r\ntoken " + tok + "\r\n--b--\r\n"
		}, nil, testkit.Leak},
		{"application/jsonl", "application/jsonl", func(tok string) string { return `{"token":"` + tok + `"}` + "\n" }, nil, testkit.Leak},
		{"text behind an image type", "image/png", text, nil, testkit.Leak},
		{"text after a NUL byte, no type", "-", func(tok string) string { return "\x00" + text(tok) }, nil, testkit.Leak},
		// Debatable: UTF-16 text is rare on the web, and every byte of the
		// token is there for a client that decodes it.
		{"UTF-16 text", "text/plain; charset=utf-16", func(tok string) string { return auditUTF16(text(tok)) },
			func(tok string) string { return auditUTF16(tok)[2:] }, testkit.Leak},
	} {
		t.Run(c.name, func(t *testing.T) {
			tok := testkit.GitHub(uint64(9300 + i))
			ct.Store(c.ct)
			body.Store(c.body(tok))
			_, got, err := w.get(endpoint("https", "api.test", up, "/"), nil)
			wire := tok
			if c.wire != nil {
				wire = c.wire(tok)
			}
			_, leaked := testkit.FindLeak(got, wire)
			testkit.Check(t, c.gap, !leaked, "the token reached the sandbox (err %v) in %q", err, got)
			testkit.AssertNoLeak(t, w.logs.String(), "the log", tok)
		})
	}
}

// A secret no store knows, under the key "value": the JSON object around
// it says that it is one (a Key Vault secret bundle, a Terraform state's
// sensitive output), and nothing else in the body does.
func TestBehaviorAuditResponseDeclaredSecret(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	var body atomic.Value
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, body.Load().(string))
	})
	for i, c := range []struct {
		name string
		body func(v string) string
		keep string
	}{
		{"Key Vault secret bundle", func(v string) string {
			return `{"value": "` + v + `", "id": "https://myvault.vault.azure.net/secrets/db-password/0f3a9c2b7d1e4f60", "attributes": {"enabled": true}}`
		}, `"attributes": {"enabled": true}`},
		{"Terraform state", func(v string) string {
			return `{"version": 4, "outputs": {"db_password": {"value": "` + v + `", "type": "string", "sensitive": true}, "region": {"value": "eu-west-1", "type": "string"}},
  "resources": [{"type": "random_password", "instances": [{"attributes": {"length": 28, "result": "` + v + `"}}]}]}`
		}, `"eu-west-1"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := testkit.Entropy(28, uint64(9350+i))
			body.Store(c.body(v))
			_, got, err := w.get(endpoint("https", "api.test", up, "/"), nil)
			_, leaked := testkit.FindLeak(got, v)
			testkit.Check(t, testkit.Works, !leaked && strings.Contains(got, c.keep), "the secret reached the sandbox, or %q didn't (err %v): %q", c.keep, err, got)
			testkit.AssertNoLeak(t, w.logs.String(), "the log", v)
		})
	}
}

// Everything of a response besides its body.
func TestBehaviorAuditResponseEnvelope(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	known := testkit.GitHub(9400)
	w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	for i, c := range []struct {
		name  string
		serve func(tok string) http.HandlerFunc
		gap   testkit.Gap
	}{
		{"header value", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.Header().Set("X-Token", tok) }
		}, testkit.Works},
		{"a value the store knows, in a header", func(string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.Header().Set("X-Echo", known) }
		}, testkit.Works},
		{"link header", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Link", "<https://api.test/next?access_token="+tok+">; rel=next")
			}
		}, testkit.Works},
		{"www-authenticate", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("WWW-Authenticate", `Bearer realm="x", token="`+tok+`"`)
				rw.WriteHeader(401)
			}
		}, testkit.Works},
		{"header name", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.Header()["X-"+tok] = []string{"1"} }
		}, testkit.Leak},
		{"cookie with a quoted value", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.Header().Set("Set-Cookie", `sid="`+tok+`"; Secure`) }
		}, testkit.Works},
		{"cookie without attributes", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.Header().Set("Set-Cookie", "sid="+tok) }
		}, testkit.Works},
		{"short cookie holding a known value in an attribute", func(string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.Header().Set("Set-Cookie", "a=1; Path=/"+known) }
		}, testkit.Works},
		{"long cookie, token in an attribute", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Set-Cookie", "sid="+testkit.Entropy(24, 3)+"; Path=/"+tok)
			}
		}, testkit.Leak},
		{"trailer", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Trailer", "X-Sum")
				rw.Header().Set("Content-Type", "text/plain")
				io.WriteString(rw, "body")
				rw.Header().Set("X-Sum", tok)
			}
		}, testkit.Works},
		{"status text", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				c, _, _ := rw.(http.Hijacker).Hijack()
				defer c.Close()
				io.WriteString(c, "HTTP/1.1 200 "+tok+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}
		}, testkit.Works},
		{"early hints", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Link", "</"+tok+">; rel=preload")
				rw.WriteHeader(http.StatusEarlyHints)
				rw.Header().Del("Link")
				rw.WriteHeader(200)
			}
		}, testkit.Works},
		{"event stream, token across two writes", func(tok string) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(rw, "data: token "+tok[:11])
				rw.(http.Flusher).Flush()
				io.WriteString(rw, tok[11:]+"\n\n")
			}
		}, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			tok := testkit.GitHub(uint64(9410 + i))
			up := w.serve(true, c.serve(tok))
			req, _ := http.NewRequest("GET", endpoint("https", "api.test", up, "/"), nil)
			resp, err := w.client.Do(req)
			all := ""
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				all = resp.Status + "\n" + fmt.Sprint(resp.Header) + "\n" + fmt.Sprint(resp.Trailer) + "\n" + string(b)
			}
			low := strings.ToLower(all)
			_, a := testkit.FindLeak(low, strings.ToLower(tok))
			_, b := testkit.FindLeak(low, strings.ToLower(known))
			testkit.Check(t, c.gap, !a && !b, "a secret reached the sandbox (err %v): %q", err, all)
		})
	}
}

// A response the proxy can't read to the end, or can't decode, never looks
// complete to the client.
func TestBehaviorAuditBrokenResponses(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	hijack := func(raw string) http.HandlerFunc {
		return func(rw http.ResponseWriter, _ *http.Request) {
			c, _, _ := rw.(http.Hijacker).Hijack()
			io.WriteString(c, raw)
			c.Close()
		}
	}
	tok := testkit.GitHub(9500)
	for _, c := range []struct {
		name  string
		serve http.HandlerFunc
		want  string // "error", or a status code
	}{
		{"text cut off", hijack("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 500\r\n\r\npartial " + tok), "error"},
		{"binary cut off", hijack("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 500\r\n\r\n\x00\x01partial"), "error"},
		{"chunked, cut off", hijack("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"), "error"},
		{"closed before any answer", hijack(""), "502"},
		{"not HTTP", hijack("SSH-2.0-OpenSSH_9.6\r\n"), "502"},
		{"headers cut off", hijack("HTTP/1.1 200 OK\r\nContent-Type: text/pl"), "502"},
		{"brotli body", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Encoding", "br")
			io.WriteString(rw, tok)
		}, "502"},
		{"deflate body", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Encoding", "deflate")
			io.WriteString(rw, tok)
		}, "502"},
		{"gzip twice", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Encoding", "gzip, gzip")
			io.WriteString(rw, auditGzip(auditGzip(tok)))
		}, "502"},
		{"gzip header, plain body", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			rw.Header().Set("Content-Encoding", "gzip")
			io.WriteString(rw, "plain "+tok)
		}, "error"},
		{"identity encoding", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			rw.Header().Set("Content-Encoding", "identity")
			io.WriteString(rw, "fine")
		}, "200"},
		{"no body", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(204) }, "204"},
		{"not modified", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(304) }, "304"},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := w.serve(true, c.serve)
			resp, body, err := w.get(endpoint("https", "api.test", up, "/"), nil)
			got := "error"
			if err == nil {
				got = fmt.Sprint(resp.StatusCode)
			}
			if got != c.want {
				t.Errorf("got %s (%v), want %s", got, err, c.want)
			}
			testkit.AssertNoLeak(t, body, "the body", tok)
		})
	}
}

// auditPKI is a certificate authority for upstreams with every kind of bad
// certificate.
type auditPKI struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func auditNewPKI(t *testing.T) *auditPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "audit root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &auditPKI{cert, key}
}

// leaf signs a server certificate; change edits the template, and a nil
// issuer makes it self-signed.
func (p *auditPKI) leaf(t *testing.T, change func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"api.test"}}
	if change != nil {
		change(tmpl)
	}
	parent, signer := tmpl, key
	if p != nil {
		parent, signer = p.cert, p.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// The upstream's certificate is checked like a browser checks it; with any
// doubt the request, which may carry de-redacted secrets, is not sent.
func TestBehaviorAuditUpstreamTLS(t *testing.T) {
	pki, other := auditNewPKI(t), auditNewPKI(t)
	roots := x509.NewCertPool()
	roots.AddCert(pki.cert)
	w := newWorld(t, allowAll, func(c *Config) { c.UpstreamRoots = roots })
	secret := "Pw-" + testkit.Entropy(16, 9600)
	mk, _ := w.store.Register(secret, marker.Password, store.Origin{Source: store.SourceFile})

	// A leaf signed by a certificate that is no CA.
	notCA := pki.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"middle.test"} })
	middle, _ := x509.ParseCertificate(notCA.Certificate[0])
	viaLeaf := (&auditPKI{middle, notCA.PrivateKey.(*ecdsa.PrivateKey)}).leaf(t, nil)
	viaLeaf.Certificate = append(viaLeaf.Certificate, notCA.Certificate[0])

	for _, c := range []struct {
		name string
		host string
		cert tls.Certificate
		tune func(*tls.Config)
		want int
	}{
		{"valid", "api.test", pki.leaf(t, nil), nil, 200},
		{"valid wildcard", "api.test", pki.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"*.test"} }), nil, 200},
		{"valid for an address", "127.0.0.1", pki.leaf(t, func(c *x509.Certificate) {
			c.DNSNames, c.IPAddresses = nil, []net.IP{net.ParseIP("127.0.0.1")}
		}), nil, 200},
		{"another name", "api.test", pki.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"other.test"} }), nil, 502},
		{"a parent domain's name", "api.test", pki.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"test"} }), nil, 502},
		{"wildcard one level up", "a.api.test", pki.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"*.test"} }), nil, 502},
		{"name only in the common name", "api.test", pki.leaf(t, func(c *x509.Certificate) {
			c.DNSNames, c.Subject = nil, pkix.Name{CommonName: "api.test"}
		}), nil, 502},
		{"a name, asked by address", "127.0.0.1", pki.leaf(t, nil), nil, 502},
		{"another address", "127.0.0.1", pki.leaf(t, func(c *x509.Certificate) {
			c.DNSNames, c.IPAddresses = nil, []net.IP{net.ParseIP("127.0.0.2")}
		}), nil, 502},
		{"expired", "api.test", pki.leaf(t, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), nil, 502},
		{"not valid yet", "api.test", pki.leaf(t, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(30 * time.Minute) }), nil, 502},
		{"unknown authority", "api.test", other.leaf(t, nil), nil, 502},
		{"self-signed", "api.test", (*auditPKI)(nil).leaf(t, nil), nil, 502},
		{"signed by a certificate that is no CA", "api.test", viaLeaf, nil, 502},
		{"for client authentication only", "api.test", pki.leaf(t, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}), nil, 502},
		{"TLS 1.1 at most", "api.test", pki.leaf(t, nil), func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS11 }, 502},
	} {
		t.Run(c.name, func(t *testing.T) {
			var reached atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				rw.Header().Set("Content-Type", "application/json")
				io.WriteString(rw, `{}`)
			}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{c.cert}}
			if c.tune != nil {
				c.tune(srv.TLS)
			}
			srv.Config.ErrorLog = nil
			srv.StartTLS()
			t.Cleanup(srv.Close)
			u := &upstream{port: srv.Listener.Addr().(*net.TCPAddr).Port}
			resp, body, err := w.get(endpoint("https", c.host, u, "/"), map[string]string{"Authorization": "Bearer " + mk})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != c.want {
				t.Errorf("status %d, want %d", resp.StatusCode, c.want)
			}
			if want := int32(map[bool]int{true: 1, false: 0}[c.want == 200]); reached.Load() != want {
				t.Errorf("%d requests reached the upstream, want %d", reached.Load(), want)
			}
			testkit.AssertNoLeak(t, body, "the answer", secret)
		})
	}

	t.Run("plain HTTP on the TLS port", func(t *testing.T) {
		up := w.serve(false, jsonHandler(`{}`))
		resp, _, err := w.get(endpoint("https", "api.test", up, "/"), map[string]string{"Authorization": "Bearer " + mk})
		if err != nil || resp.StatusCode != 502 || up.count() != 0 {
			t.Errorf("%v %v, %d requests upstream; want 502 and none", resp, err, up.count())
		}
	})
	testkit.AssertNoLeak(t, w.logs.String(), "the log", secret)
}

// The sandbox's side of TLS: the proxy's certificate is for the name the
// client resolved, and HTTP/2 or HTTP/1.1 is spoken, which the proxy reads.
func TestBehaviorAuditClientTLS(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, jsonHandler(`{}`))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(w.caPEM)
	for _, c := range []struct {
		name string
		cfg  *tls.Config
		ok   bool
		alpn string
	}{
		{"the resolved name", &tls.Config{ServerName: "api.test"}, true, ""},
		{"HTTP/2 offered", &tls.Config{ServerName: "api.test", NextProtos: []string{"h2", "http/1.1"}}, true, "h2"},
		{"HTTP/1.1 alone offered", &tls.Config{ServerName: "api.test", NextProtos: []string{"http/1.1"}}, true, "http/1.1"},
		{"another name", &tls.Config{ServerName: "other.test"}, false, ""},
		{"a subdomain", &tls.Config{ServerName: "a.api.test"}, false, ""},
		{"the address the sinkhole gave", &tls.Config{ServerName: "198.18.0.1"}, false, ""},
		{"TLS 1.1 at most", &tls.Config{ServerName: "api.test", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := w.dial(t.Context(), "tcp", fmt.Sprintf("api.test:%d", up.port))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			c.cfg.RootCAs = pool
			tc := tls.Client(conn, c.cfg)
			tc.SetDeadline(time.Now().Add(10 * time.Second))
			err = tc.Handshake()
			if (err == nil) != c.ok {
				t.Fatalf("handshake error %v, want ok=%v", err, c.ok)
			}
			if err == nil && tc.ConnectionState().NegotiatedProtocol != c.alpn {
				t.Errorf("negotiated %q, want %q", tc.ConnectionState().NegotiatedProtocol, c.alpn)
			}
		})
	}
	t.Run("no server name: the certificate is for the resolved name", func(t *testing.T) {
		conn, err := w.dial(t.Context(), "tcp", fmt.Sprintf("api.test:%d", up.port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		leaf := tc.ConnectionState().PeerCertificates[0]
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "api.test", Roots: pool}); err != nil {
			t.Errorf("the certificate is not for api.test: %v", err)
		}
	})
}
