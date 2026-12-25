package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// h2Client is an agent-side client that speaks HTTP/2 over TLS.
func h2Client(w *world) *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(w.caPEM)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool}, DialContext: w.dial, ForceAttemptHTTP2: true, DisableCompression: true}}
}

// serveH2 is serve over TLS with HTTP/2 offered.
func (w *world) serveH2(h http.HandlerFunc) *upstream {
	u := &upstream{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.reqs = append(u.reqs, r)
		u.body = append(u.body, nil)
		u.mu.Unlock()
		h(rw, r)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return w.upCA.Leaf(hello.ServerName)
	}}
	srv.StartTLS()
	w.t.Cleanup(srv.Close)
	u.port = srv.Listener.Addr().(*net.TCPAddr).Port
	return u
}

// HTTP/2 is spoken on both sides, each side as its peer offers: requests
// are checked and responses redacted as in HTTP/1.1, several at a time on
// one connection.
func TestHTTP2BothSides(t *testing.T) {
	for _, c := range []struct {
		name           string
		clientH2, upH2 bool
	}{{"both", true, true}, {"client only", true, false}, {"upstream only", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, allowAll, nil)
			echo := func(rw http.ResponseWriter, r *http.Request) {
				rw.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(rw, `{"proto":%d,"auth":%q,"issued":%q}`, r.ProtoMajor, r.Header.Get("Authorization"), testkit.GitHub(500)+r.URL.Query().Get("n"))
			}
			up := w.serve(true, echo)
			if c.upH2 {
				up = w.serveH2(echo)
			}
			client := w.client
			if c.clientH2 {
				client = h2Client(w)
			}
			secret := testkit.GitHub(501)
			mk, _ := w.store.Register(secret, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "api.test"})
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					req, _ := http.NewRequest("GET", endpoint("https", "api.test", up, fmt.Sprintf("/v1?n=%d", i)), nil)
					req.Header.Set("Authorization", "Bearer "+mk)
					resp, err := client.Do(req)
					if err != nil {
						t.Error(err)
						return
					}
					defer resp.Body.Close()
					b, _ := io.ReadAll(resp.Body)
					body := string(b)
					if want := map[bool]int{true: 2, false: 1}; resp.ProtoMajor != want[c.clientH2] || !strings.Contains(body, fmt.Sprintf(`"proto":%d`, want[c.upH2])) {
						t.Errorf("client side HTTP/%d, body %s", resp.ProtoMajor, body)
					}
					testkit.AssertNoLeak(t, body, "response", secret, testkit.GitHub(500))
					if testkit.Markers(body) != 2 {
						t.Errorf("body %s", body)
					}
				}()
			}
			wg.Wait()
			if r, _ := up.last(t); r == nil || r.Header.Get("Authorization") != "Bearer "+secret {
				t.Errorf("the upstream did not get the value back")
			}
		})
	}
}

// HTTP/2 in clear, by prior knowledge, is inspected as HTTP and goes on
// as HTTP/2 in clear.
func TestHTTP2InClear(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	secret := testkit.GitHub(510)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(rw, `{"proto":%d,"token":%q}`, r.ProtoMajor, secret)
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	tr := &http.Transport{DialContext: w.dial, Protocols: new(http.Protocols)}
	tr.Protocols.SetUnencryptedHTTP2(true)
	client := &http.Client{Timeout: 10 * time.Second, Transport: tr}
	resp, err := client.Get(fmt.Sprintf("http://api.test:%d/v1", srv.Listener.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 || !strings.Contains(string(b), `"proto":2`) || testkit.Markers(string(b)) != 1 {
		t.Errorf("HTTP/%d, body %s", resp.ProtoMajor, b)
	}
	testkit.AssertNoLeak(t, string(b), "response", secret)
}

// grpcFrame is one gRPC message on the wire.
func grpcFrame(msg string) []byte {
	b := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(b[1:], uint32(len(msg)))
	return append(b, msg...)
}

// grpcEcho answers each message with itself, or with its size, as it comes,
// and ends with a status trailer.
func grpcEcho(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/grpc")
	rw.Header().Set("X-Auth-Seen", r.Header.Get("Authorization"))
	rw.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	if r.URL.Path == "/svc/Refused" {
		rw.Header().Del("Trailer")
		rw.Header().Set("Grpc-Status", "7")
		return
	}
	rw.(http.Flusher).Flush()
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(r.Body, hdr); err != nil {
			break
		}
		msg := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
		if _, err := io.ReadFull(r.Body, msg); err != nil {
			return
		}
		if r.URL.Path == "/svc/Size" {
			msg = []byte(strconv.Itoa(len(msg)))
		}
		rw.Write(grpcFrame(string(msg)))
		rw.(http.Flusher).Flush()
	}
	rw.Header().Set("Grpc-Status", "0")
	rw.Header().Set("Grpc-Message", "done for "+r.Header.Get("X-Issued"))
}

// gRPC goes only to a host the policy lets go uninspected: there its
// messages stream both ways, scanned for known values, its metadata is
// treated as headers are, and its trailers come back redacted. Elsewhere
// it is refused with a reason.
func TestGRPC(t *testing.T) {
	policy := gateway.PolicyConfig{Allow: []string{"*.test:*"}, Uninspected: []string{"grpc.test"}}
	w := newWorld(t, policy, nil)
	up := w.serveH2(grpcEcho)
	client := h2Client(w)
	secret, issued := testkit.GitHub(520), testkit.GitHub(521)
	mk, _ := w.store.Register(secret, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "grpc.test"})
	call := func(host, path string, hdr map[string]string) (*http.Response, *io.PipeWriter, error) {
		pr, pw := io.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		t.Cleanup(cancel)
		req, _ := http.NewRequestWithContext(ctx, "POST", endpoint("https", host, up, path), pr)
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Transport.RoundTrip(req)
		return resp, pw, err
	}
	read := func(resp *http.Response) string {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(resp.Body, hdr); err != nil {
			t.Fatalf("no message back: %v", err)
		}
		msg := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
		io.ReadFull(resp.Body, msg)
		return string(msg)
	}

	t.Run("messages stream both ways", func(t *testing.T) {
		resp, pw, err := call("grpc.test", "/svc/Echo", map[string]string{"Authorization": "Bearer " + mk, "X-Issued": issued})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("X-Auth-Seen") != "Bearer "+mk {
			t.Fatalf("status %d, headers %v", resp.StatusCode, resp.Header)
		}
		for _, m := range []string{"one", "two\x00\xff"} {
			pw.Write(grpcFrame(m)) // each answer comes while the call is open
			if got := read(resp); got != m {
				t.Errorf("message %q came back as %q", m, got)
			}
		}
		pw.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.Trailer.Get("Grpc-Status") != "0" || !strings.HasPrefix(resp.Trailer.Get("Grpc-Message"), "done for __redacted_") {
			t.Errorf("trailer %v", resp.Trailer)
		}
		testkit.AssertNoLeak(t, fmt.Sprint(resp.Trailer), "trailer", issued)
		if r, _ := up.last(t); r.Header.Get("Authorization") != "Bearer "+secret || r.ProtoMajor != 2 {
			t.Errorf("upstream saw HTTP/%d and authorization %q", r.ProtoMajor, r.Header.Get("Authorization"))
		}
	})
	t.Run("a status without messages", func(t *testing.T) {
		resp, pw, err := call("grpc.test", "/svc/Refused", nil)
		if err != nil {
			t.Fatal(err)
		}
		pw.Close()
		defer resp.Body.Close()
		if resp.Header.Get("Grpc-Status") != "7" {
			t.Errorf("headers %v", resp.Header)
		}
	})
	t.Run("a known value in a message cuts the call off", func(t *testing.T) {
		other := testkit.GitHub(522)
		w.store.Register(other, marker.Token, store.Origin{Source: store.SourceFile})
		resp, pw, err := call("grpc.test", "/svc/Echo", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		pw.Write(grpcFrame("before"))
		if got := read(resp); got != "before" {
			t.Fatalf("got %q", got)
		}
		go pw.Write(grpcFrame("the value " + other))
		b, err := io.ReadAll(resp.Body)
		if err == nil {
			t.Errorf("the call ended well, with %q", b)
		}
		testkit.AssertNoLeak(t, string(b), "the echo", other)
	})
	t.Run("an address's digits in a drawing are none", func(t *testing.T) {
		w.store.Register("5.5.5.5", marker.IP, store.Origin{Source: store.SourceFile})
		resp, pw, err := call("grpc.test", "/svc/Size", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		icon := `\x12\x20<path d="M16 2c.6.2.7.5.5.5.5z"/>`
		pw.Write(grpcFrame(icon))
		if got := read(resp); got != strconv.Itoa(len(icon)) {
			t.Fatalf("got %q", got)
		}
		go pw.Write(grpcFrame("IP 5.5.5.5.443 > 192.0.2.7.51234"))
		if b, err := io.ReadAll(resp.Body); err == nil {
			t.Errorf("the call ended well, with %q", b)
		}
	})
	t.Run("refused toward another host", func(t *testing.T) {
		n := up.count()
		resp, pw, err := call("api.test", "/svc/Echo", nil)
		if err != nil {
			t.Fatal(err)
		}
		pw.Close()
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "uninspected") || up.count() != n {
			t.Errorf("status %d, body %q, %d requests upstream", resp.StatusCode, b, up.count()-n)
		}
	})
}
