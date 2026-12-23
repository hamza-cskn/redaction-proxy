package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"redactproxy/internal/ca"
	"redactproxy/internal/gateway"
)

// With the default policy, a large Go module arrives from the bucket that
// proxy.golang.org sends it on to: the app gives its gateway to what follows
// the redirect.
func TestRegistrySendsOnThroughApp(t *testing.T) {
	const registry, bucket = "proxy.golang.org", "storage.googleapis.com"
	dir := t.TempDir()
	upCA, err := ca.LoadOrCreate(filepath.Join(dir, "up.bin"), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == registry {
			http.Redirect(w, r, "https://"+bucket+"/proxy-golang-org-prod/1?Signature=1", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		io.WriteString(w, "from "+r.Host)
	}))
	up.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(h.ServerName) }}
	up.StartTLS()
	t.Cleanup(up.Close)

	trusting := func(pem []byte) *x509.CertPool {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		return pool
	}
	var to atomic.Value // where the sandbox's connection goes
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		if cfg.Policy, err = gateway.LoadPolicy("../../deploy/default-policy.json"); err != nil {
			t.Fatal(err)
		}
		cfg.UpstreamRoots = trusting(upCA.CertPEM())
		cfg.OrigDst = func(net.Conn) (netip.AddrPort, error) { return to.Load().(netip.AddrPort), nil }
		cfg.Resolve = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("172.217.16.155")}, nil
		}
		cfg.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
		}
		cfg.CAPath, cfg.CACertOut = filepath.Join(dir, "ca.bin"), filepath.Join(dir, "ca.pem")
		if ls.Gateway, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	})
	as, err := r.resolve(t, registry)
	if err != nil {
		t.Fatal(err)
	}
	to.Store(netip.AddrPortFrom(as[0], 443))
	pem, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	for i := 0; i < 500 && len(pem) == 0; i++ { // the names are served first
		time.Sleep(10 * time.Millisecond)
		pem, err = os.ReadFile(filepath.Join(dir, "ca.pem"))
	}
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trusting(pem)},
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", r.gateway) },
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("https://" + registry + "/modernc.org/sqlite/@v/v1.40.0.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || resp.StatusCode != http.StatusOK || string(body) != "from "+bucket {
		t.Errorf("%s, %q, %v", resp.Status, body, err)
	}
}
