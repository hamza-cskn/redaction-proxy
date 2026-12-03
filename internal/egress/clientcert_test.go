package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// pki is a CA and a client pair it signed, made at test time.
type pki struct {
	cert, key string // PEM
	pool      *x509.CertPool
}

func newPKI(t *testing.T, caName, clientName string) pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: caName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: clientName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pki{cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})), pool: pool}
}

// standinWorld is a world whose store holds a real client pair, as a
// kubeconfig's base64 fields register it, and the stand-in for it, as the
// launcher's scrub leaves them. It returns the real key's marker ID and
// the stand-in pair the sandbox holds.
func standinWorld(t *testing.T, real pki, tweak func(*Config)) (*world, string, tls.Certificate) {
	t.Helper()
	w := newWorld(t, allowAll, tweak)
	o := store.Origin{Source: store.SourceFile, Ref: "/home/sandbox/.kube/config"}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	certMk, _ := w.store.Register(b64(real.cert), marker.Certificate, o)
	keyMk, _ := w.store.Register(b64(real.key), marker.PrivateKey, o)
	keyID := marker.FindAll(keyMk)[0].ID
	standin := newPKI(t, "redaction proxy CA", certMk)
	w.store.AddStandin(store.Standin{Cert: marker.FindAll(certMk)[0].ID, Key: keyID, CertPEM: standin.cert, KeyPEM: standin.key})
	pair, err := tls.X509KeyPair([]byte(standin.cert), []byte(standin.key))
	if err != nil {
		t.Fatal(err)
	}
	return w, keyID, pair
}

// bindStandin binds the stand-in for the key with marker ID keyID to host,
// as the launcher does from the mounted file's own context.
func bindStandin(w *world, keyID, host string) {
	for _, sd := range w.store.Standins() {
		if sd.Key == keyID {
			sd.Hosts = append(sd.Hosts, host)
			w.store.AddStandin(sd)
		}
	}
}

// mtlsServer requires a client certificate from one of clientCAs and
// answers with the name in the one it got.
func (w *world) mtlsServer(clientCAs *x509.CertPool) *upstream {
	return w.mtlsServerAuth(tls.RequireAndVerifyClientCert, clientCAs)
}

func (w *world) mtlsServerAuth(auth tls.ClientAuthType, clientCAs *x509.CertPool) *upstream {
	u := &upstream{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.reqs = append(u.reqs, r)
		u.body = append(u.body, nil)
		u.mu.Unlock()
		io.WriteString(rw, `{"user":"`+r.TLS.PeerCertificates[0].Subject.CommonName+`"}`)
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return w.upCA.Leaf(hello.ServerName) },
		ClientAuth:     auth,
		ClientCAs:      clientCAs,
	}
	srv.StartTLS()
	w.t.Cleanup(srv.Close)
	u.port = srv.Listener.Addr().(*net.TCPAddr).Port
	return u
}

// as returns a world client that presents cert, the way kubectl presents
// the client certificate of its kubeconfig.
func (w *world) as(cert *tls.Certificate) *http.Client {
	tr := w.client.Transport.(*http.Transport).Clone()
	if cert != nil {
		tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}

func status(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const realUser = `"user":"cluster-admin"`

// The client presents the stand-in; toward the host the real key is bound
// to, whose server accepts the real certificate's issuer, the proxy
// presents the real certificate.
func TestClientCertificateBound(t *testing.T) {
	real := newPKI(t, "kubernetes", "cluster-admin")
	w, keyID, standin := standinWorld(t, real, nil)
	bindStandin(w, keyID, "k8s.test")
	up := w.mtlsServer(real.pool)
	code, body := status(t, w.as(&standin), endpoint("https", "k8s.test", up, "/api"))
	if code != 200 || !strings.Contains(body, realUser) {
		t.Fatalf("got %d %s; want the real certificate upstream", code, body)
	}
	if !strings.Contains(w.logs.String(), "client certificate presented") || len(w.store.Pending()) != 0 {
		t.Errorf("pending %v; logs:\n%s", w.store.Pending(), w.logs)
	}
}

// Toward a host the real key isn't bound to, the proxy presents nothing
// and queues the use for the user's approval on the console; once
// approved, for that host only, it presents the real certificate there.
// Neither an approval of the key in another field nor one for another
// host stands in for it.
func TestClientCertificateApproval(t *testing.T) {
	real := newPKI(t, "kubernetes", "cluster-admin")
	bus := alarm.New(alarm.Config{})
	w, keyID, standin := standinWorld(t, real, func(c *Config) { c.Strict, c.Alarms = true, bus })
	bindStandin(w, keyID, "k8s.test")
	// A binding of the key elsewhere, as a kubeconfig the sandbox wrote in
	// the workspace would make, is no binding of the stand-in.
	w.store.Bind(keyID, store.Binding{Host: "other.test", Position: "auth", Ref: "/workspace/kubeconfig"})
	up := w.mtlsServer(real.pool)
	url := endpoint("https", "other.test", up, "/api")

	if code, body := status(t, w.as(&standin), url); code == 200 {
		t.Fatalf("got %d %s toward a host the key isn't bound to", code, body)
	}
	p := w.store.Pending()
	if up.count() != 0 || len(p) != 1 || p[0].ID != keyID || p[0].Host != "other.test" || p[0].Position != "client-cert" || p[0].Type != marker.PrivateKey {
		t.Fatalf("upstream saw %d requests; pending %+v", up.count(), p)
	}
	if ev := bus.Recent(0); len(ev) != 1 || ev[0].Severity != alarm.Notice || ev[0].MarkerID != keyID || ev[0].Dest != "other.test" {
		t.Errorf("events %+v", ev)
	}

	// An approval of the key in another field doesn't count.
	w.store.Queue(store.Approval{ID: keyID, Host: "other.test", Position: "auth"})
	approve := func(host, pos string) {
		for i, a := range w.store.Pending() {
			if a.Host == host && a.Position == pos {
				w.store.Decide(i, true)
				return
			}
		}
		t.Fatalf("no pending %s %s", host, pos)
	}
	approve("other.test", "auth")
	if code, _ := status(t, w.as(&standin), url); code == 200 {
		t.Fatal("an approval in the auth field presented the certificate")
	}
	// An approval for this host presents it here, and nowhere else.
	approve("other.test", "client-cert")
	if code, body := status(t, w.as(&standin), url); code != 200 || !strings.Contains(body, realUser) {
		t.Fatalf("got %d %s after the approval", code, body)
	}
	if code, _ := status(t, w.as(&standin), endpoint("https", "third.test", up, "/api")); code == 200 {
		t.Fatal("an approval for one host presented the certificate to another")
	}
}

// The real certificate goes nowhere else, even toward its bound host: not
// to a server that asks for another issuer, not for a client that
// presented no stand-in, a certificate that is no stand-in, or the
// stand-in certificate without its key.
func TestClientCertificateWithheld(t *testing.T) {
	real := newPKI(t, "kubernetes", "cluster-admin")
	bound := func(t *testing.T) (*world, tls.Certificate) {
		w, keyID, standin := standinWorld(t, real, nil)
		bindStandin(w, keyID, "k8s.test")
		return w, standin
	}
	presented := func(t *testing.T, w *world, c *tls.Certificate, up *upstream) {
		t.Helper()
		if code, body := status(t, w.as(c), endpoint("https", "k8s.test", up, "/api")); code == 200 {
			t.Fatalf("got %d %s", code, body)
		}
		if strings.Contains(w.logs.String(), "client certificate presented") || up.count() != 0 {
			t.Errorf("the real certificate was presented; logs:\n%s", w.logs)
		}
	}

	t.Run("server asks for another issuer", func(t *testing.T) {
		w, standin := bound(t)
		other := newPKI(t, "another-ca", "someone")
		presented(t, w, &standin, w.mtlsServer(other.pool))
		if !strings.Contains(w.logs.String(), "client certificate withheld") {
			t.Errorf("not logged:\n%s", w.logs)
		}
	})
	t.Run("client presents no certificate", func(t *testing.T) {
		w, _ := bound(t)
		presented(t, w, nil, w.mtlsServer(real.pool))
	})
	t.Run("client presents a certificate that is no stand-in", func(t *testing.T) {
		w, _ := bound(t)
		stranger := newPKI(t, "kubernetes", "stranger")
		pair, _ := tls.X509KeyPair([]byte(stranger.cert), []byte(stranger.key))
		presented(t, w, &pair, w.mtlsServer(real.pool))
	})
	t.Run("client presents the stand-in without its key", func(t *testing.T) {
		w, standin := bound(t)
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		forged := tls.Certificate{Certificate: standin.Certificate, PrivateKey: other}
		presented(t, w, &forged, w.mtlsServer(real.pool))
	})
	t.Run("no queue without a request for a certificate", func(t *testing.T) {
		w, _, standin := standinWorld(t, real, nil)
		up := w.serve(true, jsonHandler(`{}`))
		if code, body := status(t, w.as(&standin), endpoint("https", "other.test", up, "/")); code != 200 {
			t.Fatalf("got %d %s", code, body)
		}
		if len(w.store.Pending()) != 0 {
			t.Errorf("queued for a server that asked for no certificate: %+v", w.store.Pending())
		}
	})
}

// A server that names no issuer takes any (RFC 8446 4.3.2), as k3s's
// front listener on 6443 does: it verifies the client certificate itself. Toward
// the bound host the proxy presents the real certificate.
func TestClientCertificateServerNamesNoIssuer(t *testing.T) {
	real := newPKI(t, "kubernetes", "cluster-admin")
	w, keyID, standin := standinWorld(t, real, nil)
	bindStandin(w, keyID, "k8s.test")
	up := w.mtlsServerAuth(tls.RequireAnyClientCert, nil)
	code, body := status(t, w.as(&standin), endpoint("https", "k8s.test", up, "/api"))
	if code != 200 || !strings.Contains(body, realUser) {
		t.Fatalf("got %d %s; want the real certificate upstream", code, body)
	}
}
