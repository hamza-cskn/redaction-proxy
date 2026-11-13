package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// pki is a CA and a client pair it signed, PEM without the final newline as
// the store keeps detected values.
type pki struct {
	ca         *x509.Certificate
	cert, key  string
	pool       *x509.CertPool
	clientName string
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
	enc := func(typ string, b []byte) string {
		return strings.TrimSuffix(string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})), "\n")
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pki{ca: caCert, cert: enc("CERTIFICATE", der), key: enc("PRIVATE KEY", kd), pool: pool, clientName: clientName}
}

// standinWorld is a world whose store holds a real client pair and the
// dummy that stands in for it, as the scrub leaves them.
func standinWorld(t *testing.T, real pki) (*world, tls.Certificate) {
	t.Helper()
	w := newWorld(t, allowAll, nil)
	o := store.Origin{Source: store.SourceFile, Ref: "kubeconfig"}
	certMk, _ := w.store.Register(real.cert, marker.Certificate, o)
	keyMk, _ := w.store.Register(real.key, marker.PrivateKey, o)
	dummy := newPKI(t, "redaction proxy CA", certMk)
	w.store.AddStandin(store.Standin{Cert: marker.FindAll(certMk)[0].ID, Key: marker.FindAll(keyMk)[0].ID,
		CertPEM: dummy.cert + "\n", KeyPEM: dummy.key + "\n"})
	pair, err := tls.X509KeyPair([]byte(dummy.cert), []byte(dummy.key))
	if err != nil {
		t.Fatal(err)
	}
	return w, pair
}

// mtlsServer requires a client certificate from one of clientCAs and
// answers with the name in the one it got.
func (w *world) mtlsServer(clientCAs *x509.CertPool) *upstream {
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
		ClientAuth:     tls.RequireAndVerifyClientCert,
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

// The client presents the dummy; the server, which accepts the real
// certificate's issuer, gets the real certificate.
func TestClientCertificateStandin(t *testing.T) {
	real := newPKI(t, "kubernetes", "docker-for-desktop")
	w, dummy := standinWorld(t, real)
	up := w.mtlsServer(real.pool)
	code, body := status(t, w.as(&dummy), endpoint("https", "k8s.test", up, "/api"))
	if code != 200 || !strings.Contains(body, `"user":"docker-for-desktop"`) {
		t.Fatalf("got %d %s; want the real certificate upstream", code, body)
	}
	if !strings.Contains(w.logs.String(), "client certificate presented") {
		t.Errorf("not logged:\n%s", w.logs)
	}
}

// The real certificate goes nowhere else: not to a server that asks for
// another issuer, not for a client that presented no stand-in.
func TestClientCertificateWithheld(t *testing.T) {
	real := newPKI(t, "kubernetes", "docker-for-desktop")
	other := newPKI(t, "another-ca", "someone")

	t.Run("server asks for another issuer", func(t *testing.T) {
		w, dummy := standinWorld(t, real)
		up := w.mtlsServer(other.pool)
		if code, body := status(t, w.as(&dummy), endpoint("https", "k8s.test", up, "/api")); code == 200 {
			t.Fatalf("got %d %s", code, body)
		}
		if up.count() != 0 || !strings.Contains(w.logs.String(), "client certificate withheld") {
			t.Errorf("upstream saw %d requests; logs:\n%s", up.count(), w.logs)
		}
	})
	t.Run("client presents no certificate", func(t *testing.T) {
		w, _ := standinWorld(t, real)
		up := w.mtlsServer(real.pool)
		if code, body := status(t, w.as(nil), endpoint("https", "k8s.test", up, "/api")); code == 200 {
			t.Fatalf("got %d %s", code, body)
		}
		if strings.Contains(w.logs.String(), "client certificate presented") {
			t.Error("real certificate presented without a stand-in")
		}
	})
	t.Run("client presents a certificate that is no stand-in", func(t *testing.T) {
		w, _ := standinWorld(t, real)
		up := w.mtlsServer(real.pool)
		stranger := newPKI(t, "kubernetes", "stranger")
		pair, _ := tls.X509KeyPair([]byte(stranger.cert), []byte(stranger.key))
		if code, body := status(t, w.as(&pair), endpoint("https", "k8s.test", up, "/api")); code == 200 {
			t.Fatalf("got %d %s", code, body)
		}
		if strings.Contains(w.logs.String(), "client certificate presented") {
			t.Error("real certificate presented for a certificate that is no stand-in")
		}
	})
}
