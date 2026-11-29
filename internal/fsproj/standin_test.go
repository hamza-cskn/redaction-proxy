package fsproj

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// tlsPair returns a certificate and its key as PEM, made at test time.
func tlsPair(t *testing.T) (certPEM, keyPEM string, key *rsa.PrivateKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "web.corp.internal"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", der), enc("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), k
}

// A certificate and its key in workspace files are projected as a dummy
// pair programs parse and that still matches, in the files and in a Secret
// manifest's base64; the real files stay as they are, and what the sandbox
// writes of a stand-in lands as the real value where a marker would.
func TestProjectsCertificateStandins(t *testing.T) {
	certPEM, keyPEM, k := tlsPair(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	manifest := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: web\ndata:\n  tls.crt: " + b64(certPEM) + "\n  tls.key: " + b64(keyPEM) + "\n"
	real := map[string]string{"tls.crt": certPEM, "tls.key": keyPEM, "deploy/secret.yaml": manifest}
	r := newRig(t, true, real)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	for f := range real {
		got := r.readProj(f)
		testkit.AssertNoKeyMaterial(t, got, f, x509.MarshalPKCS1PrivateKey(k), p8, k.D.Bytes())
		testkit.AssertNoLeak(t, got, f, certPEM[600:640], b64(certPEM)[800:840])
		if len(marker.FindAll(got)) != 0 {
			t.Errorf("%s keeps a marker:\n%s", f, got)
		}
	}
	if _, err := tls.X509KeyPair([]byte(r.readProj("tls.crt")), []byte(r.readProj("tls.key"))); err != nil {
		t.Fatalf("the projected files don't load as a pair: %v", err)
	}
	field := func(name string) []byte {
		s := r.readProj("deploy/secret.yaml")
		v := s[strings.Index(s, name+": ")+len(name)+2:]
		b, err := base64.StdEncoding.DecodeString(v[:strings.IndexByte(v, '\n')])
		if err != nil {
			t.Fatalf("%s is not base64: %v", name, err)
		}
		return b
	}
	if _, err := tls.X509KeyPair(field("tls.crt"), field("tls.key")); err != nil {
		t.Errorf("the manifest's pair doesn't load: %v", err)
	}
	if _, err := tls.X509KeyPair([]byte(r.readProj("tls.crt")), field("tls.key")); err != nil {
		t.Errorf("the manifest's key doesn't match the file's certificate: %v", err)
	}
	if n := len(r.st.Standins()); n != 0 {
		t.Errorf("%d workspace stand-ins are among those the proxy presents", n)
	}

	// The sandbox edits around the stand-ins: the real values stay.
	r.sandboxWrite("tls.crt", "# web\n"+r.readProj("tls.crt"))
	r.sandboxWrite("deploy/secret.yaml", strings.Replace(r.readProj("deploy/secret.yaml"), "name: web", "name: web2", 1))
	if got := r.readReal("tls.crt"); got != "# web\n"+certPEM {
		t.Errorf("tls.crt on the real disk:\n%s", got)
	}
	if got, want := r.readReal("deploy/secret.yaml"), strings.Replace(manifest, "name: web", "name: web2", 1); got != want {
		t.Errorf("the manifest on the real disk:\n%s", got)
	}
	if got := r.readReal("tls.key"); got != keyPEM {
		t.Errorf("tls.key changed on the real disk")
	}

	// A copy of the key's file is a secret file: it gets the real key. In
	// any other file the stand-in lands as the marker, never as itself.
	r.sandboxWrite("backup.key", r.readProj("tls.key"))
	if got := r.readReal("backup.key"); got != keyPEM {
		t.Errorf("the copied key on the real disk:\n%s", got)
	}
	r.sandboxWrite("notes.txt", r.readProj("tls.key"))
	if got := r.readReal("notes.txt"); len(marker.FindAll(got)) != 1 || strings.Contains(got, "BEGIN") {
		t.Errorf("a stand-in key in a file that doesn't hold it:\n%s", got)
	}
	if len(r.events(alarm.Notice)) == 0 {
		t.Errorf("no notice for the key left as its marker")
	}
}
