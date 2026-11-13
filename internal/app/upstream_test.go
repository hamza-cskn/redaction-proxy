package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// A CA the scrub replaced with the proxy CA is trusted for the proxy's own
// connections, besides the roots it already had.
func TestUpstreamRootsFromStore(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	cert, _ := x509.ParseCertificate(der)
	verifies := func(p *x509.CertPool) bool {
		_, err := cert.Verify(x509.VerifyOptions{Roots: p})
		return err == nil
	}

	given := x509.NewCertPool()
	if got := upstreamRoots(given, st); got != given {
		t.Error("roots changed without upstream CAs")
	}
	caPEM := strings.TrimSuffix(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "\n")
	mk, _ := st.Register(caPEM, marker.Certificate, store.Origin{Source: store.SourceFile})
	st.TrustUpstream(marker.FindAll(mk)[0].ID)
	if !verifies(upstreamRoots(given, st)) || !verifies(upstreamRoots(nil, st)) {
		t.Error("the scrubbed CA is not trusted")
	}
	if verifies(given) {
		t.Error("the given pool was changed in place")
	}
}
