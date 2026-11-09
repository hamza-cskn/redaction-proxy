package ca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestLoadOrCreatePersistsOneCA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.bin")
	a, err := LoadOrCreate(path, key(1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(path, key(1))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.CertPEM(), b.CertPEM()) {
		t.Fatal("a second start made a new CA: one CA per install (§12)")
	}
	blk, _ := pem.Decode(a.CertPEM())
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 || !cert.MaxPathLenZero {
		t.Fatalf("not a constrained CA certificate: %+v %v", cert, err)
	}
	if _, err := LoadOrCreate(path, key(2)); err == nil {
		t.Fatal("loaded with the wrong key")
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, a.keyDER) {
		t.Fatal("the CA key is stored in the clear")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", info.Mode().Perm())
	}
}

func TestLeafCertificates(t *testing.T) {
	a, err := LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), key(1))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.CertPEM())
	for _, name := range []string{"example.com", "10.1.2.3", "__redacted_hostname_0123456789abcdef0123456789abcdef__"} {
		c, err := a.Leaf(name)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if life := leaf.NotAfter.Sub(time.Now()); life > 25*time.Hour || life < time.Hour {
			t.Errorf("%s: leaf lives %v; leaves are short-lived (§12)", name, life)
		}
		if again, _ := a.Leaf(name); again != c {
			t.Errorf("%s: leaf not cached", name)
		}
	}
	x, _ := a.Leaf("a.example")
	y, _ := a.Leaf("b.example")
	if x == y {
		t.Fatal("different names share a leaf")
	}
}

// A TLS client that trusts the CA completes a handshake for any name.
func TestHandshake(t *testing.T) {
	a, err := LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), key(1))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.CertPEM())
	srv := &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return a.Leaf(h.ServerName) }}
	l, err := tls.Listen("tcp", "127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestLeafRejectsBadNames(t *testing.T) {
	a, _ := LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), key(1))
	for _, n := range []string{"", "a b", "x\x00y"} {
		if _, err := a.Leaf(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}
