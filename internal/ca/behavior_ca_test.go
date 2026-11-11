package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/testkit"
)

func newBehaviorCA(t *testing.T) (*CA, *x509.CertPool) {
	t.Helper()
	a, err := LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), key(1))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.CertPEM())
	return a, pool
}

// A leaf is for the one name it was asked for: the gateway mints one per
// connection, and a client that trusts the CA accepts it for that name and
// for no other.
func TestBehaviorLeafNames(t *testing.T) {
	a, pool := newBehaviorCA(t)
	label63 := strings.Repeat("a", 63)
	for _, c := range []struct {
		name    string
		server  string
		mint    bool   // Leaf returns a certificate
		verify  string // a name it must verify for ("" → server)
		refuses string // a name it must not verify for
		gap     testkit.Gap
	}{
		{"a host name", "api.example.com", true, "", "evil.example.com", testkit.Works},
		{"a single label", "localhost", true, "", "example.com", testkit.Works},
		{"an IPv4 literal", "203.0.113.9", true, "", "203.0.113.10", testkit.Works},
		{"an IPv6 literal", "2001:db8::7", true, "", "2001:db8::8", testkit.Works},
		{"punycode (IDN as sent in SNI)", "xn--bcher-kva.example", true, "", "bucher.example", testkit.Works},
		{"a marker name", "__redacted_hostname_0123456789abcdef0123456789abcdef__", true, "", "example.com", testkit.Works},
		{"a 63-byte label", label63 + ".example.com", true, "", "example.com", testkit.Works},
		{"a 253-byte name", strings.Join([]string{label63, label63, label63, strings.Repeat("b", 61)}, "."), true, "", "example.com", testkit.Works},
		// A wildcard is not a server name: no client sends one, and a leaf
		// for it would stand for every host under the domain.
		{"a wildcard", "*.example.com", false, "", "", testkit.Wrong},
		{"a bare star", "*", false, "", "", testkit.Wrong},
		{"raw Unicode (not what SNI carries)", "bücher.example", false, "", "", testkit.Works},
		{"a space", "a b.example", false, "", "", testkit.Works},
		{"a NUL (name truncation)", "good.example\x00.evil.example", false, "", "", testkit.Works},
		{"a newline", "a.example\nb.example", false, "", "", testkit.Works},
		{"empty", "", false, "", "", testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, err := a.Leaf(c.server)
			if !c.mint {
				testkit.Check(t, c.gap, err != nil, "Leaf(%q) minted a certificate", c.server)
				return
			}
			if err != nil {
				t.Fatalf("Leaf(%q): %v", c.server, err)
			}
			leaf := l.Leaf
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.server, Roots: pool}); err != nil {
				t.Errorf("does not verify for its own name: %v", err)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.refuses, Roots: pool}); err == nil {
				t.Errorf("verifies for %q too", c.refuses)
			}
			if len(leaf.DNSNames)+len(leaf.IPAddresses) != 1 || len(leaf.URIs)+len(leaf.EmailAddresses) != 0 {
				t.Errorf("subject alternative names: %v %v", leaf.DNSNames, leaf.IPAddresses)
			}
			for _, n := range leaf.DNSNames {
				if strings.Contains(n, "*") {
					t.Errorf("wildcard name %q", n)
				}
			}
			// A leaf can sign nothing: it is no CA, and only a server.
			if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
				t.Errorf("leaf usages: CA=%v key usage %b, extended %v", leaf.IsCA, leaf.KeyUsage, leaf.ExtKeyUsage)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
				t.Error("the leaf is good for client authentication")
			}
			if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 26*time.Hour {
				t.Errorf("leaf lives %v", life)
			}
			// Each leaf has its own key, never the CA's.
			if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || pub.Equal(a.cert.PublicKey) {
				t.Error("the leaf uses the CA's key")
			}
		})
	}
}

// The CA certificate handed to the agent signs leaves and nothing below
// them, and the file on disk holds no readable key.
func TestBehaviorCACertificate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "ca.bin")
	a, err := LoadOrCreate(path, key(1))
	if err != nil {
		t.Fatal(err)
	}
	c := a.cert
	if !c.IsCA || !c.BasicConstraintsValid || !c.MaxPathLenZero || c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatalf("CA constraints: %+v", c)
	}
	if life := time.Until(c.NotAfter); life < 9*365*24*time.Hour || life > 11*365*24*time.Hour {
		t.Fatalf("the CA lives %v", life)
	}
	if rest, _ := pem.Decode(a.CertPEM()); rest == nil || bytes.Contains(a.CertPEM(), []byte("PRIVATE")) {
		t.Fatal("CertPEM is not just a certificate")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, a.keyDER) || bytes.Contains(raw, c.Raw) || bytes.Contains(raw, []byte("redaction proxy CA")) {
		t.Fatal("the CA file holds the key or the certificate in the clear")
	}
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is open to others: %v %v", p, fi.Mode(), err)
		}
	}
	// A leaf signed by a leaf's key is not trusted: the path length is zero.
	pool := x509.NewCertPool()
	pool.AddCert(c)
	l, _ := a.Leaf("mid.example")
	inter := x509.NewCertPool()
	inter.AddCert(l.Leaf)
	sub := &CA{cert: l.Leaf, key: l.PrivateKey.(*ecdsa.PrivateKey), cache: map[string]*tls.Certificate{}}
	forged, err := sub.Leaf("bank.example")
	if err == nil {
		if _, err := forged.Leaf.Verify(x509.VerifyOptions{DNSName: "bank.example", Roots: pool, Intermediates: inter}); err == nil {
			t.Fatal("a certificate signed with a leaf's key is trusted")
		}
	}
}

// Whatever is wrong with the CA file or the key, the proxy doesn't start
// with a fresh CA in its place: the agent's trust store holds the old one.
func TestBehaviorLoadFailsClosed(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "ca.bin")
	if _, err := LoadOrCreate(good, key(1)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(good)
	flip := func(i int) []byte { b := bytes.Clone(raw); b[i] ^= 1; return b }
	for _, c := range []struct {
		name string
		data []byte
		key  []byte
	}{
		{"another key", raw, key(2)},
		{"a flipped byte in the magic", flip(0), key(1)},
		{"a flipped byte in the nonce", flip(len(fileMagic) + 1), key(1)},
		{"a flipped byte in the body", flip(len(raw) / 2), key(1)},
		{"a flipped last byte (the tag)", flip(len(raw) - 1), key(1)},
		{"cut short", raw[:len(raw)-5], key(1)},
		{"only the magic", raw[:len(fileMagic)], key(1)},
		{"empty", nil, key(1)},
		{"a PEM certificate in its place", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}), key(1)},
		{"a 16-byte key", raw, bytes.Repeat([]byte{1}, 16)},
		{"no key", raw, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ca.bin")
			if err := os.WriteFile(path, c.data, 0o600); err != nil {
				t.Fatal(err)
			}
			a, err := LoadOrCreate(path, c.key)
			if err == nil {
				t.Fatalf("loaded: %v", a.cert.Subject)
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(after, c.data) {
				t.Fatal("the file was replaced")
			}
			if len(c.key) == 32 {
				testkit.AssertNoLeak(t, err.Error(), "the error", string(c.key))
			}
		})
	}
	t.Run("an unreadable path", func(t *testing.T) {
		if _, err := LoadOrCreate(dir, key(1)); err == nil { // a directory
			t.Fatal("a directory loaded as a CA")
		}
	})
	t.Run("a bad key creates nothing", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ca.bin")
		if _, err := LoadOrCreate(path, []byte("short")); err == nil {
			t.Fatal("created with a short key")
		}
		if _, err := os.Stat(path); err == nil {
			t.Fatal("a CA file was written")
		}
	})
}

// Starts racing on a fresh state directory end with one CA on disk: each
// either has that CA or fails; none goes on with a CA of its own.
func TestBehaviorConcurrentCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.bin")
	const n = 8
	var wg sync.WaitGroup
	cas, errs := make([]*CA, n), make([]error, n)
	for i := range n {
		wg.Go(func() { cas[i], errs[i] = LoadOrCreate(path, key(1)) })
	}
	wg.Wait()
	final, err := LoadOrCreate(path, key(1))
	if err != nil {
		t.Fatal(err)
	}
	won := 0
	for i, a := range cas {
		if errs[i] != nil {
			continue
		}
		won++
		if !bytes.Equal(a.CertPEM(), final.CertPEM()) {
			t.Fatalf("start %d runs with a CA that is not the one on disk", i)
		}
	}
	if won == 0 {
		t.Fatalf("no start succeeded: %v", errs)
	}
}

// Many connections ask for leaves at once: one name gets one leaf, and
// different names different keys.
func TestBehaviorConcurrentLeaf(t *testing.T) {
	a, pool := newBehaviorCA(t)
	names := []string{"a.example.com", "b.example.com", "10.0.0.1", "a.example.com", "A.example.com"}
	const rounds = 20
	got := make([][]*tls.Certificate, rounds)
	var wg sync.WaitGroup
	for r := range rounds {
		got[r] = make([]*tls.Certificate, len(names))
		for i, name := range names {
			wg.Go(func() {
				l, err := a.Leaf(name)
				if err != nil {
					t.Error(err)
				}
				got[r][i] = l
			})
		}
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for r := range rounds {
		for i, name := range names {
			if got[r][i] != got[0][i] {
				t.Fatalf("%s: two leaves for one name", name)
			}
			if _, err := got[r][i].Leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
	if got[0][0] != got[0][3] || got[0][0] == got[0][1] {
		t.Fatal("the cache mixes names up")
	}
	serials := map[string]bool{}
	for _, l := range []*tls.Certificate{got[0][0], got[0][1], got[0][2], got[0][4]} {
		serials[l.Leaf.SerialNumber.String()] = true
	}
	if len(serials) != 4 {
		t.Fatalf("serial numbers repeat: %v", serials)
	}
}

// A cached leaf near or past its end is replaced, so a long session never
// serves an expired certificate. The clock can't be set (ca.go reads
// time.Now), so the test ages the cache entry instead.
func TestBehaviorLeafRenewal(t *testing.T) {
	for _, c := range []struct {
		name  string
		left  time.Duration
		renew bool
	}{
		{"most of its life left", 23 * time.Hour, false},
		{"two hours left", 2 * time.Hour, false},
		{"half an hour left", 30 * time.Minute, true},
		{"a second left", time.Second, true},
		{"expired an hour ago", -time.Hour, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, pool := newBehaviorCA(t)
			first, err := a.Leaf("api.example.com")
			if err != nil {
				t.Fatal(err)
			}
			aged := *first.Leaf
			aged.NotAfter = time.Now().Add(c.left)
			old := &tls.Certificate{Certificate: first.Certificate, PrivateKey: first.PrivateKey, Leaf: &aged}
			a.mu.Lock()
			a.cache["api.example.com"] = old
			a.mu.Unlock()
			l, err := a.Leaf("api.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if (l != old) != c.renew {
				t.Fatalf("renewed=%v, want %v", l != old, c.renew)
			}
			if c.renew {
				if _, err := l.Leaf.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: pool}); err != nil {
					t.Fatal(err)
				}
				if time.Until(l.Leaf.NotAfter) < 23*time.Hour {
					t.Fatalf("the new leaf ends at %v", l.Leaf.NotAfter)
				}
			}
		})
	}
}
