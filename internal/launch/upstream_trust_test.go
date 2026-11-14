package launch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/store"
)

func caPEM(t *testing.T, name string) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The proxy trusts a CA for its own connections only when it comes from a
// credential file the user mounted, and only for the launch that mounts it.
// A CA in the workspace, which a cloned repository supplies, gets the proxy
// CA in its place in the sandbox but no trust.
func TestLaunchUpstreamTrust(t *testing.T) {
	w := newLaunchWorld(t)
	wsCA, mountCA := caPEM(t, "repo test CA"), caPEM(t, "kubernetes")
	os.MkdirAll(filepath.Join(w.cfg.Workspace, "testdata"), 0o755)
	os.WriteFile(filepath.Join(w.cfg.Workspace, "testdata", "ca.pem"), []byte(wsCA), 0o644)
	kube := filepath.Join(t.TempDir(), "kubeconfig")
	os.WriteFile(kube, []byte("clusters:\n- cluster:\n    certificate-authority-data: "+base64.StdEncoding.EncodeToString([]byte(mountCA))+"\n"), 0o600)
	w.cfg.Mounts = map[string]string{"/home/node/.kube/config": kube}

	trusted := func() []string {
		t.Helper()
		key, _ := hex.DecodeString(w.keys.items[StoreKeyAccount])
		id, _ := os.ReadFile(filepath.Join(w.cfg.StateDir, "container-id"))
		st, err := store.Open(filepath.Join(w.cfg.StateDir, "store.bin"), key, strings.TrimSpace(string(id)))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, id := range st.UpstreamCAs() {
			e, _ := st.Lookup(id)
			b, _ := pem.Decode([]byte(e.Value))
			c, _ := x509.ParseCertificate(b.Bytes)
			names = append(names, c.Subject.CommonName)
		}
		return names
	}

	if _, err := w.launch(); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if got := trusted(); len(got) != 1 || got[0] != "kubernetes" {
		t.Errorf("trusted upstream after a launch with the mount: %q, want only the mounted CA", got)
	}
	overlay, _ := os.ReadFile(filepath.Join(w.cfg.StateDir, "overlay", "testdata", "ca.pem"))
	if !strings.Contains(string(overlay), "BEGIN CERTIFICATE") || strings.Contains(string(overlay), strings.TrimSpace(wsCA)) {
		t.Errorf("the workspace CA's copy is not the proxy CA:\n%s", overlay)
	}

	w.cfg.Mounts = nil
	if _, err := w.launch(); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if got := trusted(); len(got) != 0 {
		t.Errorf("trusted upstream after a launch without the mount: %q", got)
	}
}
