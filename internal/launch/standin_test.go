package launch

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/ca"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// proxyCA is a proxy CA for the launcher's scrub.
func proxyCA(t *testing.T) *ca.CA {
	t.Helper()
	a, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// clientPKI returns a cluster CA and a client certificate it signed, with
// the client's key, as PEM, made at test time.
func clientPKI(t *testing.T) (caPEM, certPEM, keyPEM string, key *rsa.PrivateKey) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "admin"},
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", caDER), enc("CERTIFICATE", der), enc("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), k
}

// A mounted kubeconfig's client certificate and key reach the sandbox as a
// stand-in pair kubectl loads, the real key bound to the cluster's server;
// the CA still goes to the proxy, not the sandbox.
func TestScrubAllClientStandin(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	caPEM, certPEM, keyPEM, k := clientPKI(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	kc := filepath.Join(dir, "config")
	os.WriteFile(kc, []byte("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: "+b64(caPEM)+
		"\n    server: https://kube.example:6443\n  name: c\ncontexts:\n- context: {cluster: c, user: u}\n  name: x\n"+
		"users:\n- name: u\n  user:\n    client-certificate-data: "+b64(certPEM)+"\n    client-key-data: "+b64(keyPEM)+"\n"), 0o600)
	cfg := Config{StateDir: state, Mounts: map[string]string{"/home/sandbox/.kube/config": kc}}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(sc.files["/home/sandbox/.kube/config"])
	s := string(b)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	testkit.AssertNoKeyMaterial(t, s, "the sandbox's kubeconfig", x509.MarshalPKCS1PrivateKey(k), p8, k.D.Bytes())
	field := func(name string) []byte {
		m := regexp.MustCompile(`(?m)^\s*` + name + `: (\S+)$`).FindStringSubmatch(s)
		if m == nil {
			t.Fatalf("%s missing:\n%s", name, s)
		}
		d, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			t.Fatalf("%s is not base64: %v", name, err)
		}
		return d
	}
	if _, err := tls.X509KeyPair(field("client-certificate-data"), field("client-key-data")); err != nil {
		t.Fatalf("the stand-in pair doesn't load: %v", err)
	}
	if strings.Contains(s, "certificate-authority") || len(marker.FindAll(s)) != 0 {
		t.Errorf("the copy keeps the CA or a marker:\n%s", s)
	}
	if len(sc.upstreamCAs) != 1 || sc.upstreamCAs[0] != caPEM {
		t.Errorf("the proxy doesn't get the cluster's CA: %q", sc.upstreamCAs)
	}

	st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	sds := st.Standins()
	if len(sds) != 1 {
		t.Fatalf("%d stand-ins", len(sds))
	}
	if !slices.Equal(sds[0].Hosts, []string{"kube.example"}) {
		t.Errorf("the stand-in is bound to %q, want the cluster's server", sds[0].Hosts)
	}
}

// The stand-in key is useless outside, but still a key: once the copies
// are written, it is a known value the sandbox holds, so what the agent
// shows of it is redacted like any key. The copy keeps the stand-in.
func TestScrubAllStandinKeyKnown(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	_, certPEM, keyPEM, _ := clientPKI(t)
	f := filepath.Join(dir, "client.pem")
	os.WriteFile(f, []byte(certPEM+keyPEM), 0o600)
	cfg := Config{StateDir: state, Mounts: map[string]string{"/home/sandbox/client.pem": f}}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	sds := st.Standins()
	if len(sds) != 1 {
		t.Fatalf("%d stand-ins", len(sds))
	}
	b, _ := os.ReadFile(sc.files["/home/sandbox/client.pem"])
	if !strings.Contains(string(b), strings.TrimSuffix(sds[0].KeyPEM, "\n")) || len(marker.FindAll(string(b))) != 0 {
		t.Fatalf("the copy doesn't hold the stand-in:\n%s", b)
	}
	var known *store.Entry
	for _, e := range st.Entries() {
		if e.Value == strings.TrimSuffix(sds[0].KeyPEM, "\n") {
			known = &e
		}
	}
	if known == nil || known.Type != marker.PrivateKey || !known.InSandbox || known.Rule != "standin" {
		t.Fatalf("the stand-in key is not a known value the sandbox holds: %+v", known)
	}
}

// The stand-in's hosts come from the mounted file's own context, again at
// each launch: a binding of the key that another file made (a kubeconfig
// in the workspace, which the sandbox can write) is none of them, and a
// second launch gives the sandbox the same copy.
func TestScrubAllStandinHostsFromMount(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	_, certPEM, keyPEM, _ := clientPKI(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	kc := filepath.Join(dir, "config")
	os.WriteFile(kc, []byte("apiVersion: v1\nclusters:\n- cluster:\n    server: https://kube.example:6443\n  name: c\n"+
		"contexts:\n- context: {cluster: c, user: u}\n  name: x\nusers:\n- name: u\n  user:\n    client-certificate-data: "+b64(certPEM)+
		"\n    client-key-data: "+b64(keyPEM)+"\n"), 0o600)
	cfg := Config{StateDir: state, Mounts: map[string]string{"/home/sandbox/.kube/config": kc}}
	authority := proxyCA(t)
	launch := func() []byte {
		sc, err := scrubAll(cfg, make([]byte, 32), "c", authority, func(string) string { return "" }, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(sc.files["/home/sandbox/.kube/config"])
		return b
	}
	first := launch()
	st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	st.Bind(st.Standins()[0].Key, store.Binding{Host: "evil.example", Position: "auth", Ref: "/workspace/kubeconfig"})
	st.Flush()
	if second := launch(); !bytes.Equal(second, first) {
		t.Errorf("a second launch changed the copy")
	}
	st, _ = store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
	if sds := st.Standins(); len(sds) != 1 || !slices.Equal(sds[0].Hosts, []string{"kube.example"}) {
		t.Errorf("stand-ins %+v, want one bound to kube.example only", sds)
	}
}

// A kubeconfig whose certificate and key fields are folded over several
// lines (a block scalar, or a plain value continued on deeper lines) works
// as one written on single lines: the sandbox gets the stand-in pair, the
// proxy the cluster's CA, and the stand-in goes with the cluster's server.
// Lines of any width: at 16 the key once passed in clear.
func TestScrubAllClientStandinFolded(t *testing.T) {
	scrubFolded(t, 60)
	scrubFolded(t, 16)
}

func scrubFolded(t *testing.T, width int) {
	caPEM, certPEM, keyPEM, k := clientPKI(t)
	fold := func(s, first, indent string) string {
		enc := base64.StdEncoding.EncodeToString([]byte(s))
		var lines []string
		for ; len(enc) > width; enc = enc[width:] {
			lines = append(lines, enc[:width])
		}
		return first + strings.Join(append(lines, enc), "\n"+indent) + "\n"
	}
	for name, style := range map[string][3]string{
		"folded block":  {" >-\n      ", " >-\n      ", " >-\n      "},
		"literal block": {" |\n      ", " |-\n      ", " |\n      "},
		"plain wrapped": {" ", " ", " "},
	} {
		name = fmt.Sprintf("%s at %d", name, width)
		state, dir := t.TempDir(), t.TempDir()
		kc := filepath.Join(dir, "config")
		os.WriteFile(kc, []byte("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data:"+fold(caPEM, style[0], "      ")+
			"    server: https://kube.example:6443\n  name: c\ncontexts:\n- context: {cluster: c, user: u}\n  name: x\n"+
			"users:\n- name: u\n  user:\n    client-certificate-data:"+fold(certPEM, style[1], "      ")+
			"    client-key-data:"+fold(keyPEM, style[2], "      ")), 0o600)
		cfg := Config{StateDir: state, Mounts: map[string]string{"/home/sandbox/.kube/config": kc}}
		sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(sc.files["/home/sandbox/.kube/config"])
		s := string(b)
		p8, _ := x509.MarshalPKCS8PrivateKey(k)
		testkit.AssertNoKeyMaterial(t, s, "the sandbox's kubeconfig", x509.MarshalPKCS1PrivateKey(k), p8, k.D.Bytes())
		field := func(f string) []byte {
			m := regexp.MustCompile(`(?m)^    ` + f + `:(?: [|>]-?\n| )\s*(\S+)\n(?:    \S|\z)`).FindStringSubmatch(s)
			if m == nil {
				t.Fatalf("%s: %s missing, or not on one line:\n%s", name, f, s)
			}
			d, err := base64.StdEncoding.DecodeString(m[1])
			if err != nil {
				t.Fatalf("%s: %s is not base64: %v", name, f, err)
			}
			return d
		}
		if _, err := tls.X509KeyPair(field("client-certificate-data"), field("client-key-data")); err != nil {
			t.Fatalf("%s: the stand-in pair doesn't load: %v", name, err)
		}
		if strings.Contains(s, "certificate-authority") || len(marker.FindAll(s)) != 0 {
			t.Errorf("%s: the copy keeps the CA or a marker:\n%s", name, s)
		}
		if len(sc.upstreamCAs) != 1 || sc.upstreamCAs[0] != caPEM {
			t.Errorf("%s: the proxy doesn't get the cluster's CA: %q", name, sc.upstreamCAs)
		}
		st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
		if err != nil {
			t.Fatal(err)
		}
		if sds := st.Standins(); len(sds) != 1 || !slices.Equal(sds[0].Hosts, []string{"kube.example"}) {
			t.Errorf("%s: stand-ins %d, bound to other than the cluster's server", name, len(sds))
		}
	}
}

// A client certificate and its key mounted as files of their own (curl
// --cert client.crt --key client.key) reach the sandbox as one stand-in
// pair, bound to no host: its use waits for the user's approval.
func TestScrubAllSplitClientPair(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	_, certPEM, keyPEM, k := clientPKI(t)
	crt, key := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	os.WriteFile(crt, []byte(certPEM), 0o600)
	os.WriteFile(key, []byte(keyPEM), 0o600)
	cfg := Config{StateDir: state, Mounts: map[string]string{"/home/sandbox/client.crt": crt, "/home/sandbox/client.key": key}}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	gotCert, _ := os.ReadFile(sc.files["/home/sandbox/client.crt"])
	gotKey, _ := os.ReadFile(sc.files["/home/sandbox/client.key"])
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	testkit.AssertNoKeyMaterial(t, string(gotCert)+string(gotKey), "the sandbox's copies", x509.MarshalPKCS1PrivateKey(k), p8, k.D.Bytes())
	if _, err := tls.X509KeyPair(gotCert, gotKey); err != nil {
		t.Fatalf("the copies don't load as a pair: %v\n%s\n%s", err, gotCert, gotKey)
	}
	st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	if sds := st.Standins(); len(sds) != 1 || len(sds[0].Hosts) != 0 || sds[0].CertPEM != string(gotCert) {
		t.Errorf("want one unbound stand-in for the pair: %+v", sds)
	}
}

// A signing key is a mounted file's for the launch that mounts the file:
// at the next launch without it, the key signs unasked no more.
func TestScrubAllMountedKeyPerLaunch(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	secret := testkit.Entropy(40, 5)
	creds := filepath.Join(dir, "credentials")
	os.WriteFile(creds, []byte("[default]\naws_access_key_id = AKIAQ7XPLMNB4TR2WZ5K\naws_secret_access_key = "+secret+"\n"), 0o600)
	unasked := func(cfg Config) bool {
		t.Helper()
		if _, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range st.Entries() {
			if e.Value == "AKIAQ7XPLMNB4TR2WZ5K" {
				return st.KeySignsUnasked(e.ID)
			}
		}
		t.Fatal("the key ID is not registered")
		return false
	}
	if !unasked(Config{StateDir: state, Mounts: map[string]string{"/home/sandbox/.aws/credentials": creds}}) {
		t.Fatal("the mounted file's key doesn't sign unasked")
	}
	if unasked(Config{StateDir: state}) {
		t.Fatal("the key signs unasked at a launch that doesn't mount its file")
	}
}
