package scrub

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// clusterPKI returns a CA certificate and a client certificate it signed,
// with the client's key, as PEM: what a kubeadm kubeconfig holds. The keys
// are made here, at test time.
func clusterPKI(t *testing.T) (caPEM, certPEM, keyPEM string, key *rsa.PrivateKey) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "docker-for-desktop", Organization: []string{"system:masters"}},
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", caDER), enc("CERTIFICATE", der), enc("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), k
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func standinSetup(t *testing.T) (*detect.Engine, *store.Store, *Standins, *ca.CA) {
	t.Helper()
	eng, st := engine(t)
	authority, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return eng, st, &Standins{CA: authority, Store: st}, authority
}

// scrubMount scrubs a mounted credential file and puts the stand-ins in,
// as the launcher does.
func scrubMount(t *testing.T, eng *detect.Engine, sd *Standins, name, in string) (string, []store.Standin) {
	t.Helper()
	b, err := File(name, []byte(in), eng)
	if err != nil {
		t.Fatal(err)
	}
	out, placed, err := sd.Apply(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return out, placed
}

// assertNoKeyMaterial fails when text, decoded every way a program could
// read it (base64 runs, PEM blocks, both nested), shares random material
// with k: its DER in PKCS#1 and PKCS#8, raw, in base64 and in hex, and its
// private exponent. Every PEM block and its base64 start alike, so the
// comparison is on material from the middle.
func assertNoKeyMaterial(t *testing.T, text string, k *rsa.PrivateKey) {
	t.Helper()
	views := []string{text}
	for i := 0; i < len(views) && i < 64; i++ {
		for _, r := range detect.B64Runs(views[i]) {
			views = append(views, string(r.Decoded))
		}
		rest := []byte(views[i])
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			views = append(views, string(b.Bytes))
		}
	}
	all := strings.Join(views, "\n")
	p1 := x509.MarshalPKCS1PrivateKey(k)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	d := k.D.Bytes()
	mid := func(b []byte) string { return string(b[len(b)/2 : len(b)/2+24]) }
	for _, s := range []string{mid(p1), mid(p8), mid(d), mid([]byte(b64(string(p1)))), mid([]byte(hex.EncodeToString(p1))), mid([]byte(hex.EncodeToString(d)))} {
		if strings.Contains(all, s) {
			t.Fatalf("the sandbox's copy holds material of the real key")
		}
	}
}

// A mounted kubeconfig's client certificate and key become a stand-in pair
// signed by the proxy CA, base64 as kubectl reads them; the store maps it
// to the real pair. The CA stays a marker: the launcher drops it and the
// proxy checks the cluster against the real one.
func TestFileStandins(t *testing.T) {
	eng, st, sd, authority := standinSetup(t)
	caPEM, certPEM, keyPEM, k := clusterPKI(t)
	kubeconfig := func(ca, cert, key string) string {
		return "clusters:\n- cluster:\n    certificate-authority-data: " + ca + "\n    server: https://kubernetes.docker.internal:6443\n  name: c\n" +
			"users:\n- name: u\n  user:\n    client-certificate-data: " + cert + "\n    client-key-data: " + key + "\n"
	}
	in := kubeconfig(b64(caPEM), b64(certPEM), b64(keyPEM))
	s, placed := scrubMount(t, eng, sd, "kubeconfig", in)
	field := func(name string) string {
		i := strings.Index(s, name+": ")
		if i < 0 {
			t.Fatalf("%s missing:\n%s", name, s)
		}
		v := s[i+len(name)+2:]
		return v[:strings.IndexByte(v, '\n')]
	}
	dec := func(name string) []byte {
		b, err := base64.StdEncoding.DecodeString(field(name))
		if err != nil {
			t.Fatalf("%s is not base64: %v", name, err)
		}
		return b
	}
	assertNoKeyMaterial(t, s, k)
	testkit.AssertNoLeak(t, s, "scrubbed kubeconfig", certPEM[100:140], b64(certPEM)[100:140])
	if !marker.Pattern.MatchString(field("certificate-authority-data")) {
		t.Errorf("the CA is not a marker: %q", field("certificate-authority-data"))
	}
	gotCert, gotKey := dec("client-certificate-data"), dec("client-key-data")
	pair, err := tls.X509KeyPair(gotCert, gotKey)
	if err != nil {
		t.Fatalf("client certificate and key don't load as a pair: %v", err)
	}
	standin, _ := x509.ParseCertificate(pair.Certificate[0])
	if err := standin.CheckSignatureFrom(caCert(t, authority.CertPEM())); err != nil {
		t.Errorf("the stand-in is not signed by the proxy CA: %v", err)
	}

	certID, keyID := markerID(t, st, b64(certPEM)), markerID(t, st, b64(keyPEM))
	sdn, ok := st.Standin(certID)
	if !ok || sdn.Key != keyID || sdn.CertPEM != string(gotCert) || sdn.KeyPEM != string(gotKey) {
		t.Errorf("stand-in not recorded: %+v %v", sdn, ok)
	}
	if len(placed) != 1 || placed[0] != sdn {
		t.Errorf("placed %+v, want the one recorded", placed)
	}
	if standin.Subject.CommonName != marker.Format(marker.Certificate, certID) {
		t.Errorf("stand-in subject %q, want the real certificate's marker", standin.Subject.CommonName)
	}

	// The next launch gets the same stand-in.
	if again, _ := scrubMount(t, eng, sd, "kubeconfig", in); again != s {
		t.Errorf("a second scrub changed the stand-ins")
	}

	// A key without its certificate stays a marker: nothing could use it.
	alone, placed := scrubMount(t, eng, sd, "kubeconfig", kubeconfig(b64(caPEM), "", b64(keyPEM)))
	if len(placed) != 0 || !strings.Contains(alone, "client-key-data: "+marker.Format(marker.PrivateKey, keyID)+"\n") {
		t.Errorf("a lone key got a stand-in:\n%s", alone)
	}
}

// The stand-in survives the store's reload: the next launch, with a store
// opened afresh, writes the same pair.
func TestFileStandinAfterReload(t *testing.T) {
	_, certPEM, keyPEM, _ := clusterPKI(t)
	dir := t.TempDir()
	authority, _ := ca.LoadOrCreate(filepath.Join(dir, "ca.bin"), bytes.Repeat([]byte{7}, 32))
	launch := func() string {
		st, err := store.Open(filepath.Join(dir, "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
		if err != nil {
			t.Fatal(err)
		}
		out, _ := scrubMount(t, detect.New(st, detect.Config{}), &Standins{CA: authority, Store: st}, "client.pem", certPEM+keyPEM)
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := launch()
	if !strings.Contains(first, "BEGIN CERTIFICATE") {
		t.Fatalf("no stand-in:\n%s", first)
	}
	if second := launch(); second != first {
		t.Errorf("the stand-in changed across a reload")
	}
}

func caCert(t *testing.T, p []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(p)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// markerID returns the ID of the entry holding value (a PEM block, without
// its final newline as detection finds it, or base64).
func markerID(t *testing.T, st *store.Store, value string) string {
	t.Helper()
	for _, e := range st.Entries() {
		if e.Value == strings.TrimSuffix(value, "\n") {
			return e.ID
		}
	}
	t.Fatalf("no entry holds the value")
	return ""
}

// A stand-in takes a marker's place in the form its context needs: escaped
// inside a JSON string, as is where the marker is a line of its own (a PEM
// file). Anywhere else, where a multi-line block would break the file (an
// indented YAML block), the marker stays, and nothing is recorded for it.
func TestFileStandinContext(t *testing.T) {
	_, certPEM, keyPEM, k := clusterPKI(t)

	t.Run("json", func(t *testing.T) {
		eng, _, sd, _ := standinSetup(t)
		in, _ := json.Marshal(map[string]string{"cert": certPEM, "key": keyPEM})
		out, _ := scrubMount(t, eng, sd, "credentials.json", string(in))
		var got map[string]string
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("not JSON any more: %v\n%s", err, out)
		}
		if _, err := tls.X509KeyPair([]byte(got["cert"]), []byte(got["key"])); err != nil {
			t.Errorf("cert and key don't load as a pair: %v", err)
		}
		assertNoKeyMaterial(t, out, k)
	})
	t.Run("pem file", func(t *testing.T) {
		eng, _, sd, _ := standinSetup(t)
		out, _ := scrubMount(t, eng, sd, "client.pem", certPEM+keyPEM)
		if _, err := tls.X509KeyPair([]byte(out), []byte(out)); err != nil {
			t.Errorf("stand-in pair doesn't load: %v\n%s", err, out)
		}
		assertNoKeyMaterial(t, out, k)
	})
	t.Run("indented yaml", func(t *testing.T) {
		eng, st, sd, _ := standinSetup(t)
		indent := func(s string) string { return "  " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n  ") }
		in := "cert: |\n" + indent(certPEM) + "\nkey: |\n" + indent(keyPEM) + "\nname: x\n"
		out, placed := scrubMount(t, eng, sd, "secrets.yaml", in)
		if strings.Contains(out, "BEGIN") || len(marker.FindAll(out)) != 2 || !strings.HasSuffix(out, "\nname: x\n") {
			t.Errorf("indented block: %q", out)
		}
		if len(placed) != 0 || len(st.Standins()) != 0 {
			t.Errorf("a pair that kept its markers is recorded")
		}
	})
}

// Two certificates on one key (a renewed certificate next to the old one):
// the one valid longest gets the stand-in pair, the other stays a marker,
// and the stand-in certificate and key in the file match.
func TestFileStandinSharedKey(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	cert := func(serial int64, valid time.Duration) string {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "deployer"},
			NotAfter: time.Now().Add(valid), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	old, renewed := cert(1, -time.Hour), cert(2, 48*time.Hour)
	s, _ := scrubMount(t, eng, sd, "client.pem", old+renewed+keyPEM)
	if n := strings.Count(s, "BEGIN CERTIFICATE"); n != 1 || len(marker.FindAll(s)) != 1 {
		t.Fatalf("want one stand-in certificate and one marker:\n%s", s)
	}
	if _, err := tls.X509KeyPair([]byte(s), []byte(s)); err != nil {
		t.Errorf("the stand-in certificate and key don't match: %v", err)
	}
	if n := len(st.Standins()); n != 1 {
		t.Errorf("%d stand-ins recorded, want 1", n)
	}
	if _, ok := st.Standin(markerID(t, st, renewed)); !ok {
		t.Error("the expired certificate got the pair, not the renewed one")
	}
}

// Only a certificate and a key the proxy can present get a stand-in. A key
// in any other form stays the marker main gives it, with its certificate:
// an OpenSSH key, an encrypted key, a DER key, a PKCS#12 bundle.
func TestFileStandinOtherForms(t *testing.T) {
	_, certPEM, _, k := clusterPKI(t)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	opensshBlock, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	edBlock, _ := ssh.MarshalPrivateKey(edKey, "")
	// What the label says counts, whatever the bytes are.
	encrypted := string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: p8}))
	legacy, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k), []byte("pw"), x509.PEMCipherAES256) //nolint:staticcheck // a legacy encrypted key, as old tools write them
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, file, in string }{
		{"openssh", "client.pem", certPEM + string(pem.EncodeToMemory(opensshBlock))},
		{"openssh ed25519", "id_ed25519", string(pem.EncodeToMemory(edBlock))},
		{"encrypted", "client.pem", certPEM + encrypted},
		{"legacy encrypted", "client.pem", certPEM + string(pem.EncodeToMemory(legacy))},
		{"der key", "client.key", string(p8)},
		{"pkcs12", "client.p12", "\x30\x82\x01\x00" + string(p8)},
		{"der in base64", "kubeconfig", "users:\n- name: u\n  user:\n    client-certificate-data: " + b64(certPEM) + "\n    client-key-data: " + base64.StdEncoding.EncodeToString(p8) + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, st, sd, _ := standinSetup(t)
			out, placed := scrubMount(t, eng, sd, tc.file, tc.in)
			if len(placed) != 0 || len(st.Standins()) != 0 || strings.Contains(out, "BEGIN CERTIFICATE") {
				t.Errorf("a stand-in for a key it can't present:\n%s", out)
			}
			if len(marker.FindAll(out)) == 0 {
				t.Errorf("no marker:\n%q", out)
			}
			assertNoKeyMaterial(t, out, k)
		})
	}
}
