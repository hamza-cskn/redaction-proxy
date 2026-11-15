package scrub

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
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func engine(t *testing.T) (*detect.Engine, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	return detect.New(st, detect.Config{}), st
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir, "GIT_AUTHOR_NAME=t",
		"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// The pre-session scrub (§9): secret files, tracked or not, get scrubbed
// copies for the overlay; other files are left alone, and nothing is changed
// in place (D-33).
func TestWorkspace(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	token, npm, prodPw := testkit.GitHub(90), "npm_"+testkit.Entropy(36, 91), "Pr0d-"+testkit.Entropy(14, 92)
	committed, tracked := "Repo-"+testkit.Entropy(14, 93), "Stg-"+testkit.Entropy(14, 96)
	files := map[string]string{
		".gitignore":             ".env*\n.npmrc\n*.p12\n",
		"config.yaml":            "db:\n  password: " + committed + "\n", // tracked, no secret file by name
		"deploy/secrets.yaml":    "password: " + tracked + "\n",          // tracked secret file
		"deploy/old.pem":         "gone\n",                               // tracked, deleted below
		"README.md":              "untracked notes, not a secret file\n",
		".env":                   "GITHUB_TOKEN=" + token + "\nDEBUG=true\n",
		".env.production":        "DB_PASSWORD=" + prodPw + "\n",
		".npmrc":                 "//registry.npmjs.org/:_authToken=" + npm + "\n",
		"services/api/.env":      "API_KEY=" + testkit.Entropy(32, 94) + "\n",
		"certs/client.p12":       "\x30\x82\x01\x00binary-pkcs12-bytes",
		"src/main.go":            "package main\n",
		"docs/.env.example":      "GITHUB_TOKEN=your-token-here\n",
		"node_modules/x/.npmrc":  "registry=https://registry.npmjs.org/\n",
		"vendor/lib/credentials": "user=" + testkit.Entropy(20, 95) + "\n",
	}
	for rel, content := range files {
		write(t, root, rel, content)
	}
	git(t, root, "init", "-q")
	git(t, root, "add", ".gitignore", "config.yaml", "src/main.go", "deploy")
	git(t, root, "commit", "-qm", "init")
	os.Remove(filepath.Join(root, "deploy", "old.pem"))
	delete(files, "deploy/old.pem")

	eng, st := engine(t)
	listed, err := Files(root)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(listed, "config.yaml") || !slices.Contains(listed, ".env") || !slices.Contains(listed, ".npmrc") {
		t.Fatalf("files: %v", listed)
	}
	out, err := Workspace(root, listed, eng, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rel := range out {
		got = append(got, rel)
	}
	slices.Sort(got)
	want := []string{".env", ".env.production", ".npmrc", "certs/client.p12", "deploy/secrets.yaml", "services/api/.env", "vendor/lib/credentials"}
	if !slices.Equal(got, want) {
		t.Fatalf("scrubbed files %v, want %v", got, want)
	}
	all := ""
	for _, b := range out {
		all += string(b) + "\n"
	}
	testkit.AssertNoLeak(t, all, "scrubbed files", token, npm, prodPw, tracked, "binary-pkcs12")
	if !strings.Contains(string(out[".env"]), "DEBUG=true") || !strings.HasPrefix(string(out[".env"]), "GITHUB_TOKEN=__redacted_") {
		t.Fatalf(".env scrubbed to %q", out[".env"])
	}
	if !marker.Pattern.MatchString(string(out["certs/client.p12"])) {
		t.Fatalf("binary secret file not replaced whole: %q", out["certs/client.p12"])
	}
	// The values are in the store as file secrets the sandbox holds only as
	// markers (D-77), with the file they came from.
	m := marker.FindAll(string(out[".env"]))[0]
	if e, ok := st.Lookup(m.ID); !ok || e.Value != token || e.Source != store.SourceFile || e.Ref != ".env" || e.InSandbox {
		t.Fatalf("registered as %+v", e)
	}
	// Never in place.
	for rel, content := range files {
		if b, _ := os.ReadFile(filepath.Join(root, rel)); string(b) != content {
			t.Fatalf("%s changed on disk", rel)
		}
	}
	if strings.Contains(all, committed) || out["config.yaml"] != nil {
		t.Fatal("a tracked file was scrubbed")
	}
}

func TestSecretFileNames(t *testing.T) {
	for _, p := range []string{".env", ".env.local", "app/.env.staging", "prod.env", "credentials.json", ".npmrc", ".pypirc",
		".netrc", ".pgpass", ".git-credentials", "id_rsa", "id_ed25519", "server.key", "tls.pem", "client.p12", "store.pfx",
		"terraform.tfvars", "prod.tfstate", "secrets.yaml", "secret.yml", "service-account.json", ".aws/credentials",
		".docker/config.json", "kubeconfig", ".kube/config", ".htpasswd", "keystore.jks", ".vault-token"} {
		if !SecretFile(p) {
			t.Errorf("%s not recognized as a secret file", p)
		}
	}
	for _, p := range []string{"README.md", "main.go", "envoy.yaml", ".env.example", ".env.sample", ".env.template",
		"package.json", "id_rsa.pub", "config.json", "secret_test.go", "keys.go", "environment.ts"} {
		if SecretFile(p) {
			t.Errorf("%s recognized as a secret file", p)
		}
	}
}

// The container's environment is scrubbed too (D-78).
func TestEnv(t *testing.T) {
	eng, st := engine(t)
	token, awsSecret, dbPw := testkit.GitHub(96), testkit.Entropy(40, 97), "Db-"+testkit.Entropy(12, 98)
	env := []string{"PATH=/usr/bin:/bin", "HOME=/home/agent", "GITHUB_TOKEN=" + token,
		"AWS_SECRET_ACCESS_KEY=" + awsSecret, "DATABASE_URL=postgres://app:" + dbPw + "@db.internal/app", "EMPTY=", "LANG=C.UTF-8"}
	out, err := Env(env, eng)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(out, "\n")
	testkit.AssertNoLeak(t, all, "scrubbed env", token, awsSecret, dbPw)
	for _, keep := range []string{"PATH=/usr/bin:/bin", "HOME=/home/agent", "EMPTY=", "LANG=C.UTF-8"} {
		if !slices.Contains(out, keep) {
			t.Errorf("%q changed", keep)
		}
	}
	if len(out) != len(env) {
		t.Fatalf("env has %d entries, want %d", len(out), len(env))
	}
	m := marker.FindAll(out[2])
	if e, _ := st.Lookup(m[0].ID); e.Ref != "env:GITHUB_TOKEN" || e.InSandbox || e.Source != store.SourceFile {
		t.Fatalf("registered as %+v", e)
	}
}

func TestWriteOverlay(t *testing.T) {
	dir := t.TempDir()
	if err := WriteOverlay(dir, map[string][]byte{".env": []byte("A=__m__\n"), "svc/api/.env": []byte("B=1\n")}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "svc", "api", ".env"))
	info, _ := os.Stat(filepath.Join(dir, ".env"))
	if err != nil || string(b) != "B=1\n" || info.Mode().Perm() != 0o644 {
		t.Fatalf("overlay: %q %v %v", b, err, info.Mode())
	}
	outside := filepath.Join(filepath.Dir(dir), "escaped")
	for _, bad := range []string{"../escaped", "a/../../escaped", "/abs/path"} {
		if err := WriteOverlay(dir, map[string][]byte{bad: []byte("x")}); err == nil && bad != "/abs/path" {
			t.Errorf("%q written outside the overlay", bad)
		}
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("a file escaped the overlay")
	}
}

// pemPair returns a certificate and its private key as PEM.
func pemPair(t *testing.T, cn string) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

// A kubeconfig stays a kubeconfig: base64 values stay base64 and decode to
// one marker each, and the server stays a URL whose host is a marker the
// sinkhole resolves.
func TestFileKubeconfig(t *testing.T) {
	eng, st := engine(t)
	ca, _ := pemPair(t, "kubernetes")
	cert, key := pemPair(t, "docker-for-desktop")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	in := "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + b64(ca) +
		"\n    server: https://kubernetes.docker.internal:6443\n  name: docker-desktop\n" +
		"users:\n- name: docker-desktop\n  user:\n    client-certificate-data: " + b64(cert) +
		"\n    client-key-data: " + b64(key) + "\n"
	out, err := File("kubeconfig", []byte(in), eng, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	testkit.AssertNoLeak(t, s, "scrubbed kubeconfig", ca, cert, key, b64(ca), b64(cert), b64(key))
	field := func(name string) string {
		i := strings.Index(s, name+": ")
		if i < 0 {
			t.Fatalf("%s missing:\n%s", name, s)
		}
		v := s[i+len(name)+2:]
		return v[:strings.IndexByte(v, '\n')]
	}
	for name, want := range map[string]struct {
		typ  marker.Type
		real string
	}{
		"certificate-authority-data": {marker.Certificate, ca},
		"client-certificate-data":    {marker.Certificate, cert},
		"client-key-data":            {marker.PrivateKey, key},
	} {
		dec, err := base64.StdEncoding.DecodeString(field(name))
		if err != nil {
			t.Errorf("%s is not base64 any more: %v", name, err)
			continue
		}
		m := marker.FindAll(string(dec))
		if len(m) != 1 || marker.Format(m[0].Type, m[0].ID) != strings.TrimSpace(string(dec)) || m[0].Type != want.typ {
			t.Errorf("%s decodes to %q, want one %s marker", name, dec, want.typ)
			continue
		}
		// The store holds the value itself, not its base64.
		if e, ok := st.Lookup(m[0].ID); !ok || strings.TrimSpace(e.Value) != strings.TrimSpace(want.real) {
			t.Errorf("%s: the store doesn't hold the decoded value", name)
		}
	}
	server := field("server")
	m := marker.FindAll(server)
	if len(m) != 1 || m[0].Type != marker.Hostname || server != "https://"+marker.Format(m[0].Type, m[0].ID)+":6443" {
		t.Errorf("server: %q, want https://<hostname marker>:6443", server)
	}
	// Scrubbing the copy again changes nothing: no marker inside a marker.
	again, err := File("kubeconfig", out, eng, nil)
	if err != nil || string(again) != s {
		t.Errorf("scrubbed twice:\n%s\nwant:\n%s", again, s)
	}
}

// clusterPKI returns a CA certificate and a client certificate it signed,
// with the client's key, as PEM: what a kubeadm kubeconfig holds.
func clusterPKI(t *testing.T) (caPEM, certPEM, keyPEM string) {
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
	return enc("CERTIFICATE", caDER), enc("CERTIFICATE", der), enc("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k))
}

// A scrubbed kubeconfig holds working stand-ins: the proxy CA in the CA's
// place, and a dummy pair signed by the proxy CA in the client
// certificate's. A program loads them as it loads the real ones.
func TestFileStandins(t *testing.T) {
	eng, st := engine(t)
	authority, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sd := &Standins{CA: authority, Store: st, TrustCAs: true}
	caPEM, certPEM, keyPEM := clusterPKI(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	kubeconfig := func(ca, cert, key string) string {
		return "clusters:\n- cluster:\n    certificate-authority-data: " + ca + "\n    server: https://kubernetes.docker.internal:6443\n" +
			"users:\n- user:\n    client-certificate-data: " + cert + "\n    client-key-data: " + key + "\n"
	}
	in := kubeconfig(b64(caPEM), b64(certPEM), b64(keyPEM))
	out, err := File("kubeconfig", []byte(in), eng, sd)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	field := func(name string) []byte {
		i := strings.Index(s, name+": ")
		if i < 0 {
			t.Fatalf("%s missing:\n%s", name, s)
		}
		v := s[i+len(name)+2:]
		dec, err := base64.StdEncoding.DecodeString(v[:strings.IndexByte(v, '\n')])
		if err != nil {
			t.Fatalf("%s is not base64: %v", name, err)
		}
		return dec
	}
	gotCA, gotCert, gotKey := field("certificate-authority-data"), field("client-certificate-data"), field("client-key-data")
	// Every PEM block and its base64 start alike: compare random material
	// from the middle of the real values, raw and decoded.
	mid := func(v string) string { return v[len(v)/2 : len(v)/2+40] }
	testkit.AssertNoLeak(t, s+string(gotCA)+string(gotCert)+string(gotKey), "scrubbed kubeconfig",
		mid(certPEM), mid(keyPEM), mid(b64(certPEM)), mid(b64(keyPEM)), mid(caPEM), mid(b64(caPEM)))

	// The checks kubectl makes when it loads the file.
	if strings.TrimSpace(string(gotCA)) != strings.TrimSpace(string(authority.CertPEM())) {
		t.Errorf("CA field is not the proxy CA:\n%s", gotCA)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(gotCA) {
		t.Error("CA field doesn't load as a certificate pool")
	}
	pair, err := tls.X509KeyPair(gotCert, gotKey)
	if err != nil {
		t.Fatalf("client certificate and key don't load as a pair: %v", err)
	}
	dummy, _ := x509.ParseCertificate(pair.Certificate[0])
	if err := dummy.CheckSignatureFrom(caCert(t, authority.CertPEM())); err != nil {
		t.Errorf("the dummy is not signed by the proxy CA: %v", err)
	}

	// The store maps the dummy to the real pair, and trusts the real CA.
	certID, keyID := markerID(t, st, certPEM), markerID(t, st, keyPEM)
	sdn, ok := st.Standin(certID)
	if !ok || sdn.Key != keyID || strings.TrimSpace(sdn.CertPEM) != strings.TrimSpace(string(gotCert)) {
		t.Errorf("stand-in not recorded: %+v %v", sdn, ok)
	}
	if dummy.Subject.CommonName != marker.Format(marker.Certificate, certID) {
		t.Errorf("dummy subject %q, want the real certificate's marker", dummy.Subject.CommonName)
	}
	if cas := st.UpstreamCAs(); !slices.Equal(cas, []string{markerID(t, st, caPEM)}) {
		t.Errorf("upstream CAs %q", cas)
	}

	// The next launch gets the same stand-in.
	again, err := File("kubeconfig", []byte(in), eng, sd)
	if err != nil || string(again) != s {
		t.Errorf("a second scrub changed the stand-ins")
	}

	// A key without its certificate stays a marker: nothing could use it.
	alone, err := File("kubeconfig", []byte(kubeconfig(b64(caPEM), "", b64(keyPEM))), eng, sd)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(alone), b64(strings.TrimSuffix(sdn.KeyPEM, "\n"))) || !strings.Contains(string(alone), b64(marker.Format(marker.PrivateKey, keyID)+"\n")) {
		t.Errorf("a lone key got a stand-in:\n%s", alone)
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
// its final newline as detection finds it).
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
	caPEM, certPEM, keyPEM := clusterPKI(t)
	setup := func(t *testing.T) (*detect.Engine, *store.Store, *Standins, *ca.CA) {
		eng, st := engine(t)
		authority, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return eng, st, &Standins{CA: authority, Store: st}, authority
	}

	t.Run("json", func(t *testing.T) {
		eng, _, sd, authority := setup(t)
		in, _ := json.Marshal(map[string]string{"ca": caPEM, "cert": certPEM, "key": keyPEM})
		out, err := File("credentials.json", in, eng, sd)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]string
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("not JSON any more: %v\n%s", err, out)
		}
		if strings.TrimSpace(got["ca"]) != strings.TrimSpace(string(authority.CertPEM())) {
			t.Errorf("ca: %q, want the proxy CA", got["ca"])
		}
		if _, err := tls.X509KeyPair([]byte(got["cert"]), []byte(got["key"])); err != nil {
			t.Errorf("cert and key don't load as a pair: %v", err)
		}
	})
	t.Run("pem file", func(t *testing.T) {
		eng, _, sd, _ := setup(t)
		out, err := File("client.pem", []byte(certPEM+keyPEM), eng, sd)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tls.X509KeyPair(out, out); err != nil {
			t.Errorf("stand-in pair doesn't load: %v\n%s", err, out)
		}
	})
	t.Run("indented yaml", func(t *testing.T) {
		eng, st, sd, _ := setup(t)
		indent := func(s string) string { return "  " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n  ") }
		in := "ca: |\n" + indent(caPEM) + "\nname: x\n"
		out, err := File("secrets.yaml", []byte(in), eng, sd)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "BEGIN") || len(marker.FindAll(string(out))) != 1 || !strings.HasSuffix(string(out), "\nname: x\n") {
			t.Errorf("indented block: %q", out)
		}
		if len(st.UpstreamCAs()) != 0 {
			t.Errorf("a CA that kept its marker is trusted upstream: %q", st.UpstreamCAs())
		}
	})
}

// Two certificates on one key (a renewed certificate next to the old one):
// the one valid longest gets the dummy pair, the other stays a marker, and
// the dummy certificate and key in the file match.
func TestFileStandinSharedKey(t *testing.T) {
	eng, st := engine(t)
	authority, _ := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), bytes.Repeat([]byte{7}, 32))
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
	out, err := File("client.pem", []byte(old+renewed+keyPEM), eng, &Standins{CA: authority, Store: st})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if n := strings.Count(s, "BEGIN CERTIFICATE"); n != 1 || len(marker.FindAll(s)) != 1 {
		t.Fatalf("want one stand-in certificate and one marker:\n%s", s)
	}
	if _, err := tls.X509KeyPair(out, out); err != nil {
		t.Errorf("the dummy certificate and key don't match: %v", err)
	}
	if n := len(st.Standins()); n != 1 {
		t.Errorf("%d stand-ins recorded, want 1", n)
	}
	if _, ok := st.Standin(markerID(t, st, renewed)); !ok {
		t.Error("the expired certificate got the pair, not the renewed one")
	}
}

// A kubeconfig's server keeps its scheme and port whatever its host: an
// address becomes an ip marker, which the sinkhole resolves like a
// hostname marker.
func TestFileKubeconfigServer(t *testing.T) {
	for _, tc := range []struct{ server, typ string }{
		{"https://10.20.30.40:6443", "ip"},
		{"https://kubernetes.docker.internal:6443", "hostname"},
	} {
		eng, _ := engine(t)
		out, err := File("kubeconfig", []byte("clusters:\n- cluster:\n    server: "+tc.server+"\n  name: c\n"), eng, nil)
		if err != nil {
			t.Fatal(err)
		}
		line := strings.Split(string(out), "\n")[2]
		m := marker.FindAll(line)
		if len(m) != 1 || string(m[0].Type) != tc.typ || line != "    server: https://"+marker.Format(m[0].Type, m[0].ID)+":6443" {
			t.Errorf("%s -> %q", tc.server, line)
		}
	}
}

// A docker config's auth is base64 of user:token: it stays base64, the
// token a marker, so docker still loads the file and sends Basic auth,
// which the proxy de-redacts. Scrubbing the copy again changes nothing.
func TestFileDockerConfigAuth(t *testing.T) {
	eng, _ := engine(t)
	token := testkit.GitHub(51)
	auth := base64.StdEncoding.EncodeToString([]byte("deploy:" + token))
	in := `{"auths":{"registry.example.com":{"auth":"` + auth + `"}}}`
	out, err := File(".docker/config.json", []byte(in), eng, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	dec, err := base64.StdEncoding.DecodeString(cfg.Auths["registry.example.com"].Auth)
	if err != nil {
		t.Fatalf("auth is not base64 any more: %s", out)
	}
	m := marker.FindAll(string(dec))
	if len(m) != 1 || string(dec) != "deploy:"+marker.Format(m[0].Type, m[0].ID) {
		t.Errorf("auth decodes to %q, want deploy:<marker>", dec)
	}
	if again, _ := File(".docker/config.json", out, eng, nil); string(again) != string(out) {
		t.Errorf("scrubbed twice:\n%s\nwant:\n%s", again, out)
	}
}
