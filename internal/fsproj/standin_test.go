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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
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

// A project's tests sign with test/sample_key and check with test/sample_key.pub
// (golang-jwt/jwt). Both are stand-ins, the halves of one key, so that what the sandbox
// signs fits. The real files stay as they are, and in a file that doesn't hold the
// public key its stand-in lands as the marker, never as itself.
func TestPublicKeyFitsTheStandin(t *testing.T) {
	_, keyPEM, k := tlsPair(t)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	r := newRig(t, true, map[string]string{"test/sample_key": keyPEM, "test/sample_key.pub": pubPEM})
	testkit.AssertNoKeyMaterial(t, r.readProj("test/sample_key")+r.readProj("test/sample_key.pub"), "the sandbox's copy", der, x509.MarshalPKCS1PrivateKey(k), k.D.Bytes())
	private, _ := pem.Decode([]byte(r.readProj("test/sample_key")))
	public, _ := pem.Decode([]byte(r.readProj("test/sample_key.pub")))
	if private == nil || public == nil {
		t.Fatalf("no key in\n%s\n%s", r.readProj("test/sample_key"), r.readProj("test/sample_key.pub"))
	}
	key, err := x509.ParsePKCS1PrivateKey(private.Bytes) // as the real one is
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(public.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(pub) {
		t.Error("the public key is not the one of the private key's stand-in")
	}

	r.sandboxWrite("test/sample_key.pub", "# for the tests\n"+r.readProj("test/sample_key.pub"))
	if got := r.readReal("test/sample_key.pub"); got != "# for the tests\n"+pubPEM {
		t.Errorf("the public key on the real disk:\n%s", got)
	}
	if got := r.readReal("test/sample_key"); got != keyPEM {
		t.Errorf("the private key changed on the real disk")
	}
	_, block, _ := strings.Cut(r.readProj("test/sample_key.pub"), "\n")
	r.sandboxWrite("docs/keys.md", "The key:\n\n"+block)
	if got := r.readReal("docs/keys.md"); len(marker.FindAll(got)) != 1 || strings.Contains(got, "BEGIN") {
		t.Errorf("a stand-in in a file that doesn't hold the key:\n%s", got)
	}
}

// A .env file has a key on one line, with the two characters \n where its lines end, and
// the program puts the line ends back: it signs its tokens with JWT_PRIVATE_KEY and checks
// them with JWT_PUBLIC_KEY (NarHakobyan/awesome-nest-boilerplate). Both have a marker
// there, which is no key. The launcher registers the private one before the project is
// read, as a value declared, so its marker doesn't say that it is a key.
func TestKeyOnOneLineOfASetting(t *testing.T) {
	_, keyPEM, k := tlsPair(t)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	oneLine := func(p string) string { return strings.ReplaceAll(strings.TrimSpace(p), "\n", `\n`) }
	r := newRig(t, true, map[string]string{"README.md": "# Tokens\n"})
	if _, err := r.st.Register(oneLine(keyPEM), marker.Declared, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover", Key: "JWT_PRIVATE_KEY"}); err != nil {
		t.Fatal(err)
	}
	r.writeReal(".env", "NODE_ENV=production\nJWT_PRIVATE_KEY="+oneLine(keyPEM)+
		"\nJWT_PUBLIC_KEY="+oneLine(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))+"\nJWT_EXPIRATION_TIME=3600\n")
	r.sync()
	got := strings.ReplaceAll(r.readProj(".env"), `\n`, "\n")
	testkit.AssertNoKeyMaterial(t, got, ".env", der, x509.MarshalPKCS1PrivateKey(k), k.D.Bytes())
	if !strings.HasPrefix(got, "NODE_ENV=production\nJWT_PRIVATE_KEY=") || !strings.HasSuffix(got, "\nJWT_EXPIRATION_TIME=3600\n") {
		t.Fatalf("the settings around the keys changed:\n%s", got)
	}
	_, value, _ := strings.Cut(got, "JWT_PRIVATE_KEY=")
	private, _ := pem.Decode([]byte(value))
	_, value, _ = strings.Cut(got, "JWT_PUBLIC_KEY=")
	public, _ := pem.Decode([]byte(value))
	fits := false
	if private != nil && public != nil {
		key, err := x509.ParsePKCS1PrivateKey(private.Bytes)
		if err != nil {
			other, _ := x509.ParsePKCS8PrivateKey(private.Bytes)
			key, _ = other.(*rsa.PrivateKey)
		}
		pub, err := x509.ParsePKIXPublicKey(public.Bytes)
		fits = err == nil && key != nil && key.PublicKey.Equal(pub)
	}
	testkit.Check(t, testkit.Works, fits, "no pair of keys that a program reads:\n%s", got)

	// The sandbox edits around them: the real keys stay. In a file that doesn't hold the
	// key, a stand-in lands as the marker.
	real, proj := r.readReal(".env"), r.readProj(".env")
	r.sandboxWrite(".env", strings.Replace(proj, "=3600", "=60", 1))
	if want := strings.Replace(real, "=3600", "=60", 1); r.readReal(".env") != want {
		t.Errorf("on the real disk after an edit:\n%s", r.readReal(".env"))
	}
	line := strings.Split(proj, "\n")[1]
	r.sandboxWrite("docs/keys.md", "Set "+line+" first.\n")
	if got := r.readReal("docs/keys.md"); len(marker.FindAll(got)) != 1 || strings.Contains(got, "BEGIN") {
		t.Errorf("a stand-in in a file that doesn't hold the key:\n%s", got)
	}
}

// The same key in quotes, with an escaped line end behind it, in a program's string and in
// a file of its own: nothing on the real disk changes, whatever the sandbox writes, and no
// place shows the key. JSON inside of JSON has its line ends escaped twice: a marker.
func TestKeyOnOneLineElsewhere(t *testing.T) {
	_, keyPEM, k := tlsPair(t)
	line := strings.ReplaceAll(keyPEM, "\n", `\n`)
	files := map[string]string{
		".env":      `SIGNING_KEY="` + line + "\"\nPORT=80\n",
		"sign.js":   `const key = "` + line + "\";\n// 1\n",
		"key.pem":   keyPEM + "# 1\n",
		"conf.json": `{"n": 1, "key": "` + strings.ReplaceAll(line, `\`, `\\`) + "\"}\n",
		"win.env":   `SIGNING_KEY="` + strings.ReplaceAll(line, `\n`, `\r\n`) + "\"\nPORT=81\n",
	}
	r := newRig(t, true, files)
	for f, real := range files {
		proj := r.readProj(f)
		testkit.AssertNoKeyMaterial(t, strings.NewReplacer(`\\n`, "\n", `\r`, "", `\n`, "\n").Replace(proj), f, x509.MarshalPKCS1PrivateKey(k), k.D.Bytes())
		edit := strings.NewReplacer("PORT=8", "PORT=9", "// 1", "// 2", "# 1", "# 2", `"n": 1`, `"n": 2`)
		r.sandboxWrite(f, edit.Replace(proj))
		if got := r.readReal(f); got != edit.Replace(real) {
			t.Errorf("%s on the real disk:\n%s\nin the sandbox:\n%s", f, got, proj)
		}
	}
	if got := r.readProj("sign.js"); !strings.Contains(got, "BEGIN") {
		t.Errorf("no key in\n%s", got)
	}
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
		testkit.AssertNoLeak(t, got, f, testkit.Signature(certPEM), testkit.Signature(b64(certPEM)))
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

// A file with a certificate or a key in it is on disk with their stand-ins,
// not as the proxy keeps it. That is no change of the sandbox's, also while
// the file is so new that its stat vouches for nothing (racyWindow): a value
// that becomes known is hidden in it at once, and when the real file goes,
// it goes without a conflict.
func TestStandinIsNoChangeOfTheSandbox(t *testing.T) {
	certPEM, keyPEM, _ := tlsPair(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	files := map[string]string{
		"plain.md":        "# Deploy\n\n",
		"tls.pem":         certPEM + keyPEM,
		"docs/README.md":  "# Deploy\n\n```\n" + keyPEM + "```\n\n",
		"k8s/secret.yaml": "apiVersion: v1\nkind: Secret\ndata:\n  tls.crt: " + b64(certPEM) + "\n  tls.key: " + b64(keyPEM) + "\n",
	}
	pw := testkit.Entropy(20, 71)
	for f := range files {
		files[f] += "# the staging account of the shop: " + pw + "\n"
	}
	for _, old := range []bool{false, true} { // the stat of a file written long ago vouches for it
		r := newRig(t, false, files)
		for f := range files {
			if got := r.readProj(f); !strings.Contains(got, pw) {
				t.Fatalf("%s: the value is known before anything taught it:\n%s", f, got)
			}
			if old {
				at := time.Now().Add(-time.Hour)
				if err := os.Chtimes(filepath.Join(r.proj, f), at, at); err != nil {
					t.Fatal(err)
				}
			}
		}
		r.sync() // takes the files' stat anew
		if _, err := r.st.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
			t.Fatal(err)
		}
		r.sync()
		for f := range files {
			if got := r.readProj(f); strings.Contains(got, pw) || !strings.Contains(got, r.marker(pw)) {
				t.Errorf("old %v: %s has the known value in clear:\n%s", old, f, got[max(0, len(got)-200):])
			}
			if err := os.Remove(filepath.Join(r.real, f)); err != nil {
				t.Fatal(err)
			}
		}
		r.sync()
		if kept, _ := filepath.Glob(filepath.Join(r.cfg.State, "conflicts", "*")); len(kept) > 0 || len(r.bus.Recent(0)) > 0 {
			t.Errorf("old %v: a file nobody but the proxy wrote was taken for the sandbox's: %v %+v", old, kept, r.bus.Recent(0))
		}
	}
}
