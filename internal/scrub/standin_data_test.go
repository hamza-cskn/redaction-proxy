package scrub

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// redactFile is a workspace file as the projector redacts it.
func redactFile(t *testing.T, eng *detect.Engine, name, in string) string {
	t.Helper()
	res, err := eng.Redact(in, detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: name})
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

// A certificate and its key in workspace files of their own are projected
// as a dummy pair that still matches, self-signed and never among the
// stand-ins the proxy presents; a Secret manifest holding the same pair in
// base64 gets the same key. Each goes back to the marker it stood for.
func TestDataStandins(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, certPEM, keyPEM, k := clusterPKI(t)
	manifest := "kind: Secret\ndata:\n  tls.crt: " + b64(certPEM) + "\n  tls.key: " + b64(keyPEM) + "\n"
	doc, _ := json.Marshal(map[string]string{"cert": certPEM, "key": keyPEM})
	in := map[string]string{"tls.crt": certPEM, "tls.key": keyPEM, "secret.yaml": manifest, "conf.json": string(doc)}
	red, out := map[string]string{}, map[string]string{}
	for _, f := range []string{"tls.crt", "tls.key", "secret.yaml", "conf.json"} {
		red[f] = redactFile(t, eng, f, in[f])
		var err error
		if out[f], err = sd.Data(red[f]); err != nil {
			t.Fatal(err)
		}
		assertNoKeyMaterial(t, out[f], k)
		testkit.AssertNoLeak(t, out[f], f, testkit.Signature(certPEM), testkit.Signature(b64(certPEM)))
		if len(marker.FindAll(out[f])) != 0 {
			t.Errorf("%s keeps a marker:\n%s", f, out[f])
		}
		if got := StandinMarkers(st, out[f]); got != red[f] {
			t.Errorf("%s doesn't come back as its markers:\n%s\nwant\n%s", f, got, red[f])
		}
	}
	pair, err := tls.X509KeyPair([]byte(out["tls.crt"]), []byte(out["tls.key"]))
	if err != nil {
		t.Fatalf("the files don't load as a pair: %v", err)
	}
	c, _ := x509.ParseCertificate(pair.Certificate[0])
	if c.CheckSignatureFrom(c) != nil && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		t.Errorf("the stand-in is not self-signed")
	}
	field := func(name string) []byte {
		v := out["secret.yaml"][strings.Index(out["secret.yaml"], name+": ")+len(name)+2:]
		b, err := base64.StdEncoding.DecodeString(v[:strings.IndexByte(v, '\n')])
		if err != nil {
			t.Fatalf("%s is not base64: %v", name, err)
		}
		return b
	}
	if _, err := tls.X509KeyPair(field("tls.crt"), field("tls.key")); err != nil {
		t.Errorf("the manifest's pair doesn't load: %v", err)
	}
	if _, err := tls.X509KeyPair([]byte(out["tls.crt"]), field("tls.key")); err != nil {
		t.Errorf("the manifest's key doesn't match the file's certificate: %v", err)
	}
	var j map[string]string
	if err := json.Unmarshal([]byte(out["conf.json"]), &j); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair([]byte(j["cert"]), []byte(j["key"])); err != nil {
		t.Errorf("the JSON document's pair doesn't load: %v", err)
	}
	if n := len(st.Standins()); n != 0 {
		t.Errorf("%d workspace stand-ins are among those the proxy presents", n)
	}
	// The same file again gets the same stand-in.
	if again, _ := sd.Data(red["tls.key"]); again != out["tls.key"] {
		t.Errorf("the stand-in changed")
	}

	// What kubectl create secret tls sends: base64 of each file as read.
	// The certificate's stand-in is that file's alone and no value is its
	// base64, so it becomes base64 of the PEM value's marker; the key's is
	// the manifest's too, whose value is base64 already.
	body := `{"data":{"tls.crt":"` + b64(out["tls.crt"]) + `","tls.key":"` + b64(out["tls.key"]) + `"}}`
	keyB64, _ := st.Lookup(markerID(t, st, b64(keyPEM)))
	want := `{"data":{"tls.crt":"` + b64(red["tls.crt"]) + `","tls.key":"` + keyB64.Marker() + `"}}`
	if got := StandinMarkers(st, body); got != want {
		t.Errorf("a body with the files in base64 became\n%s\nwant\n%s", got, want)
	}
}

// Several values can be one key. One in another form (PKCS#8 next to PKCS#1) gets the
// same stand-in key in that form, a text of its own. One in the same form whose lines
// are of another length would get the same text, and keeps its marker: a stand-in is
// one value's.
func TestDataStandinOneValue(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, _, keyPEM, k := clusterPKI(t)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	other := narrow(keyPEM)
	if b, _ := pem.Decode([]byte(other)); b == nil || string(b.Bytes) != string(x509.MarshalPKCS1PrivateKey(k)) || other == keyPEM {
		t.Fatal("the narrow block is another key")
	}
	var keys []crypto.Signer
	for _, f := range []struct {
		name, text string
		standin    bool
	}{
		{"a.key", keyPEM, true},
		{"b.key", string(pem.EncodeToMemory(&pem.Block{Type: pkcs8Label, Bytes: p8})), true},
		{"c.key", other, false},
	} {
		red := redactFile(t, eng, f.name, f.text)
		out, err := sd.Data(red)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(marker.FindAll(out)) == 0; got != f.standin {
			t.Errorf("%s: a stand-in %v, want %v:\n%s", f.name, got, f.standin, out)
		}
		if got := StandinMarkers(st, out); got != red {
			t.Errorf("%s came back as %s, want %s", f.name, got, red)
		}
		if f.standin {
			keys = append(keys, parseKey([]byte(out)))
		}
	}
	if len(keys) != 2 || keys[0] == nil || !keys[0].(*rsa.PrivateKey).Equal(keys[1]) {
		t.Errorf("the two forms of one key have two keys for stand-ins")
	}
}

// A certificate and its key mounted as files of their own become a pair
// the proxy presents, as when one file holds both.
func TestStandinsAcrossFiles(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, certPEM, keyPEM, k := clusterPKI(t)
	crt, _ := File("client.crt", []byte(certPEM), eng)
	key, _ := File("client.key", []byte(keyPEM), eng)
	sd.Peers = []string{string(crt), string(key)}
	gotCert, placed, err := sd.Apply(string(crt))
	if err != nil || len(placed) != 1 {
		t.Fatalf("the certificate's file: %v, %d pairs", err, len(placed))
	}
	gotKey, placed, err := sd.Apply(string(key))
	if err != nil || len(placed) != 1 {
		t.Fatalf("the key's file: %v, %d pairs", err, len(placed))
	}
	assertNoKeyMaterial(t, gotCert+gotKey, k)
	if _, err := tls.X509KeyPair([]byte(gotCert), []byte(gotKey)); err != nil {
		t.Fatalf("the files don't load as a pair: %v", err)
	}
	sds := st.Standins()
	if len(sds) != 1 || sds[0].Cert != markerID(t, st, certPEM) || sds[0].Key != markerID(t, st, keyPEM) {
		t.Errorf("want one stand-in for the real pair: %+v", sds)
	}
}

// publicPEM is pub as programs write it: "PUBLIC KEY", or PKCS#1 for an RSA key.
func publicPEM(t *testing.T, pub crypto.PublicKey, pkcs1 bool) (text string, der []byte) {
	t.Helper()
	label := "PUBLIC KEY"
	if pkcs1 {
		label, der = "RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(pub.(*rsa.PublicKey))
	} else {
		var err error
		if der, err = x509.MarshalPKIXPublicKey(pub); err != nil {
			t.Fatal(err)
		}
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})), der
}

// A program signs a token with one file and checks it with another, a public key. That
// one is a secret too, and gets the public half of the private key's stand-in, in the
// form that it has, whichever of the two is seen first. It goes back to the marker it
// stood for; another key has another stand-in; and the real one is nowhere.
func TestDataStandinPublicKey(t *testing.T) {
	_, _, rsaPEM, rsaKey := clusterPKI(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: pkcs8Label, Bytes: ecDER}))
	_, _, other, _ := clusterPKI(t)
	for _, k := range []struct {
		name, private string
		pub           crypto.PublicKey
		pkcs1         bool
	}{
		{"RSA", rsaPEM, &rsaKey.PublicKey, false},
		{"RSA, PKCS#1", rsaPEM, &rsaKey.PublicKey, true},
		{"P-256", ecPEM, &ecKey.PublicKey, false},
	} {
		public, der := publicPEM(t, k.pub, k.pkcs1)
		doc, _ := json.Marshal(map[string]string{"publicKey": public})
		in := map[string]string{
			"jwt.key":     k.private,
			"jwt.key.pub": public,
			"other.key":   other,
			"secret.yaml": "kind: Secret\ndata:\n  jwt.pub: " + b64(public) + "\n",
			"conf.json":   string(doc),
		}
		for _, order := range [][]string{
			{"jwt.key", "jwt.key.pub", "secret.yaml", "conf.json", "other.key"},
			{"conf.json", "secret.yaml", "other.key", "jwt.key.pub", "jwt.key"},
		} {
			eng, st, sd, _ := standinSetup(t)
			red, out := map[string]string{}, map[string]string{}
			for _, f := range order {
				red[f] = redactFile(t, eng, f, in[f])
				if out[f], err = sd.Data(red[f]); err != nil {
					t.Fatal(err)
				}
			}
			for _, f := range order {
				testkit.AssertNoKeyMaterial(t, red[f]+out[f], k.name+" in "+f, der)
				if len(marker.FindAll(out[f])) != 0 {
					t.Errorf("%s: %s keeps a marker:\n%s", k.name, f, out[f])
				}
				if got := StandinMarkers(st, out[f]); got != red[f] {
					t.Errorf("%s: %s doesn't come back as its markers:\n%s\nwant\n%s", k.name, f, got, red[f])
				}
				if again, _ := sd.Data(red[f]); again != out[f] {
					t.Errorf("%s: %s has another stand-in now", k.name, f)
				}
			}
			var j map[string]string
			if err := json.Unmarshal([]byte(out["conf.json"]), &j); err != nil {
				t.Fatal(err)
			}
			_, field, _ := strings.Cut(strings.TrimSpace(out["secret.yaml"]), "jwt.pub: ")
			inB64, err := base64.StdEncoding.DecodeString(field)
			if err != nil {
				t.Fatalf("%s: %q is no base64: %v", k.name, field, err)
			}
			private, its := parseKey([]byte(out["jwt.key"])), parseKey([]byte(out["other.key"]))
			if private == nil || its == nil {
				t.Fatalf("%s: no key in\n%s\n%s", k.name, out["jwt.key"], out["other.key"])
			}
			for f, text := range map[string]string{"jwt.key.pub": out["jwt.key.pub"], "conf.json": j["publicKey"], "secret.yaml": string(inB64)} {
				pub, _ := parsePublic([]byte(text)).(interface{ Equal(crypto.PublicKey) bool })
				if pub == nil || !pub.Equal(private.Public()) {
					t.Errorf("%s: the public key in %s is not the private key's:\n%s", k.name, f, text)
				} else if pub.Equal(its.Public()) {
					t.Errorf("%s: two real keys have one stand-in", k.name)
				}
				if b, _ := pem.Decode([]byte(text)); b != nil {
					if _, err := x509.ParsePKCS1PublicKey(b.Bytes); (err == nil) != k.pkcs1 || strings.HasPrefix(b.Type, "RSA ") != k.pkcs1 {
						t.Errorf("%s: the public key in %s is in another form:\n%s", k.name, f, text)
					}
				}
			}
		}
	}
}

// narrow is a PEM block with shorter lines: another text of the same key.
func narrow(block string) string {
	lines := strings.Split(strings.TrimSpace(block), "\n")
	body := strings.Join(lines[1:len(lines)-1], "")
	out := lines[0]
	for ; body != ""; body = body[min(48, len(body)):] {
		out += "\n" + body[:min(48, len(body))]
	}
	return out + "\n" + lines[len(lines)-1] + "\n"
}

// A public key's stand-in is one value's: another text of the same key in the same form
// keeps its marker. And a stand-in that the sandbox wrote to a file of its own, where it
// is a value itself, stays what it is.
func TestDataStandinPublicKeyOneValue(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, _, _, k := clusterPKI(t)
	public, der := publicPEM(t, &k.PublicKey, false)
	other := narrow(public)
	if b, _ := pem.Decode([]byte(other)); b == nil || string(b.Bytes) != string(der) || other == public {
		t.Fatal("the narrow block is another key")
	}
	red := redactFile(t, eng, "a.pub", public)
	first, err := sd.Data(red)
	if err != nil || len(marker.FindAll(first)) != 0 {
		t.Fatalf("no stand-in: %v\n%s", err, first)
	}
	if red := redactFile(t, eng, "b.pub", other); red == first {
		t.Fatal("not hidden")
	} else if second, _ := sd.Data(red); second != red {
		t.Errorf("want the marker:\n%s", second)
	}
	n := len(st.AllStandins())
	again := redactFile(t, eng, "c.pub", first)
	if out, err := sd.Data(again); err != nil || out != first || len(marker.FindAll(again)) != 1 {
		t.Errorf("the sandbox's own copy became %v\n%s", err, out)
	}
	if got := len(st.AllStandins()); got != n {
		t.Errorf("%d stand-ins, want %d", got, n)
	}
	if got := StandinMarkers(st, first); got != red {
		t.Errorf("the stand-in came back as %s", got)
	}
}

// What the proxy can't make a key like keeps its marker: a public key that signs
// nothing (X25519), a PGP block, a key on a line of a list (OpenSSH), two keys that are
// one value.
func TestDataStandinPublicKeyOthers(t *testing.T) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519, _ := publicPEM(t, x.PublicKey(), false)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	line, err := ssh.NewPublicKey(edKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	pgp := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(45, 81))) + "\n" +
		base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(30, 82))) + "\n=" + testkit.Entropy(4, 83) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
	one, _ := publicPEM(t, edKey.Public(), false)
	_, _, _, k := clusterPKI(t)
	two, _ := publicPEM(t, &k.PublicKey, false)
	for name, text := range map[string]string{"x.pem": x25519, "authorized_keys": string(ssh.MarshalAuthorizedKey(line)), "release.asc": pgp,
		"secret.yaml": "kind: Secret\ndata:\n  jwt.pub: " + b64(one+two) + "\n"} {
		eng, st, sd, _ := standinSetup(t)
		red := redactFile(t, eng, name, text)
		if len(marker.FindAll(red)) == 0 {
			t.Errorf("%s: not hidden:\n%s", name, red)
		}
		if out, err := sd.Data(red); err != nil || out != red {
			t.Errorf("%s: %v, want its marker:\n%s", name, err, out)
		}
		if n := len(st.AllStandins()); n != 0 {
			t.Errorf("%s: %d stand-ins recorded", name, n)
		}
	}
}

// anyKey is a private key of some kind in one of the forms that programs write it in,
// made at test time.
type anyKey struct {
	name  string
	key   crypto.Signer
	label string // of its PEM block
	der   []byte
}

func (k anyKey) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: k.label, Bytes: k.der}))
}

func anyKeys(t *testing.T) []anyKey {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p8 := func(k any) []byte {
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	out := []anyKey{
		{"RSA, PKCS#1", rsaKey, "RSA " + pkcs8Label, x509.MarshalPKCS1PrivateKey(rsaKey)},
		{"RSA, PKCS#8", rsaKey, pkcs8Label, p8(rsaKey)},
		{"Ed25519", edKey, pkcs8Label, p8(edKey)},
	}
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sec1, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, anyKey{c.Params().Name + ", SEC 1", k, "EC " + pkcs8Label, sec1}, anyKey{c.Params().Name + ", PKCS#8", k, pkcs8Label, p8(k)})
	}
	return out
}

// kindOf names what a public key is of.
func kindOf(pub crypto.PublicKey) string {
	if k, ok := pub.(*ecdsa.PublicKey); ok {
		return k.Curve.Params().Name
	}
	return fmt.Sprintf("%T", pub)
}

// A program asks for the kind of key that it was written for, in the form that it
// reads: one of a curve to sign a token with ES256, "RSA PRIVATE KEY" for a function
// that knows PKCS#1 alone. The stand-in of a key is of its kind and in its form, and a
// certificate's is on a key of that kind, whichever of the two is seen first.
func TestDataStandinKind(t *testing.T) {
	for _, k := range anyKeys(t) {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "web.corp.internal"}, NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.key.Public(), k.key)
		if err != nil {
			t.Fatal(err)
		}
		public, pubDER := publicPEM(t, k.key.Public(), false)
		in := map[string]string{"tls.key": k.pem(), "tls.crt": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "tls.pub": public}
		for _, order := range [][]string{{"tls.key", "tls.crt", "tls.pub"}, {"tls.pub", "tls.crt", "tls.key"}} {
			eng, st, sd, _ := standinSetup(t)
			out := map[string]string{}
			for _, f := range order {
				red := redactFile(t, eng, f, in[f])
				if out[f], err = sd.Data(red); err != nil {
					t.Fatal(err)
				}
				if got := StandinMarkers(st, out[f]); got != red {
					t.Errorf("%s: %s doesn't come back as its marker:\n%s\nwant\n%s", k.name, f, got, red)
				}
				testkit.AssertNoKeyMaterial(t, out[f], k.name+" in "+f, k.der, der, pubDER)
			}
			b, _ := pem.Decode([]byte(out["tls.key"]))
			if b == nil {
				t.Errorf("%s: no key in\n%s", k.name, out["tls.key"])
				continue
			}
			got := parseKeyDER(b.Bytes)
			if got == nil || kindOf(got.Public()) != kindOf(k.key.Public()) || b.Type != k.label {
				t.Errorf("%s: the stand-in is a %T in a %q block", k.name, got, b.Type)
			}
			if _, err := tls.X509KeyPair([]byte(out["tls.crt"]), []byte(out["tls.key"])); err != nil {
				t.Errorf("%s: the certificate and the key are no pair: %v", k.name, err)
			}
			if pub, _ := parsePublic([]byte(out["tls.pub"])).(interface{ Equal(crypto.PublicKey) bool }); pub == nil || got == nil || !pub.Equal(got.Public()) {
				t.Errorf("%s: the public key is another one's", k.name)
			}
		}
	}
}
