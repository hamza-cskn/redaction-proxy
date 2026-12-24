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
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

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

// The same key written another way (PKCS#8 next to PKCS#1) keeps its
// marker: a stand-in key stands for one PEM value. A key the proxy can't
// parse keeps its marker too.
func TestDataStandinOneValue(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, _, keyPEM, k := clusterPKI(t)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	other := string(pem.EncodeToMemory(&pem.Block{Type: pkcs8Label, Bytes: p8}))
	first, _ := sd.Data(redactFile(t, eng, "a.key", keyPEM))
	red := redactFile(t, eng, "b.key", other)
	second, _ := sd.Data(red)
	if len(marker.FindAll(first)) != 0 || second != red {
		t.Errorf("want a stand-in, then the marker:\n%s\n%s", first, second)
	}
	if got := StandinMarkers(st, first); got != redactFile(t, eng, "a.key", keyPEM) {
		t.Errorf("the stand-in came back as %s", got)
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
