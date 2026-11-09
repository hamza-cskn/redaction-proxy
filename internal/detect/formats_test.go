package detect

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Formats from the §10.2 detection table that have no generic shape: file
// formats (.pgpass, htpasswd, shadow), JWK members, WireGuard and age keys,
// and DER structures in base64.

type formatCase struct {
	name    string
	text    string
	secrets map[string]marker.Type // value → the marker type that must replace it
	keep    []string               // text that must survive unchanged
}

func checkFormat(t *testing.T, newEngine func() *Engine, c formatCase) {
	t.Helper()
	e := newEngine()
	res, err := e.Redact(c.text, ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	for v, typ := range c.secrets {
		testkit.AssertNoLeak(t, res.Text, c.name, v)
		id := e.store.Lookup
		found := false
		for _, m := range marker.FindAll(res.Text) {
			if en, ok := id(m.ID); ok && en.Value == v {
				found = true
				if m.Type != typ {
					t.Errorf("%s: %.12q… redacted as %s, want %s", c.name, v, m.Type, typ)
				}
			}
		}
		if !found {
			t.Errorf("%s: no marker holds %.12q…; got %q", c.name, v, res.Text)
		}
	}
	for _, k := range c.keep {
		if !strings.Contains(res.Text, k) {
			t.Errorf("%s: %q should survive; got %q", c.name, k, res.Text)
		}
	}
}

func checkUnchanged(t *testing.T, newEngine func() *Engine, texts ...string) {
	t.Helper()
	for _, text := range texts {
		res, err := newEngine().Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != text {
			t.Errorf("benign text changed:\n  %q\n→ %q", text, res.Text)
		}
	}
}

// fakeB64 returns n bytes derived from seed, base64-encoded with enc.
func fakeB64(enc *base64.Encoding, seed string, n int) string {
	var b []byte
	for i := 0; len(b) < n; i++ {
		s := sha256.Sum256([]byte(seed + string(rune('a'+i))))
		b = append(b, s[:]...)
	}
	return enc.EncodeToString(b[:n])
}

func TestFileFormatSecrets(t *testing.T) {
	ne := engines(t)
	pw := "Pg" + "S3cr3t-x9"
	sha := base64.StdEncoding.EncodeToString(func() []byte { s := sha1.Sum([]byte("pw")); return s[:] }())
	ssha := fakeB64(base64.StdEncoding, "ssha", 24)
	des := "aB3dE6gH9jK2m"
	for _, c := range []formatCase{
		{name: "pgpass", text: "db.example.com:5432:app:alice:" + pw + "\n*:*:*:postgres:" + pw + "x\n",
			secrets: map[string]marker.Type{pw: marker.Password, pw + "x": marker.Password},
			keep:    []string{":5432:app:alice:", "*:*:*:postgres:"}},
		{name: "pgpass escaped colon", text: "localhost:5432:*:bob:pa\\:ss" + pw,
			secrets: map[string]marker.Type{"pa\\:ss" + pw: marker.Password}},
		{name: "htpasswd SHA", text: "alice:{SHA}" + sha + "\n",
			secrets: map[string]marker.Type{"{SHA}" + sha: marker.PasswordHash}, keep: []string{"alice:"}},
		{name: "ldap SSHA", text: "userPassword: {SSHA}" + ssha,
			secrets: map[string]marker.Type{"{SSHA}" + ssha: marker.PasswordHash}, keep: []string{"userPassword: "}},
		{name: "shadow DES", text: "alice:" + des + ":19000:0:99999:7:::\n",
			secrets: map[string]marker.Type{des: marker.PasswordHash}, keep: []string{"alice:", ":19000:0:99999:7:::"}},
	} {
		checkFormat(t, ne, c)
	}
	checkUnchanged(t, ne,
		"root:x:0:0:root:/root:/bin/bash",   // /etc/passwd
		"root:*:19000:0:99999:7:::",         // locked shadow entry
		"daemon:!:19000::::::",              // locked shadow entry
		"Deploy at 12:30:45:00:UTC",         // a time, not a pgpass line
		"12:30:45:00:UTC",                   // the same at a line start
		"2024:01:15:08:30",                  // a date and time
		"a:b:c:d:e",                         // no port field
		"build:test:lint:format:vet",        // a task list
		"{SHA}abc is the header",            // too short for a SHA-1 hash
		"localhost:5432:*:bob:*",            // a wildcard is not a password
		"see https://example.com:443/a:b:c", // URL
	)
}

func TestJWKMembers(t *testing.T) {
	ne := engines(t)
	u := func(seed string, n int) string { return fakeB64(base64.RawURLEncoding, seed, n) }
	n, d, p, q, dp, dq, qi := u("n", 256), u("d", 256), u("p", 128), u("q", 128), u("dp", 128), u("dq", 128), u("qi", 128)
	rsa := `{"kty":"RSA","kid":"key-1","use":"sig","alg":"RS256","n":"` + n + `","e":"AQAB","d":"` + d +
		`","p":"` + p + `","q":"` + q + `","dp":"` + dp + `","dq":"` + dq + `","qi":"` + qi + `"}`
	priv := map[string]marker.Type{n: marker.PublicKey, d: marker.PrivateKey, p: marker.PrivateKey, q: marker.PrivateKey,
		dp: marker.PrivateKey, dq: marker.PrivateKey, qi: marker.PrivateKey}
	keep := []string{`"kty":"RSA"`, `"kid":"key-1"`, `"alg":"RS256"`, `"e":"AQAB"`}
	x, y, ecd := u("x", 32), u("y", 32), u("ecd", 32)
	ec := "{\n  \"kty\": \"EC\",\n  \"crv\": \"P-256\",\n  \"x\": \"" + x + "\",\n  \"y\": \"" + y + "\",\n  \"d\": \"" + ecd + "\"\n}"
	k := u("k", 32)
	for _, c := range []formatCase{
		{name: "RSA JWK as a JSON document", text: rsa, secrets: priv, keep: keep},
		{name: "RSA JWK in prose", text: "the key is " + rsa + " (rotate it)", secrets: priv, keep: append(keep, "the key is ", " (rotate it)")},
		{name: "JWKS", text: `{"keys":[` + rsa + `]}`, secrets: priv, keep: keep},
		{name: "EC JWK, pretty-printed", text: ec,
			secrets: map[string]marker.Type{x: marker.PublicKey, y: marker.PublicKey, ecd: marker.PrivateKey}, keep: []string{`"crv": "P-256"`}},
		{name: "symmetric JWK", text: `{"kty":"oct","k":"` + k + `","alg":"HS256"}`,
			secrets: map[string]marker.Type{k: marker.PrivateKey}, keep: []string{`"alg":"HS256"`}},
	} {
		checkFormat(t, ne, c)
	}
	checkUnchanged(t, ne,
		`{"d":"2024-01-01","x":1,"y":2}`,                 // no kty: ordinary fields
		`{"kty":"RSA","n":"short","e":"AQAB"}`,           // too short to be key material
		`{"type":"point","x":"`+u("px", 32)+`","y":"1"}`, // not a JWK
	)
}

func TestWireGuardAndAgeKeys(t *testing.T) {
	ne := engines(t)
	wgPriv, wgPub, wgPSK := fakeB64(base64.StdEncoding, "wg1", 32), fakeB64(base64.StdEncoding, "wg2", 32), fakeB64(base64.StdEncoding, "wg3", 32)
	conf := "[Interface]\nPrivateKey = " + wgPriv + "\nListenPort = 51820\n\n[Peer]\nPublicKey = " + wgPub +
		"\nPresharedKey = " + wgPSK + "\nAllowedIPs = 0.0.0.0/0\n"
	const bech = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	b32 := func(seed string) string {
		h := sha256.Sum256([]byte(seed))
		var b strings.Builder
		for i := 0; i < 58; i++ {
			b.WriteByte(bech[int(h[i%32]+byte(i))%32])
		}
		return b.String()
	}
	ageSecret := "AGE-SECRET-KEY-1" + strings.ToUpper(b32("s"))
	ageRecipient := "age1" + b32("r")
	for _, c := range []formatCase{
		{name: "WireGuard config", text: conf,
			secrets: map[string]marker.Type{wgPriv: marker.PrivateKey, wgPub: marker.PublicKey, wgPSK: marker.PrivateKey},
			keep:    []string{"[Interface]", "ListenPort = 51820", "[Peer]"}},
		{name: "age identity file", text: "# created: 2024-01-01T00:00:00Z\n# public key: " + ageRecipient + "\n" + ageSecret + "\n",
			secrets: map[string]marker.Type{ageSecret: marker.PrivateKey, ageRecipient: marker.PublicKey},
			keep:    []string{"# created: 2024-01-01T00:00:00Z"}},
		{name: "age recipient in a command", text: "age -r " + ageRecipient + " -o out.age in.txt",
			secrets: map[string]marker.Type{ageRecipient: marker.PublicKey}, keep: []string{"age -r ", " -o out.age in.txt"}},
	} {
		checkFormat(t, ne, c)
	}
	checkUnchanged(t, ne, "the page1 and image1 assets", "age1 is the first age bracket")
}

// derFixtures builds real DER structures at runtime: no key material is
// written in the source (legacy rule 10).
func derFixtures(t *testing.T) (cert, pkcs8, spki, pfx []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	if cert, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv); err != nil {
		t.Fatal(err)
	}
	if pkcs8, err = x509.MarshalPKCS8PrivateKey(priv); err != nil {
		t.Fatal(err)
	}
	if spki, err = x509.MarshalPKIXPublicKey(pub); err != nil {
		t.Fatal(err)
	}
	// A minimal PKCS#12 PFX: version 3, authSafe of type pkcs7-data, macData.
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"tag:0,explicit"`
	}
	inner, _ := asn1.Marshal(cert)
	pfx, err = asn1.Marshal(struct {
		Version  int
		AuthSafe contentInfo
		MacData  asn1.RawValue
	}{3, contentInfo{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, asn1.RawValue{FullBytes: inner}},
		asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Class: asn1.ClassUniversal, Bytes: []byte{5, 0}}})
	if err != nil {
		t.Fatal(err)
	}
	return cert, pkcs8, spki, pfx
}

func wrap76(s string) string {
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76] + "\n")
		s = s[76:]
	}
	b.WriteString(s)
	return b.String()
}

func TestDERInBase64(t *testing.T) {
	ne := engines(t)
	cert, pkcs8, spki, pfx := derFixtures(t)
	enc := base64.StdEncoding.EncodeToString
	for _, c := range []formatCase{
		{name: "certificate DER", text: "cert: " + enc(cert), secrets: map[string]marker.Type{enc(cert): marker.Certificate}, keep: []string{"cert: "}},
		{name: "certificate DER wrapped at 76", text: "-- " + wrap76(enc(cert)) + " --",
			secrets: map[string]marker.Type{wrap76(enc(cert)): marker.Certificate}, keep: []string{"-- ", " --"}},
		{name: "PKCS#8 private key", text: `{"key":"` + enc(pkcs8) + `"}`, secrets: map[string]marker.Type{enc(pkcs8): marker.PrivateKey}},
		{name: "PKIX public key", text: "pub=" + enc(spki), secrets: map[string]marker.Type{enc(spki): marker.PublicKey}},
		{name: "PKCS#12 bundle", text: "P12_B64=" + enc(pfx), secrets: map[string]marker.Type{enc(pfx): marker.Certificate}},
	} {
		checkFormat(t, ne, c)
	}
	// Base64 starting like DER that isn't DER, and DER-looking prefixes in
	// ordinary words, stay unchanged.
	checkUnchanged(t, ne,
		"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnotreallyakeyatall",
		"Mississippi Massachusetts Minnesota",
		"blob="+enc(append([]byte{0x30, 0x82, 0x01, 0x00}, make([]byte, 40)...)),
	)
}

// An unterminated certificate or public key block (a truncated print) is
// redacted to the end of the text, like an unterminated private key.
func TestUnterminatedPublicBlocks(t *testing.T) {
	ne := engines(t)
	body := testkit.Entropy(48, 3)
	for _, c := range []formatCase{
		{name: "unterminated certificate", text: "head\n" + testkit.PEM("BEGIN CERTIFICATE") + "\n" + body,
			secrets: map[string]marker.Type{testkit.PEM("BEGIN CERTIFICATE") + "\n" + body: marker.Certificate}, keep: []string{"head\n"}},
		{name: "unterminated public key", text: "pub: " + testkit.PEM("BEGIN PUBLIC KEY") + "\n" + body,
			secrets: map[string]marker.Type{testkit.PEM("BEGIN PUBLIC KEY") + "\n" + body: marker.PublicKey}, keep: []string{"pub: "}},
		{name: "terminated block keeps what follows", text: block(body, "CERTIFICATE") + "\nafter",
			secrets: map[string]marker.Type{block(body, "CERTIFICATE"): marker.Certificate}, keep: []string{"\nafter"}},
	} {
		checkFormat(t, ne, c)
	}
}
