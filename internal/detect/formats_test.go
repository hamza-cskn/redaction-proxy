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
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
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
		for _, m := range standin.FindAll(e.store, res.Text) {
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
	return cert, pkcs8, spki, derPFX(t, cert)
}

// derPFX returns a minimal PKCS#12 PFX: version 3, authSafe of type pkcs7-data, which
// holds content, and macData.
func derPFX(t *testing.T, content []byte) []byte {
	t.Helper()
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"tag:0,explicit"`
	}
	inner, _ := asn1.Marshal(content)
	pfx, err := asn1.Marshal(struct {
		Version  int
		AuthSafe contentInfo
		MacData  asn1.RawValue
	}{3, contentInfo{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, asn1.RawValue{FullBytes: inner}},
		asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Class: asn1.ClassUniversal, Bytes: []byte{5, 0}}})
	if err != nil {
		t.Fatal(err)
	}
	return pfx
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

// derNumbers returns a DER sequence of a version and numbers of so many bytes.
func derNumbers(t *testing.T, version int, sizes ...int) []byte {
	t.Helper()
	vs := []*big.Int{big.NewInt(int64(version))}
	for i, n := range sizes {
		b := keyBytes(fmt.Sprint("number ", i), n)
		b[0], b[n-1] = b[0]&0x3f|0x40, b[n-1]|1
		vs = append(vs, new(big.Int).SetBytes(b))
	}
	b, err := asn1.Marshal(vs)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// derKey returns a PKCS#8 key of n bytes.
func derKey(t *testing.T, seed string, n int) []byte {
	t.Helper()
	b, err := asn1.Marshal(struct {
		Version   int
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Key       []byte
	}{0, struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 3, 101, 112}}, keyBytes(seed, n)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A private key counts by its form, also where Go has no parser for it. And a structure
// ends where its first bytes say: what stands behind it in the same base64 does not
// keep it from being found, and is hidden with it.
func TestDERByItsForm(t *testing.T) {
	ne := engines(t)
	cert, pkcs8, spki, _ := derFixtures(t)
	enc := base64.StdEncoding.EncodeToString
	lines := func(b []byte, width int, end string) string { return strings.Join(certWrap(enc(b), width), end) }
	rsaKey := derNumbers(t, 0, 256, 3, 256, 128, 128, 128, 128, 128)
	curve, err := asn1.Marshal(struct {
		Version int
		Key     []byte
		Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	}{1, keyBytes("secp256k1", 32), asn1.ObjectIdentifier{1, 3, 132, 0, 10}})
	if err != nil {
		t.Fatal(err)
	}
	padded := derKey(t, "padded", 32) // its last line is 64 characters with the padding
	for n := 33; len(enc(padded))%64 != 0 || !strings.HasSuffix(enc(padded), "="); n++ {
		padded = derKey(t, "padded", n)
	}
	for _, c := range []struct {
		name, value string
		typ         marker.Type
	}{
		{"RSA, numbers that are no key", enc(rsaKey), marker.PrivateKey},
		{"DSA", enc(derNumbers(t, 0, 256, 32, 256, 256, 32)), marker.PrivateKey},
		{"a curve that Go does not know", enc(curve), marker.PrivateKey},
		{"RSA, its certificate behind it", enc(slices.Concat(rsaKey, cert)), marker.PrivateKey},
		{"RSA, its certificate behind it, in lines", lines(slices.Concat(rsaKey, cert), 64, "\n"), marker.PrivateKey},
		{"a certificate, its key behind it", enc(slices.Concat(cert, pkcs8)), marker.Certificate},
		{"a certificate, its key behind it, in lines", lines(slices.Concat(cert, rsaKey), 76, "\r\n"), marker.Certificate},
		{"a key on each line", enc(derKey(t, "a", 34)) + "\n" + enc(derKey(t, "b", 34)) + "\n" + enc(derKey(t, "c", 34)), marker.PrivateKey},
		{"lines with the padding on a full one", lines(padded, 64, "\n"), marker.PrivateKey},
		{"a large bundle, in lines", lines(derPFX(t, keyBytes("bundle", 6000)), 64, "\n"), marker.Certificate},
	} {
		checkFormat(t, ne, formatCase{name: c.name, text: "value:\n" + c.value + "\n\nafterwards\n",
			secrets: map[string]marker.Type{c.value: c.typ}, keep: []string{"value:\n", "\n\nafterwards\n"}})
	}
	checkFormat(t, ne, formatCase{name: "another text below the padding", text: lines(padded, 64, "\n") + "\nabcdefgh\n",
		secrets: map[string]marker.Type{lines(padded, 64, "\n"): marker.PrivateKey}, keep: []string{"\nabcdefgh\n"}})
	checkFormat(t, ne, formatCase{name: "behind a slash", text: "GET /enroll/" + enc(spki) + " 200",
		secrets: map[string]marker.Type{enc(spki): marker.PublicKey}, keep: []string{"GET /enroll/", " 200"}})
	// Lines that other parts of the scan would find too.
	short := enc(derKey(t, "in a line", 32))
	for name, c := range map[string][2]string{ // what stands before it, and a key
		"with a carriage return each":                                    {"value:\r\n", lines(rsaKey, 64, "\r\n")},
		"behind a slash in the second line, where the first begins none": {"MA" + testkit.Entropy(74, 1) + "\n" + testkit.Entropy(11, 2) + "/", short},
	} {
		text := c[0] + c[1] + "\r\n"
		if fs := derBlocks(text); len(fs) != 1 || text[fs[0].Start:fs[0].End] != c[1] {
			t.Errorf("%s: found %+v in %q", name, fs, text)
		}
	}
	// A signature is two numbers, an SNMP message a version and a string, and another
	// message a version and five strings.
	snmp, _ := asn1.Marshal(struct {
		Version   int
		Community []byte
		PDU       asn1.RawValue
	}{1, []byte("public"), asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{2, 1, 7, 2, 1, 0, 2, 1, 0, 0x30, 0}}})
	words, _ := asn1.Marshal(struct {
		Version       int
		A, B, C, D, E string
	}{1, "monday", "tuesday", "wednesday", "thursday", "friday"})
	checkUnchanged(t, ne, "sig: "+enc(derNumbers(t, 1, 32))+".", "packet: "+enc(snmp)+".", "days: "+enc(words)+".")
}

// derNest returns base64 lines of so many bytes, each of which begins a structure that
// goes on to the end: tags are those of the values that it begins with, one in the other.
func derNest(t *testing.T, size int, tags ...int) string {
	t.Helper()
	var b []byte
	for n := 48 - 2*len(tags); len(b) < size*3/4; { // 48 bytes are a line
		x := append(make([]byte, n), b...)
		for _, tag := range slices.Backward(tags) {
			x, _ = asn1.Marshal(asn1.RawValue{Tag: tag, IsCompound: tag == asn1.TagSequence, Bytes: x})
		}
		if len(x) > len(b)+48 {
			n-- // the lengths take more bytes than before
			continue
		}
		b = x
	}
	return strings.Join(certWrap(base64.StdEncoding.EncodeToString(b), 64), "\n")
}

// Each line of base64 that begins with M can begin a structure, and each of them was
// decoded up to the end of the lines: 11 seconds for a megabyte, 86 for four. Longer
// yet took one line of 16 KB, a key with numbers that x509 computes with: 8 seconds,
// and 8 times as long for twice the size.
func TestTimeOfDERInLines(t *testing.T) {
	cert, _, _, _ := derFixtures(t)
	lines := func(size int, begin string) string {
		var b strings.Builder
		for i, x := 0, testkit.Entropy(size, 3); i+76 <= size; i += 76 {
			b.WriteString(begin + x[i+len(begin):i+76] + "\n")
		}
		return b.String()
	}
	scan := func(text string) func() {
		return func() { e, _ := newEngine(t, Config{}); e.Scan(text, ProfileDefault) }
	}
	find := func(text string) func() { return func() { derBlocks(text) } }
	for name, work := range map[string]func(size int) func(){
		"all of a file, ordinary lines":          func(size int) func() { return scan(strings.Repeat(lines(4<<10, ""), size>>12)) },
		"all of a file, lines that begin with M": func(size int) func() { return scan(strings.Repeat(lines(4<<10, "M"), size>>12)) },
		"ordinary lines":                         func(size int) func() { return find(lines(size, "")) },
		"lines that begin with M":                func(size int) func() { return find(lines(size, "M")) },
		"certificates": func(size int) func() {
			return find(strings.Repeat(strings.Join(certLines(cert), "\n")+"\n", size/len(cert)))
		},
		"structures in structures":                func(size int) func() { return find(derNest(t, size, asn1.TagSequence)) },
		"structures in the number of a structure": func(size int) func() { return find(derNest(t, size, asn1.TagSequence, asn1.TagInteger)) },
		"structures in the names of an algorithm": func(size int) func() { return find(derNest(t, size, asn1.TagSequence, asn1.TagSequence, asn1.TagOID)) },
		"an RSA key with long numbers, on one line": func(size int) func() {
			n := size / 10
			return find(base64.StdEncoding.EncodeToString(derNumbers(t, 0, 2*n, 3, 2*n-1, n, n)))
		},
	} {
		if by := testkit.Growth(64<<10, testkit.MostGrowth, work); by >= testkit.MostGrowth {
			t.Errorf("%s: 4 times as much takes %.0f times as long", name, by)
		}
	}
}

// What is not read of such lines is hidden, whatever it is.
func TestDERThatIsNotRead(t *testing.T) {
	key := certLines(derKey(t, "below", 200))
	text := derNest(t, 6<<10, asn1.TagSequence) + "\n" + strings.Join(key, "\n")
	fs := derBlocks(text)
	if len(fs) != 1 || fs[0].Start > 40*65 || fs[0].End != len(text) || fs[0].Type != marker.PrivateKey {
		t.Fatalf("found %+v in %d characters", fs, len(text))
	}
	res, _ := redactFresh(t, Config{}, text, ProfileDefault)
	testkit.AssertNoLeak(t, res.Text, "a key below them", key...)
}

// An unterminated certificate or public key block (a truncated print) is
// redacted as far as its lines go, like an unterminated private key.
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
