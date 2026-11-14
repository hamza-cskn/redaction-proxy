package detect

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A base64 value that needed no padding is still standard base64: its
// redacted form keeps the padding its new length needs.
func TestRedactEncodedPadding(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	value := testkit.GitHub(1) + "\n\n" // 42 bytes: base64 without "="
	run := base64.StdEncoding.EncodeToString([]byte(value))
	if strings.Contains(run, "=") {
		t.Fatal("fixture needs a run without padding")
	}
	res, err := eng.RedactEncoded("data: "+run+"\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSuffix(strings.TrimPrefix(res.Text, "data: "), "\n")
	dec, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("redacted value is not standard base64: %v (%q)", err, got)
	}
	if m := marker.FindAll(string(dec)); len(m) != 1 || m[0].Type != marker.Token {
		t.Errorf("decoded value %q, want the token as a marker", dec)
	}
}

// Base64 that holds only registered markers is a marker in another form and
// stays as it is. Base64 that holds anything else besides is scanned: a
// marker next to a secret must not carry the secret past detection.
func TestRegisteredB64Exemption(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceSandbox, InSandbox: true}
	r, err := eng.Redact("token: "+testkit.GitHub(2), ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	mk := strings.TrimPrefix(r.Text, "token: ")
	if len(marker.FindAll(mk)) != 1 {
		t.Fatalf("no marker: %q", r.Text)
	}

	only := base64.StdEncoding.EncodeToString([]byte(mk + "\n"))
	for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
		res, err := eng.Redact("client-key-data: "+only+"\n", p, store.Origin{Source: store.SourceFile})
		if err != nil || res.Text != "client-key-data: "+only+"\n" {
			t.Errorf("%v: base64 of a marker was redacted again: %q", p, res.Text)
		}
	}

	secret := testkit.GitHub(3)
	smuggled := base64.StdEncoding.EncodeToString([]byte(mk + " " + secret))
	res, err := eng.Redact("output: "+smuggled, ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, smuggled) {
		t.Errorf("a secret next to a marker in base64 passed: %q", res.Text)
	}
}

// A JWT and a base64url value are redacted whole, each by one marker, as
// before: decoding a piece of one and writing it back would corrupt the
// token, so egress could no longer put the real one back.
func TestRedactEncodedLeavesTokensWhole(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceFile}
	jwt := testkit.B64URL(`{"alg":"RS256","kid":"abc"}`) + "." +
		testkit.B64URL(`{"aud":["https://kubernetes.default.svc.cluster.local"],"sub":"system:serviceaccount:default:deployer","email":"alice@corp.example.com"}`) + "." +
		testkit.B64URL(testkit.Entropy(256, 9))
	b64url := base64.RawURLEncoding.EncodeToString([]byte("password=" + testkit.Entropy(30, 4) + " GITHUB_TOKEN=" + testkit.GitHub(5) + " ~~~>>>???"))
	if !strings.ContainsAny(b64url, "-_") {
		t.Fatal("fixture needs base64url characters")
	}
	for name, v := range map[string]string{"jwt": jwt, "base64url": b64url} {
		res, err := eng.RedactEncoded("users:\n- user:\n    token: "+v+"\n", ProfileSecretHeavy, o)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.TrimSuffix(strings.TrimPrefix(res.Text, "users:\n- user:\n    token: "), "\n")
		if m := marker.FindAll(got); len(m) != 1 || marker.Format(m[0].Type, m[0].ID) != got {
			t.Errorf("%s: token field %q, want one marker for the whole value", name, got)
		}
	}
}

// A PEM block in base64 stays base64, holding its marker.
func TestRedactEncodedPEM(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	key := testkit.PrivateKey("RSA", testkit.Entropy(64, 11)+"\n"+testkit.Entropy(64, 12)) + "\n"
	run := base64.StdEncoding.EncodeToString([]byte(key))
	res, err := eng.RedactEncoded("client-key-data: "+run+"\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSuffix(strings.TrimPrefix(res.Text, "client-key-data: "), "\n")
	dec, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("not base64: %q", got)
	}
	if m := marker.FindAll(string(dec)); len(m) != 1 || m[0].Type != marker.PrivateKey {
		t.Errorf("decodes to %q, want the key's marker", dec)
	}
}

// B64Runs decodes within detection's bounds: a run over 64 KiB is left
// alone, so a large blob in a scrubbed file isn't decoded again whole.
func TestB64RunsBound(t *testing.T) {
	small := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("text ", 100)))
	large := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("text ", 20000)))
	if got := B64Runs("a: " + small + "\nb: " + large + "\n"); len(got) != 1 || got[0].Start != 3 || string(got[0].Decoded) != strings.Repeat("text ", 100) {
		t.Errorf("runs: %d", len(got))
	}
}

// A line stream passes complete lines on at once, and still never cuts a
// value in two however the text is split.
func TestLineStream(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	s := eng.NewLineStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
	out, err := s.Write(`{"type":"ADDED","object":{"name":"web-1"}}` + "\n")
	if err != nil || out != `{"type":"ADDED","object":{"name":"web-1"}}`+"\n" {
		t.Fatalf("a complete line was held back: %q %v", out, err)
	}
	token := testkit.GitHub(6)
	line := "log: token " + token + " ready\n"
	for cut := 1; cut < len(line); cut++ {
		eng, _ := newEngine(t, Config{})
		s := eng.NewLineStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
		a, err1 := s.Write(line[:cut])
		b, err2 := s.Write(line[cut:])
		c, err3 := s.Close()
		got := a + b + c
		if err1 != nil || err2 != nil || err3 != nil || strings.Contains(got, token) || !strings.HasSuffix(b+c, "ready\n") {
			t.Fatalf("split at %d: %q", cut, got)
		}
		testkit.AssertNoLeak(t, got, "line stream", token)
	}
}
