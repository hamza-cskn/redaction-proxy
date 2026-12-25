package detect

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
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
		if m := standin.FindAll(eng.store, got); len(m) != 1 || m[0].Start != 0 || m[0].End != len(got) {
			t.Errorf("%s: token field %q, want one marker or stand-in for the whole value", name, got)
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

// B64Runs decodes what detection decodes: a run of any length, but of a long
// one that starts as no text (an image) only the start.
func TestB64RunsBound(t *testing.T) {
	small, large := strings.Repeat("text ", 100), strings.Repeat("text ", 20000)
	image := "\x89PNG\r\n\x1a\n" + large
	got := B64Runs("a: " + encStd(small) + "\nb: " + encStd(large) + "\nc: " + encStd(image) + "\n")
	if len(got) != 2 || got[0].Start != 3 || string(got[0].Decoded) != small || string(got[1].Decoded) != large {
		t.Errorf("runs: %d", len(got))
	}
}

// The user name allowed before a marker in base64 (deploy:<marker>) is
// scanned too: a secret can't pass as the user name.
func TestRegisteredB64UserName(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceSandbox, InSandbox: true}
	r, _ := eng.Redact("token: "+testkit.GitHub(2), ProfileDefault, o)
	mk := strings.TrimPrefix(r.Text, "token: ")
	for _, tc := range []struct {
		decoded string
		exempt  bool
	}{
		{"deploy:" + mk, true},
		{testkit.GitHub(4) + ":" + mk, false},
		{"deploy:" + mk + " " + testkit.GitHub(5), false},
	} {
		run := base64.StdEncoding.EncodeToString([]byte(tc.decoded))
		res, err := eng.Redact("auth: "+run, ProfileDefault, o)
		if err != nil {
			t.Fatal(err)
		}
		if kept := strings.Contains(res.Text, run); kept != tc.exempt {
			t.Errorf("%q: kept %v, want %v (%s)", tc.decoded, kept, tc.exempt, res.Text)
		}
	}
}

// A marker, or base64 of one, is exempt from detection, but what stands
// next to it isn't: a value found around it is redacted without the
// marker, with the type its key gives it. Main dropped such a finding
// whole, and so left a secret next to a plain marker in clear.
func TestMarkerNeighboursRedacted(t *testing.T) {
	sec := testkit.GitHub(301)
	rnd := testkit.Entropy(40, 302)
	pw := "Tr0ub4dor&3xyz"
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	setup := func() (*Engine, string) {
		eng, st := newEngine(t, Config{})
		mk, err := st.Register(sec, marker.Token, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		return eng, mk
	}
	cases := func(mk string) []struct{ text, secret, keep string } {
		return []struct{ text, secret, keep string }{
			{"auth: " + b64(rnd+":"+mk), b64(rnd + ":" + mk), "auth: "},
			{"AUTH=" + b64(rnd+":"+mk), b64(rnd + ":" + mk), "AUTH="},
			{`{"auth":"` + b64(rnd+":"+mk) + `"}`, b64(rnd + ":" + mk), `{"auth":"`},
			{"API_KEY=" + rnd + ":" + b64(mk), rnd, b64(mk)},
			{"API_KEY=" + rnd + ":" + mk, rnd, mk},
			{`{"password":"` + pw + ` ` + b64(mk) + `"}`, pw, b64(mk)},
			{`{"password":"` + pw + ` ` + mk + `"}`, pw, mk},
		}
	}
	for i := range cases("") {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, mk := setup()
			c := cases(mk)[i]
			res, err := eng.Redact(c.text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(res.Text, c.secret) || !strings.Contains(res.Text, c.keep) {
				t.Errorf("%v: %q\n  got %q", p, c.text, res.Text)
			}
		}
	}
	// Under the secret-heavy profile the whole value is the secret, so its
	// tail after the assignment rule's end goes too.
	eng, mk := setup()
	res, _ := eng.Redact("password="+pw+","+b64(mk), ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if strings.Contains(res.Text, "3xyz") || !strings.Contains(res.Text, b64(mk)) {
		t.Errorf("tail of a password next to a marker: %q", res.Text)
	}
	// A key's value with a marker in it: the rest is the secret.
	for i := range 3 {
		eng, mk := setup()
		v := []string{b64(rnd + ":" + mk), rnd + " " + b64(mk), rnd + " " + mk}[i]
		res, _ := eng.RedactField("auth", v, ProfileDefault, store.Origin{Source: store.SourceFile})
		if strings.Contains(res.Text, rnd) || strings.Contains(res.Text, b64(rnd+":"+mk)) {
			t.Errorf("RedactField(auth, %q) = %q", v, res.Text)
		}
	}
	// A plain marker as a key's whole value stays, as does base64 of one.
	for i := range 3 {
		eng, mk := setup()
		v := []string{mk, b64(mk), b64("deploy:" + mk)}[i]
		if res, _ := eng.RedactField("auth", v, ProfileDefault, store.Origin{Source: store.SourceFile}); res.Text != v {
			t.Errorf("RedactField(auth, %q) = %q", v, res.Text)
		}
	}
}

// A part next to a marker is registered and then matched everywhere, so
// one that doesn't look like a secret alone isn't taken: a word, a URL's
// rest.
func TestMarkerNeighboursNotPoison(t *testing.T) {
	eng, st := newEngine(t, Config{})
	mk, err := st.Register(testkit.GitHub(303), marker.Token, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"AUTH_HEADER=Bearer " + mk, "SESSION_URL=redis://:" + mk + "@cache:6379/0", "API_TOKEN=Bearer " + mk} {
		if _, err := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile}); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"Authorization: Bearer abc", "redis://cache:6379/0", "@cache:6379/0"} {
		if hits := eng.KnownHits(s); len(hits) > 0 {
			t.Errorf("%q is a known value now", s)
		}
	}
}

// base64(user:<marker>) stays as it is only for a plain user name (deploy,
// _json_key, x-access-token): a user part that could be a secret, or is
// random, makes the run a value like any other, redacted whole as on main.
func TestRegisteredB64UserPart(t *testing.T) {
	sec := testkit.GitHub(321)
	for _, user := range []string{"hunter2xyz", testkit.Entropy(15, 322), "changeme1", "1234", "s3cr3t", "aaaabbbbccccddddeeee", "deploy", "x-access-token"} {
		plain := user == "deploy" || user == "x-access-token"
		for _, pre := range []string{"Authorization: Basic ", "curl -H 'Authorization: Basic ", "AUTH=", "auth: ", "_auth=",
			`{"auths":{"registry.example.com":{"auth":"`, `{"password":"`, "password: ", "DB_PASSWORD="} {
			for _, p := range []Profile{ProfileSecretHeavy, ProfileDefault} {
				eng, st := newEngine(t, Config{})
				mk, err := st.Register(sec, marker.Token, store.Origin{})
				if err != nil {
					t.Fatal(err)
				}
				b := base64.StdEncoding.EncodeToString([]byte(user + ":" + mk))
				text := pre + b
				if strings.HasPrefix(pre, "{") {
					text += `"}`
					if strings.Contains(pre, "auths") {
						text += "}}"
					}
				}
				res, err := eng.Redact(text, p, store.Origin{})
				if err != nil {
					t.Fatal(err)
				}
				if clear := strings.Contains(res.Text, b); clear != plain {
					t.Errorf("%v %q user %q: left as it is = %v: %q", p, pre, user, clear, res.Text)
				}
			}
		}
	}
}

// Base64 wrapped over several lines (a Secret manifest's folded or literal
// block, a plain value continued on indented lines, the output of base64
// with its line breaks) is one value: decoded as one, and redacted from
// its first line to its last. Only the first line once got a marker.
func TestWrappedBase64IsOneValue(t *testing.T) {
	key := testkit.PrivateKey("RSA", testkit.Entropy(64, 51)+"\n"+testkit.Entropy(64, 52)+"\n"+testkit.Entropy(64, 53)+"\n"+testkit.Entropy(40, 54)) + "\n"
	enc := b64(key)
	wrap := func(indent string, n int) string {
		var lines []string
		for s := enc; len(s) > 0; s = s[min(n, len(s)):] {
			lines = append(lines, indent+s[:min(n, len(s))])
		}
		return strings.Join(lines, "\n")
	}
	head := "apiVersion: v1\nkind: Secret\ndata:\n"
	for name, tc := range map[string]struct{ text, keep string }{
		"folded block":   {head + "  tls.key: >-\n" + wrap("    ", 60) + "\n  other: x\n", head + "  tls.key: >-\n    __redacted_"},
		"literal block":  {head + "  tls.key: |\n" + wrap("    ", 60) + "\n  other: x\n", head + "  tls.key: |\n    __redacted_"},
		"plain, wrapped": {head + "  tls.key: " + strings.TrimLeft(wrap("    ", 60), " ") + "\n  other: x\n", head + "  tls.key: __redacted_"},
		"CRLF":           {strings.ReplaceAll(head+"  tls.key: |\n"+wrap("    ", 60)+"\n  other: x\n", "\n", "\r\n"), "  tls.key: |\r\n    __redacted_"},
		"base64 output":  {"$ base64 key.pem\n" + wrap("", 76) + "\n  other: x\n", "$ base64 key.pem\n__redacted_"},
		"here-document":  {"base64 -d <<EOF\n" + wrap("", 76) + "\nEOF\n  other: x\n", "base64 -d <<EOF\n__redacted_"},
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, _ := newEngine(t, Config{})
			res, err := eng.Redact(tc.text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			leak := ""
			for i := 0; i+20 <= len(enc); i += 20 {
				if strings.Contains(res.Text, enc[i:i+20]) {
					leak = enc[i : i+20]
				}
			}
			if leak != "" || !strings.Contains(res.Text, tc.keep) || !strings.Contains(res.Text, "  other: x") || testkit.Markers(res.Text) != 1 {
				t.Errorf("%s, %s: %q left, or the text around it gone:\n%s", name, p, leak, res.Text)
			}
		}
	}
	// Lines of words are no wrapped value, and nothing in them is hidden.
	eng, _ := newEngine(t, Config{})
	text := "func veryLongFunctionNameForTheHandler\n    return\n    done\n"
	if res, _ := eng.Redact(text, ProfileDefault, store.Origin{}); res.Text != text {
		t.Errorf("got %q", res.Text)
	}
}

// Base64 folded over lines is judged as the value it is joined, with lines
// of any width: one marker for it whole, of the type the value on one line
// gets. Lines under 20 characters, DER under an indented block, base64 in
// base64, and under the secret-heavy profile base64 data at all, once left
// every line in clear.
func TestFoldedBase64Whole(t *testing.T) {
	_, pkcs8, _, _ := derFixtures(t)
	key := testkit.PrivateKey("RSA", testkit.Entropy(64, 61)+"\n"+testkit.Entropy(64, 62)+"\n"+testkit.Entropy(40, 63)) + "\n"
	fold := func(s string, n int, nl string) string {
		var lines []string
		for ; len(s) > 0; s = s[min(n, len(s)):] {
			lines = append(lines, "    "+s[:min(n, len(s))])
		}
		return strings.Join(lines, nl)
	}
	for _, tc := range []struct {
		name, enc string
		width     int
		nl        string
		profiles  []Profile
	}{
		{"PEM, short lines", b64(key), 16, "\n", []Profile{ProfileDefault, ProfileSecretHeavy}},
		{"PEM, short lines, CRLF", b64(key), 12, "\r\n", []Profile{ProfileDefault, ProfileSecretHeavy}},
		{"base64 in base64, short lines", b64(b64(key)), 16, "\n", []Profile{ProfileDefault, ProfileSecretHeavy}},
		{"DER, indented block", base64.StdEncoding.EncodeToString(pkcs8), 24, "\n", []Profile{ProfileDefault, ProfileSecretHeavy}},
		{"random data", b64(testkit.Entropy(48, 64)), 60, "\n", []Profile{ProfileSecretHeavy}},
	} {
		for _, p := range tc.profiles {
			eng, st := newEngine(t, Config{})
			one, _ := eng.Redact("data:\n  tls.key: "+tc.enc+"\n  other: x\n", p, store.Origin{Source: store.SourceFile})
			ones := standin.FindAll(st, one.Text)
			eng, st = newEngine(t, Config{})
			text := "data:\n  tls.key: |" + tc.nl + fold(tc.enc, tc.width, tc.nl) + tc.nl + "  other: x" + tc.nl
			res, err := eng.Redact(text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			leak := ""
			for i := 0; i+12 <= len(tc.enc); i += 6 {
				if strings.Contains(strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(res.Text), tc.enc[i:i+12]) {
					leak = tc.enc[i : i+12]
				}
			}
			ms := standin.FindAll(st, res.Text)
			if leak != "" || len(ms) != 1 || !strings.Contains(res.Text, "  other: x") || len(ones) != 1 || ms[0].Type != ones[0].Type {
				t.Errorf("%s, %s: %q left, or not one marker of the type on one line (%s):\n%s", tc.name, p, leak, one.Text, res.Text)
			}
		}
	}
}

// Folded runs near maxFoldedLen and base64 nested deep are judged within
// bounds: time, allocation, and heap that the store keeps. A value over
// maxStoredLen is cut, not stored.
func TestFoldedBase64Bounded(t *testing.T) {
	nested := testkit.PrivateKey("RSA", testkit.Entropy(64, 72))
	for range 8 {
		nested = b64(nested)
	}
	var blocks strings.Builder
	for k := range 8 {
		enc := b64(testkit.Entropy(12200, uint64(80+k))) // 16 268 characters joined
		blocks.WriteString("blob" + fmt.Sprint(k) + ": |\n")
		for i := 0; i < len(enc); i += 76 {
			blocks.WriteString("  " + enc[i:min(i+76, len(enc))] + "\n")
		}
	}
	var deep strings.Builder
	deep.WriteString("data: |\n")
	for i := 0; i < len(nested); i += 16 {
		deep.WriteString("  " + nested[i:min(i+16, len(nested))] + "\n")
	}
	for _, text := range []string{blocks.String(), deep.String()} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, _ := newEngine(t, Config{})
			var m0, m1 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m0)
			start := testkit.Spent()
			if _, err := eng.Redact(text, p, store.Origin{Source: store.SourceFile}); err != nil {
				t.Fatal(err)
			}
			took := testkit.Spent() - start
			runtime.GC()
			runtime.ReadMemStats(&m1)
			if a, h := m1.TotalAlloc-m0.TotalAlloc, int64(m1.HeapAlloc)-int64(m0.HeapAlloc); a > 256<<20 || h > 128<<20 || took > 5*time.Second {
				t.Errorf("%s, %d bytes: %d MiB allocated, %d MiB kept, %v", p, len(text), a>>20, h>>20, took)
			}
			runtime.KeepAlive(eng)
		}
	}
	// By any route: a value over maxStoredLen is cut and no entry of the
	// store. It is known by its pieces (large.go).
	eng, st := newEngine(t, Config{})
	big := testkit.Entropy(17000, 79)
	for _, r := range []func() (Result, error){
		func() (Result, error) { return eng.RedactAs(big, marker.Token, "test", store.Origin{}) },
		func() (Result, error) { return eng.Redact("password="+big+"\n", ProfileSecretHeavy, store.Origin{}) },
	} {
		res, err := r()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.Text, cutText) || strings.Contains(res.Text, big[:20]) || len(marker.FindAll(res.Text)) != 0 {
			t.Errorf("not cut: %.80q", res.Text)
		}
	}
	if hits := eng.KnownHits(big); len(st.Entries()) > 0 || len(hits) != 1 || hits[0].End != len(big) {
		t.Errorf("%d entries, known: %+v", len(st.Entries()), hits)
	}
}

// Text that was cut is no value: redacted again, under a secret's key or
// as one, it stays as it is, and the store learns nothing.
func TestCutTextNotRedactedAgain(t *testing.T) {
	eng, st := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceFile}
	res, err := eng.Redact("password="+testkit.Entropy(17000, 96)+"\n", ProfileSecretHeavy, o)
	cut := CutPattern.FindString(res.Text)
	if err != nil || cut == "" || res.Text != "password="+cut+"\n" {
		t.Fatalf("%.80q %v", res.Text, err)
	}
	v := st.Version()
	for _, cut := range []string{cut, cutText} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			for _, text := range []string{"password=" + cut + "\n", "password: " + cut + "\n", `{"password":"` + cut + `"}`,
				"Authorization: Bearer " + cut, "token=" + cut + "\n", `{"auths":{"r.example":{"auth":"` + cut + `"}}}`} {
				if again, err := eng.Redact(text, p, o); err != nil || again.Text != text {
					t.Errorf("%s: %q redacted again: %q", p, text, again.Text)
				}
			}
			if again, err := eng.RedactField("password", cut, p, o); err != nil || again.Text != cut {
				t.Errorf("%s: RedactField: %q", p, again.Text)
			}
		}
		if res, err := eng.RedactAs(cut, marker.Token, "cookie", o); err != nil || res.Text != cut {
			t.Errorf("taken whole (a cookie, a Secret's data): %q %v", res.Text, err)
		}
	}
	// Nor cut short.
	short := []string{"_redacted_cut__", "x__redacted_cut"}
	for n := 1; n < len(cut); n++ {
		short = append(short, cut[:n])
	}
	for _, s := range short {
		for _, f := range []func() (Result, error){
			func() (Result, error) { return eng.Redact("password: "+s+"\n", ProfileSecretHeavy, o) },
			func() (Result, error) { return eng.Redact("password: "+s+"\n", ProfileDefault, o) },
			func() (Result, error) { return eng.RedactField("password", s, ProfileDefault, o) },
		} {
			if res, err := f(); err != nil || testkit.Markers(res.Text) != 0 {
				t.Errorf("%q: %q %v", s, res.Text, err)
			}
		}
	}
	if st.Version() != v || len(eng.KnownHits(cut)) > 0 {
		t.Errorf("the store learned the cut text")
	}
}

// A cut says which text it stands for: the same one wherever the value
// stands like that, another one for another value or for the same with other
// escapes in a JSON document, and nothing of the value itself.
func TestCutNamesItsValue(t *testing.T) {
	eng, st := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceFile}
	a, b := testkit.Entropy(9000, 971), testkit.Entropy(9000, 972)
	res, err := eng.Redact("password="+a+"\npassword="+b+"\npassword="+a+"\n", ProfileSecretHeavy, o)
	cuts := CutPattern.FindAllString(res.Text, -1)
	if err != nil || len(cuts) != 3 || cuts[0] != cuts[2] || cuts[0] == cuts[1] {
		t.Fatalf("%.300q %v", res.Text, err)
	}
	if doc, err := eng.Redact(`{"password":"`+a+`"}`, ProfileDefault, o); err != nil || doc.Text != `{"password":"`+cuts[0]+`"}` {
		t.Errorf("in JSON: %.300q %v", doc.Text, err)
	}
	doc, err := eng.Redact(`{"password":"`+a+`\n","b":{"password":"`+a+`\u000a"},"c":{"password":"`+a+`\n"}}`, ProfileDefault, o)
	if in := CutPattern.FindAllString(doc.Text, -1); err != nil || len(in) != 3 || in[0] == in[1] || in[0] != in[2] {
		t.Errorf("with other escapes: %.300q %v", doc.Text, err)
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256([]byte(a))); strings.HasPrefix(sum, strings.TrimSuffix(strings.TrimPrefix(cuts[0], cutText), "__")) {
		t.Error("the ID is the value's plain hash: who guesses the value can tell")
	}
	if len(st.Entries()) > 0 {
		t.Errorf("a cut value was stored: %d entries", len(st.Entries()))
	}
}

// A value goes back into a JSON document with the escapes of the string it
// is put in, also where that string holds a document in turn.
func TestInJSON(t *testing.T) {
	quote := func(s string) string {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	value := "a\"b\\c\n\td"
	inner := `{"k": "§", "n": [1]}`
	for name, text := range map[string]string{
		"a string":                       `{"a": 1, "k": "§"}`,
		"a key":                          `{"§": 1}`,
		"a line of a document":           `  "k": "say \"§\" to \\§\\", "n": 1`,
		"behind a quote and a backslash": `["\\\"§"]`,
		"a document in a string":         `{"a": ` + quote(inner) + `, "k": "§"}`,
		"one in one in one":              `{"a": ` + quote(`[`+quote(inner)+`, "§"]`) + `}`,
		"no document in a string":        `{"a": "{§"}`,
	} {
		got, last := "", 0
		for i := strings.Index(text, "§"); i >= 0; {
			got += text[last:i] + InJSON(text, i, value)
			last = i + len("§")
			j := strings.Index(text[last:], "§")
			if j < 0 {
				break
			}
			i = last + j
		}
		got += text[last:]
		// What each string says, down to the innermost, is what it said with
		// the value in the place of the sign.
		var says func(text, sign string) []string
		says = func(text, sign string) []string {
			var out []string
			for _, m := range jsonStrings(text) {
				lit := text[m[0]:m[1]]
				var s string
				if err := json.Unmarshal([]byte(lit), &s); err != nil {
					t.Fatalf("%s: %v in %q", name, err, text)
				}
				if JSONDocument(s) {
					out = append(out, says(s, sign)...)
					continue
				}
				out = append(out, strings.ReplaceAll(s, sign, value))
			}
			return out
		}
		if is, want := says(got, "§"), says(text, "§"); !reflect.DeepEqual(is, want) {
			t.Errorf("%s: %q\n says %q\n want %q", name, got, is, want)
		}
	}
	if got := InJSON(`k: §, "b": 1`, 3, value); got != value {
		t.Errorf("in no string: %q", got)
	}
	if got := InJSON(`  "k": "§,`, 8, value); got != `a\"b\\c\n\td` {
		t.Errorf("in a string without an end: %q", got)
	}
	if got := InJSON(`{"k": "§"}`, 7, "plain/value é"); got != "plain/value é" {
		t.Errorf("a value without need of escapes: %q", got)
	}
}

// Columns of hashes, ids, words or bases, and base64 of binary (a public
// key block, an attachment), are no value under maxFoldedLen joined: they
// stay as they are. Past it they are cut whole, as any folded run is: no
// guessing at what a large run holds.
func TestFoldedColumns(t *testing.T) {
	col := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i) + "\n")
		}
		return b.String()
	}
	wrap := func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); i += 64 {
			b.WriteString(s[i:min(i+64, len(s))] + "\n")
		}
		return b.String()
	}
	bin := func(n int, seed uint64) string {
		b := []byte(testkit.Entropy(n, seed))
		for i := range b {
			b[i] ^= byte(i * 7)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	letters := func(i, n int) string {
		w := make([]byte, n)
		for k := range w {
			w[k] = byte('a' + (i*7+k*13+i/26)%26)
		}
		return string(w)
	}
	inputs := func(scale int) map[string]string {
		return map[string]string{
			"sha1 lines": col(150*scale, func(i int) string { return fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprint(i)))) }),
			"words":      col(1000*scale, func(i int) string { return letters(i, 5) }),
			"ids":        col(750*scale, func(i int) string { return fmt.Sprintf("%08d", 10000000+i*7919%89999999) }),
			"zip codes":  col(1000*scale, func(i int) string { return fmt.Sprintf("%05d", 10000+i*37%89999) }),
			"DNA": col(100*scale, func(i int) string {
				return "G" + strings.Map(func(r rune) rune { return rune("ACGT"[int(r)%4]) }, testkit.Entropy(59, uint64(i)))
			}),
			"PGP key body": "Version: x\n\n" + wrap(bin(3750*scale, 97)) + "=abcd\n",
			"attachment":   "Content-Transfer-Encoding: base64\n\n" + wrap(bin(4500*scale, 98)) + "\n--boundary--\n",
		}
	}
	for name, text := range inputs(2) { // 10 to 12 KiB joined
		eng, _ := newEngine(t, Config{})
		if res, err := eng.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil || res.Text != text {
			t.Errorf("%s changed: %d cuts, %d markers (%v)", name, strings.Count(res.Text, cutText), testkit.Markers(res.Text), err)
		}
	}
	for name, text := range inputs(4) { // 20 to 24 KiB joined
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(res.Text, cutText); n != 1 || len(res.Text) > len(text)/10 {
			t.Errorf("%s: %d cuts, %d of %d bytes left", name, n, len(res.Text), len(text))
		}
	}
}

// A folded run is one value from its first line to its last: one marker,
// or one cut when it is past maxFoldedLen or the scan's budget. A run
// past the bound was once read line by line, every line in clear, and one
// judged without its last line left that line.
func TestFoldedRunWholeOrCut(t *testing.T) {
	for _, n := range []int{16356, 16416, 16676, 53460} {
		var env strings.Builder
		for k := 0; env.Len() < n*3/4-60; k++ {
			env.WriteString("TOKEN_" + fmt.Sprint(k) + "=" + testkit.GitHub(uint64(1000*n+k)) + "\n")
		}
		env.WriteString(strings.Repeat("#", n*3/4-env.Len()))
		enc := b64(env.String())
		var lines []string
		for i := 0; i < len(enc); i += 76 {
			lines = append(lines, enc[i:min(i+76, len(enc))])
		}
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, _ := newEngine(t, Config{})
			res, err := eng.Redact("$ base64 -w76 .env\n"+strings.Join(lines, "\n")+"\n$ done\n", p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			left := 0
			for _, l := range lines {
				if strings.Contains(res.Text, l) {
					left++
				}
			}
			if left > 0 || !strings.HasPrefix(res.Text, "$ base64 -w76 .env\n") || !strings.HasSuffix(res.Text, "\n$ done\n") {
				t.Errorf("%d joined, %s: %d of %d lines left: %.300q", len(enc), p, left, len(lines), res.Text)
			}
		}
	}
}

// A folded run past maxFoldedLen is cut whole in every profile, whatever
// its head decodes to, and across wrappedB64's 64 KiB chunks: no chunk
// boundary leaves a tail in clear.
func TestFoldedLargeRunCutWhole(t *testing.T) {
	var env strings.Builder
	for k := 0; env.Len() < 70000; k++ {
		env.WriteString("TOKEN_" + fmt.Sprint(k) + "=" + testkit.GitHub(uint64(5000+k)) + "\n")
	}
	for name, raw := range map[string]string{
		"env":                    env.String(),
		"env after random bytes": string(func() []byte { b := []byte(testkit.Entropy(800, 7)); b[0], b[9] = 0xff, 0xfe; return b }()) + env.String(),
		"env after NULs":         strings.Repeat("\x00", 900) + env.String(),
	} {
		enc := base64.StdEncoding.EncodeToString([]byte(raw))
		var lines []string
		for i := 0; i < len(enc); i += 70 {
			lines = append(lines, enc[i:min(i+70, len(enc))])
		}
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, _ := newEngine(t, Config{})
			res, err := eng.Redact("$ base64 -w70 .env\n"+strings.Join(lines, "\n")+"\n$ done\n", p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			left := 0
			for _, l := range lines {
				if strings.Contains(res.Text, l) {
					left++
				}
			}
			if left > 0 || !strings.HasSuffix(res.Text, "\n$ done\n") {
				t.Errorf("%s, %s: %d of %d lines left", name, p, left, len(lines))
			}
		}
	}
}

// Folded runs judged and found nothing in (binary) are charged to the
// scan's decode budget once, and a value past the budget is cut, never let
// by: the notes after them are redacted. Charged twice, the runs used the
// budget up and the notes went in clear.
func TestFoldedBudgetNotStarved(t *testing.T) {
	var b strings.Builder
	for k := range 100 {
		enc := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(12000, uint64(200+k))))
		bin := base64.StdEncoding.EncodeToString(append([]byte{0, 1, 2, 0xff}, enc[:8996]...))
		b.WriteString("blob:\n")
		for i := 0; i < len(bin); i += 76 {
			b.WriteString(bin[i:min(i+76, len(bin))] + "\n")
		}
		if k == 39 || k == 99 {
			for i := range 3 {
				b.WriteString("note " + b64("first "+testkit.GitHub(uint64(300+k+i))) + " end\n")
			}
		}
	}
	eng, _ := newEngine(t, Config{})
	res, err := eng.Redact(b.String(), ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []int{39, 99} {
		for i := range 3 {
			if note := b64("first " + testkit.GitHub(uint64(300+k+i))); strings.Contains(res.Text, note) {
				t.Errorf("note %d after block %d left in clear", i, k)
			}
		}
	}
}

// A first line under 20 characters after what opens a value ("- ",
// <cert>, key: ") starts the run; a run that a quote or a tag closes ends
// with that line. Those lines were left in clear.
func TestFoldedShortFirstLine(t *testing.T) {
	key := testkit.PrivateKey("RSA", testkit.Entropy(64, 91)+"\n"+testkit.Entropy(64, 92)+"\n"+testkit.Entropy(40, 93)) + "\n"
	enc := b64(key)
	var lines []string
	for i := 0; i < len(enc); i += 16 {
		lines = append(lines, enc[i:min(i+16, len(enc))])
	}
	for name, text := range map[string]string{
		"list item": "keys:\n- " + strings.Join(lines, "\n  ") + "\nother: x\n",
		"element":   "<cert>" + strings.Join(lines, "\n") + "</cert>\nother: x\n",
		"quoted":    "key: \"" + strings.Join(lines, "\n  ") + "\"\nother: x\n",
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, _ := newEngine(t, Config{})
			res, err := eng.Redact(text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range lines {
				if strings.Contains(res.Text, l) {
					t.Errorf("%s, %s: %q left: %q", name, p, l, res.Text)
					break
				}
			}
			if !strings.Contains(res.Text, "other: x") {
				t.Errorf("%s, %s: %q", name, p, res.Text)
			}
		}
	}
}

// A base64 value that holds text (a kubeconfig in an API's answer) stays
// base64: what decodes it reads the text with the secret as a marker, and
// redacting the result again changes nothing.
func TestRedactEncodedText(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceResponse}
	token, pw := testkit.Entropy(48, 21), testkit.Entropy(30, 22)
	env := base64.StdEncoding.EncodeToString([]byte("DB_NAME=shop\nDB_PASSWORD=" + pw + "\n"))
	kubeconfig := "apiVersion: v1\nkind: Config\nclusters:\n- name: aks\n  cluster:\n    server: https://aks-1a2b.hcp.westeurope.azmk8s.io:443\n" +
		"users:\n- name: clusterUser\n  user:\n    token: " + token + "\nenv: " + env + "\n"
	run := base64.StdEncoding.EncodeToString([]byte(kubeconfig))
	body := `{"kubeconfigs":[{"name":"clusterUser","value":"` + run + `"}]}`
	res, err := eng.RedactEncoded(body, ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSuffix(strings.TrimPrefix(res.Text, `{"kubeconfigs":[{"name":"clusterUser","value":"`), `"}]}`)
	dec, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("the value is not base64: %q", res.Text)
	}
	if !strings.Contains(string(dec), "server: https://aks-1a2b.hcp.westeurope.azmk8s.io:443\n") || testkit.Markers(string(dec)) != 1 {
		t.Errorf("decoded value, want the kubeconfig with its token as a marker:\n%s", dec)
	}
	// Base64 inside the text is kept the same way.
	i := strings.Index(string(dec), "env: ")
	if i < 0 {
		t.Fatalf("no env line:\n%s", dec)
	}
	inner, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(dec)[i+5:]))
	if err != nil || !strings.HasPrefix(string(inner), "DB_NAME=shop\nDB_PASSWORD=__redacted_") {
		t.Errorf("inner value %q (%v), want the env file with its password as a marker", inner, err)
	}
	testkit.AssertNoLeak(t, res.Text+string(dec)+string(inner), "answer", token, pw)
	// The same answer once more, its values known by now, reads the same.
	if second, err := eng.RedactEncoded(body, ProfileDefault, o); err != nil || second.Text != res.Text {
		t.Errorf("the same answer again: %q", second.Text)
	}
	again, err := eng.RedactEncoded(res.Text, ProfileDefault, o)
	if err != nil || again.Text != res.Text {
		t.Errorf("redacted again: %q", again.Text)
	}
	if plain, err := eng.Redact(res.Text, ProfileDefault, o); err != nil || plain.Text != res.Text {
		t.Errorf("redacted again by Redact: %q", plain.Text)
	}
}

// The credentials that every example has stay in base64 as they do in curl -u
// (sqlpage/SQLPage: its server compares them with a hash). So does a user's name without a
// password, if no token can be one (rubygems/gemstash: api_key).
func TestDefaultBasicCredentials(t *testing.T) {
	places := [][2]string{
		{"a.rs", `let r = req.append_header(("Authorization", "Basic %s"));`}, {"a.http", "Authorization: Basic %s\n"},
		{"a.sh", "curl -H 'Authorization: Basic %s' localhost\n"},
	}
	pass := testkit.Entropy(14, 31)
	for _, c := range []struct {
		cred   string
		hidden bool
	}{
		{"user:password", false}, {"test:test", false}, {"admin:admin", false}, {"api_key:", false}, {"TOKEN:", false},
		{pass + ":", true}, {testkit.GitHub(3) + ":", true}, {testkit.Entropy(20, 9911) + ":", true},
		{"user:" + pass, true}, {pass + ":" + pass, true}, {pass + ":password", true}, {"admin:$" + pass, true},
		{"admin:sunshine7", true}, {"jane:sunshine", true}, {testkit.GitHub(3) + ":x-oauth-basic", true}, {"user:<" + pass, true},
	} {
		v := base64.StdEncoding.EncodeToString([]byte(c.cred))
		for _, pl := range places {
			text := strings.Replace(pl[1], "%s", v, 1)
			if got := redactNamed(t, pl[0], text); strings.Contains(got, v) == c.hidden {
				t.Errorf("%q, %q became %q", c.cred, text, got)
			}
		}
	}
}

// A Basic credential in base64 in an answer (docker's auth, npm's _auth)
// is one marker for the real value whole: not encoded again around its
// password's marker, and not a marker of that.
func TestRedactEncodedBasicWhole(t *testing.T) {
	eng, st := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceResponse}
	// echo deploy:… | base64 holds a line break too.
	for _, run := range []string{b64("deploy:" + testkit.GitHub(41)), b64("deploy:" + testkit.GitHub(42) + "\n")} {
		for _, body := range []string{`{"auths":{"registry.example":{"auth":"` + run + `"}}}`, "_auth=" + run + "\n", "Authorization: Basic " + run} {
			res, err := eng.RedactEncoded(body, ProfileDefault, o)
			if err != nil {
				t.Fatal(err)
			}
			ms := marker.FindAll(res.Text)
			if len(ms) != 1 {
				t.Fatalf("%q: want one marker", res.Text)
			}
			if en, _ := st.Lookup(ms[0].ID); en.Value != run {
				t.Errorf("%q: the marker holds %q, want the credential whole", res.Text, en.Value)
			}
			if again, _ := eng.RedactEncoded(res.Text, ProfileDefault, o); again.Text != res.Text {
				t.Errorf("redacted again: %q", again.Text)
			}
		}
	}
}

// A URL in base64 is no Basic credential: it is redacted inside and stays
// base64, its password a marker, as before.
func TestRedactEncodedURLNotBasic(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	pw := testkit.Entropy(24, 43)
	res, err := eng.RedactEncoded("DATABASE_URL: "+b64("postgres://app:"+pw+"@db.example:5432/shop")+"\n", ProfileDefault, store.Origin{Source: store.SourceResponse})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(res.Text, "DATABASE_URL: ")))
	if err != nil || !strings.HasPrefix(string(dec), "postgres://app:__redacted_") || !strings.HasSuffix(string(dec), "@db.example:5432/shop") {
		t.Errorf("want the URL in base64 with its password a marker: %q (%q)", res.Text, dec)
	}
}

// What can't be redacted as text stays one marker: base64 of anything but
// text, a run that is a known value itself, and a value wrapped over lines,
// which is one value only when its lines are joined.
func TestRedactEncodedKeepsWhole(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceResponse}
	secret := testkit.GitHub(31)
	if _, err := eng.Redact("token: "+secret, ProfileDefault, o); err != nil {
		t.Fatal(err)
	}
	binary := base64.StdEncoding.EncodeToString([]byte("\x00\x01\x02\xff\xfe\x00\x00\x9c" + secret + "\x00\xff\x00\xfe\x00"))
	known := base64.StdEncoding.EncodeToString([]byte("user=app password=" + testkit.Entropy(30, 32)))
	if _, err := eng.RedactAs(known, marker.Token, "test", o); err != nil {
		t.Fatal(err)
	}
	key := testkit.PrivateKey("RSA", testkit.Entropy(64, 33)+"\n"+testkit.Entropy(64, 34)+"\n"+testkit.Entropy(64, 35)) + "\n"
	enc := base64.StdEncoding.EncodeToString([]byte("note: a key follows, with a token before it: " + testkit.GitHub(36) + "\n" + key))
	var wrapped strings.Builder
	for i := 0; i < len(enc); i += 64 {
		wrapped.WriteString("    " + enc[i:min(i+64, len(enc))] + "\n")
	}
	for name, v := range map[string]string{"binary": binary, "known": known, "wrapped": "|\n" + wrapped.String()} {
		res, err := eng.RedactEncoded("blob: "+v+"\n", ProfileDefault, o)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(res.Text, "blob: "), "|\n"))
		if m := marker.FindAll(got); len(m) != 1 || m[0].Start != 0 || m[0].End != len(got) {
			t.Errorf("%s: %q, want one marker for the whole value", name, got)
		}
	}
}

// A folded run is one value: when any of its lines holds one (a line of
// an .env base64'd behind a binary header, which the joined run doesn't
// decode as text), the whole run is one marker, or one cut past the
// store, never markers per line with lines in clear between them.
func TestFoldedRunOneValueBehindBinary(t *testing.T) {
	hdr := make([]byte, 512)
	copy(hdr, ".env")
	copy(hdr[100:], "0000644\x000001750\x00")
	copy(hdr[257:], "ustar\x0000")
	for _, size := range []int{2500, 6000} {
		var env strings.Builder
		for k := 0; env.Len() < size; k++ {
			env.WriteString("TOKEN_" + fmt.Sprint(k) + "=" + testkit.GitHub(uint64(5000+k)) + "\n")
		}
		for name, head := range map[string]string{"tar header": string(hdr), "random bytes": testkit.Entropy(100, 7) + "\xff\xfe"} {
			enc := base64.StdEncoding.EncodeToString([]byte(head + env.String()))
			var lines []string
			for i := 0; i < len(enc); i += 76 {
				lines = append(lines, enc[i:min(i+76, len(enc))])
			}
			for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
				eng, _ := newEngine(t, Config{})
				res, err := eng.Redact("$ base64 x\n"+strings.Join(lines, "\n")+"\n$ done\n", p, store.Origin{Source: store.SourceFile})
				if err != nil {
					t.Fatal(err)
				}
				mid, ok := strings.CutPrefix(res.Text, "$ base64 x\n")
				mid, ok2 := strings.CutSuffix(mid, "\n$ done\n")
				if !ok || !ok2 || mid != CutPattern.FindString(mid) && (testkit.Markers(mid) != 1 || !marker.Pattern.MatchString(mid) || len(marker.Pattern.FindString(mid)) != len(mid)) {
					t.Errorf("%d, %s, %s: not one value: %.300q", size, name, p, res.Text)
				}
			}
		}
	}
}

// A block is cut or marked whole, whatever its length, padding or last
// line: unpadded runs of any size, and a long run with a short line and a
// word after it.
func TestFoldedAnyLength(t *testing.T) {
	var env strings.Builder
	for k := 0; env.Len() < 60000; k++ {
		env.WriteString("TOKEN_" + fmt.Sprint(k) + "=" + testkit.GitHub(uint64(7000+k)) + "\n")
	}
	enc := base64.RawStdEncoding.EncodeToString([]byte(env.String()))
	fold := func(b string) []string {
		var lines []string
		for i := 0; i < len(b); i += 76 {
			lines = append(lines, b[i:min(i+76, len(b))])
		}
		return lines
	}
	cases := map[string][]string{}
	for _, n := range []int{8002, 8003, 18667, 66667, 66670} {
		cases[fmt.Sprint(n)] = fold(enc[:n])
	}
	cases["863 lines, 32 more, DONE"] = append(fold(enc[:863*76+32]), "DONE")
	for name, lines := range cases {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, _ := newEngine(t, Config{})
			res, err := eng.Redact("$ base64 .env\n"+strings.Join(lines, "\n")+"\n$ done\n", p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			left := 0
			for _, l := range lines[:len(lines)-1] {
				if strings.Contains(res.Text, l) {
					left++
				}
			}
			if left > 0 || !strings.HasSuffix(res.Text, "\n$ done\n") {
				t.Errorf("%s, %s: %d lines left: %q", name, p, left, res.Text[max(0, len(res.Text)-200):])
			}
		}
	}
}

// No slice of the cut text or of the marker prefix is stored: a marker
// for it would stand for a part of what no marker resolves.
func TestMarkerPrefixSlicesNotStored(t *testing.T) {
	o := store.Origin{Source: store.SourceFile}
	for _, s := range []string{"__redacted_cu", "edacted_cut__", "dacted_cut", "_redacted_", "__redacted_", "redacted_", "x__redacted_y"} {
		eng, st := newEngine(t, Config{})
		v := st.Version()
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			for _, f := range []func() (Result, error){
				func() (Result, error) { return eng.Redact("password: "+s+"\n", p, o) },
				func() (Result, error) { return eng.RedactField("password", s, p, o) },
				func() (Result, error) { return eng.RedactAs(s, marker.Token, "cookie", o) },
			} {
				if res, err := f(); err != nil || testkit.Markers(res.Text) != 0 {
					t.Errorf("%q, %s: %q %v", s, p, res.Text, err)
				}
			}
		}
		if st.Version() != v {
			t.Errorf("%q stored", s)
		}
	}
}

// A block is judged at every start its base64 may have: after up to two
// word lines above it, or one to three characters into it.
func TestFoldedAlignments(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("note for the team: the deploy token is " + testkit.GitHub(4400) + ", keep it safe\n"))
	var lines []string
	for i := 0; i < len(enc); i += 64 {
		lines = append(lines, enc[i:min(i+64, len(enc))])
	}
	body := strings.Join(lines, "\n")
	for name, text := range map[string]string{
		"two word lines above": "cat <<EOF\nREADME\nnotes\n" + body + "\nEOF\n",
		"one character in":     "x" + body + "\n",
		"two characters in":    "xy" + body + "\n",
		"three characters in":  "xyz" + body + "\n",
	} {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines[1:] {
			if strings.Contains(res.Text, l) {
				t.Errorf("%s: %q", name, res.Text)
				break
			}
		}
	}
}
