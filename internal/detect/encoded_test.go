package detect

import (
	"encoding/base64"
	"strings"
	"testing"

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

// B64Runs decodes within detection's bounds: a run over 64 KiB is left
// alone, so a large blob in a scrubbed file isn't decoded again whole.
func TestB64RunsBound(t *testing.T) {
	small := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("text ", 100)))
	large := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("text ", 20000)))
	if got := B64Runs("a: " + small + "\nb: " + large + "\n"); len(got) != 1 || got[0].Start != 3 || string(got[0].Decoded) != strings.Repeat("text ", 100) {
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
