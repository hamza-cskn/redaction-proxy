package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func newEngine(t *testing.T, cfg Config) (*Engine, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{3}, 32), "test")
	if err != nil {
		t.Fatal(err)
	}
	return New(st, cfg), st
}

func describe(fs []Finding) string {
	var parts []string
	for _, f := range fs {
		parts = append(parts, fmt.Sprintf("%s:%s=%q", f.Rule, f.Type, f.Value))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func TestPositives(t *testing.T) {
	// No literal secrets in source (legacy test rule 10): build them.
	pem := testkit.PrivateKey("RSA", "MIIEowIBAAKCAQEA1234567890abcdef\nZZZZ==")
	partial := testkit.PEM("BEGIN OPENSSH PRIVATE KEY") + "\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACD"
	cert := testkit.PEM("BEGIN CERTIFICATE") + "\nMIIBszCCAVmgAwIBAgIU\n" + testkit.PEM("END CERTIFICATE")
	sshKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + testkit.Key
	jwt := testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1234567890"}`, testkit.Key)
	awsID := "AKIA" + "IOSFODNN7EXAMPLE"
	gh := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxYZ"
	ghPat := "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
	gl := "glpat-" + "abcdefghij1234567890"
	slack := "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
	stripe := "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
	ant := "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz0123456789"
	npm := "npm_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	goog := "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
	bcrypt := "$2b$" + "12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
	awsSecret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEXAMPLEKEY"
	cases := []struct {
		name, text, want string
		typ              marker.Type
	}{
		{"pem private key", "key:\n" + pem + "\ndone", pem, marker.PrivateKey},
		{"truncated private key", partial, partial, marker.PrivateKey},
		{"certificate", cert + "\n", cert, marker.Certificate},
		{"ssh public key", sshKey + " alice@laptop", sshKey, marker.PublicKey},
		{"aws key id", "aws_access_key_id = " + awsID, awsID, marker.APIKey},
		{"github token", "token " + gh + " in log", gh, marker.Token},
		{"github fine-grained", ghPat, ghPat, marker.Token},
		{"gitlab token", gl, gl, marker.Token},
		{"slack token", slack, slack, marker.Token},
		{"stripe key", stripe, stripe, marker.APIKey},
		{"anthropic key", ant, ant, marker.APIKey},
		{"npm token", npm, npm, marker.Token},
		{"google api key", "key=" + goog + "&x=1", goog, marker.APIKey},
		{"jwt", "Bearer " + jwt, jwt, marker.JWT},
		{"authorization header", "Authorization: Bearer abcdef1234567890", "abcdef1234567890", marker.Token},
		{"api key header", `curl -H "x-api-key: abcdefgh12345678" https://x`, "abcdefgh12345678", marker.APIKey},
		{"cookie header", "Set-Cookie: session=abc123def456; Path=/; HttpOnly", "session=abc123def456; Path=/; HttpOnly", marker.Token},
		{"url password", "postgres://app:S3cr3tPass@db.internal:5432/app", "S3cr3tPass", marker.Password},
		{"url host", "postgres://app:S3cr3tPass@db.internal:5432/app", "db.internal", marker.Hostname},
		{"bcrypt", "hash " + bcrypt, bcrypt, marker.PasswordHash},
		{"identified by", "CREATE USER app IDENTIFIED BY 'p4ssw0rd!';", "p4ssw0rd!", marker.Password},
		{"redis requirepass", "requirepass foobared123", "foobared123", marker.Password},
		{"netrc", "machine github.com login alice password hunter22", "hunter22", marker.Password},
		{"mysql flag", "mysql -u root -pS3cretPw db", "S3cretPw", marker.Password},
		{"env password", "DB_PASSWORD=hunter2!", "hunter2!", marker.Password},
		{"json password", `{"password": "correct horse battery"}`, "correct horse battery", marker.Password},
		{"aws secret", "export AWS_SECRET_ACCESS_KEY=" + awsSecret, awsSecret, marker.APIKey},
		{"pgpassword", "PGPASSWORD=s3cretpw psql -h db", "s3cretpw", marker.Password},
		{"client secret", `client_secret: "8f7a6s5d4f3g2h1j0k9l"`, "8f7a6s5d4f3g2h1j0k9l", marker.APIKey},
		{"docker auth", `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNzd29yZDEyMw=="}}}`, "dXNlcjpwYXNzd29yZDEyMw==", marker.Token},
		{"email", "contact alice.smith@acme.io today", "alice.smith@acme.io", marker.Email},
		{"phone", "call +1 415 555 2671 now", "+1 415 555 2671", marker.Phone},
		{"card", "card 4111 1111 1111 1111 exp", "4111 1111 1111 1111", marker.Card},
		{"iban", "IBAN DE89 3704 0044 0532 0130 00 ok", "DE89 3704 0044 0532 0130 00", marker.IBAN},
		{"ssn", "SSN 123-45-6789", "123-45-6789", marker.NationalID},
		{"ipv4", "connect to 10.0.0.12 now", "10.0.0.12", marker.IP},
		{"cidr", "allow 192.168.1.0/24;", "192.168.1.0/24", marker.IP},
		{"loopback", "listen 127.0.0.1:8080", "127.0.0.1", marker.IP},
		{"ipv6 zone", "addr fe80::1%eth0 up", "fe80::1%eth0", marker.IP},
		{"ipv6", "server 2001:db8::1 ok", "2001:db8::1", marker.IP},
		{"ipv6 bracket", "http://[::1]:8080/", "::1", marker.IP},
		{"ipv4 mapped", "from ::ffff:192.168.1.1 x", "::ffff:192.168.1.1", marker.IP},
		{"internal host", "curl http://build.internal/api", "build.internal", marker.Hostname},
		{"cluster host", "my-svc.my-ns.svc.cluster.local:80", "my-svc.my-ns.svc.cluster.local", marker.Hostname},
		{"mdns host", "ping printer.local", "printer.local", marker.Hostname},
		{"declared subdomain", "git clone https://git.acme.com/x", "git.acme.com", marker.Hostname},
		{"declared domain", "visit acme.com today", "acme.com", marker.Hostname},
	}
	e, _ := newEngine(t, Config{DeclaredDomains: []string{"acme.com"}})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := e.Scan(c.text, ProfileDefault)
			for _, f := range fs {
				if f.Value == c.want {
					if f.Type != c.typ {
						t.Fatalf("%q detected as %s, want %s", c.want, f.Type, c.typ)
					}
					return
				}
			}
			t.Fatalf("want %q (%s); got %s", c.want, c.typ, describe(fs))
		})
	}
}

func TestNegatives(t *testing.T) {
	cases := []string{
		"version 1.2.3.4", "v1.2.3.4", "requests==1.2.3.4", "oid 1.3.6.1.4.1.311.21", "release 1.2.3",
		"max_tokens: 4096", "compass: north", "bypass: true", "password = getPassword()",
		"password: req.body.password", "password: newPassword", "token: ${{ secrets.GITHUB_TOKEN }}",
		"PWD=/home/user/project", `password: ""`, "api_key: test", "token = tokenizer.next()",
		"secret: true", "secretName: my-secret",
		"std::vector<int> v;", "x = a[1::2]", "Foo::Bar::baz()", "at 12:34:56", "mac 00:1a:2b:3c:4d:5e",
		"cp .env.local .env", "edit settings.local.py", "http://localhost:3000",
		"git@github.com:org/repo.git", "logo@2x.png", "Co-Authored-By: Claude <noreply@anthropic.com>",
		"mail user@example.com", "x+12345678901", "ts 1699999999999", "cookie: string",
		"id 123e4567-e89b-12d3-a456-426614174000", "tenant 11111111-2222-3333-4444-555555555555",
		"AZURE_TENANT_ID=11111111-2222-3333-4444-555555555555", "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
		"The quick brown fox jumps over the lazy dog.",
		"func (s *Server) Handle(w http.ResponseWriter, r *http.Request) {}",
	}
	e, _ := newEngine(t, Config{})
	for _, c := range cases {
		if fs := e.Scan(c, ProfileDefault); len(fs) > 0 {
			t.Errorf("false positive in %q: %s", c, describe(fs))
		}
	}
}

func spanCovered(t *testing.T, e *Engine, text, want string) {
	t.Helper()
	i := strings.Index(text, want)
	if i < 0 {
		t.Fatalf("test bug: %q not in %q", want, text)
	}
	for _, f := range e.Scan(text, ProfileDefault) {
		if f.Start <= i && f.End >= i+len(want) {
			return
		}
	}
	t.Fatalf("%q in %q not covered; got %s", want, text, describe(e.Scan(text, ProfileDefault)))
}

func TestKnownValueForms(t *testing.T) {
	e, st := newEngine(t, Config{})
	v := "Zx9 Secret/Value+77"
	if _, err := st.Register(v, marker.Password, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	nl := "line1\n\"quoted\"-42xyz"
	st.Register(nl, marker.Password, store.Origin{Source: store.SourceFile})
	long := "tok_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	st.Register(long, marker.Token, store.Origin{Source: store.SourceFile})

	embedded := base64.StdEncoding.EncodeToString([]byte("user:" + v))
	cases := map[string]string{
		"raw":             "x " + v + " y",
		"standalone b64":  "auth " + base64.StdEncoding.EncodeToString([]byte(v)) + " end",
		"embedded b64":    "Basic " + embedded + "\n",
		"url-encoded":     "q=" + url.QueryEscape(v) + "&x=1",
		"hex":             "data " + hex.EncodeToString([]byte(v)),
		"json-escaped":    `{"v": "` + jsonEscape(nl, false) + `"}`,
		"partial print":   "printed tok_ABCDEFGHIJKLMNOP...",
		"glued to marker": "__redacted_x_" + v,
	}
	want := map[string]string{
		"raw":             v,
		"standalone b64":  base64.StdEncoding.EncodeToString([]byte(v)),
		"embedded b64":    embedded,
		"url-encoded":     url.QueryEscape(v),
		"hex":             hex.EncodeToString([]byte(v)),
		"json-escaped":    jsonEscape(nl, false),
		"partial print":   "tok_ABCDEFGHIJKLMNOP",
		"glued to marker": v,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) { spanCovered(t, e, text, want[name]) })
	}
}

func TestRegisteredMarkersExempt(t *testing.T) {
	e, st := newEngine(t, Config{})
	mk, _ := st.Register("hunter2-long-value", marker.Password, store.Origin{Source: store.SourceFile})
	for _, text := range []string{"API_KEY=" + mk, "password: " + mk, "x" + mk + "y", `{"token":"` + mk + `"}`} {
		if fs := e.Scan(text, ProfileDefault); len(fs) > 0 {
			t.Errorf("registered marker flagged in %q: %s", text, describe(fs))
		}
	}
	// A marker-shaped string that isn't registered is scanned like any text.
	secret := "0123456789abcdef0123456789abcdef"
	st.Register(secret, marker.APIKey, store.Origin{Source: store.SourceFile})
	fake := "__redacted_apikey_" + secret + "__"
	spanCovered(t, e, "send "+fake, secret)
}

// A value the user exempted (fp) stays in clear wherever a rule takes it
// whole, under a key or by its position, and isn't registered again.
func TestExemptedValueTakenWhole(t *testing.T) {
	e, st := newEngine(t, Config{})
	v := "plain-but-keyed-value"
	o := store.Origin{Source: store.SourceFile}
	res, err := e.RedactField("password", v, ProfileDefault, o)
	ms := marker.FindAll(res.Text)
	if err != nil || len(ms) != 1 {
		t.Fatalf("not taken under its key: %q %v", res.Text, err)
	}
	if err := st.Exempt(ms[0].ID); err != nil {
		t.Fatal(err)
	}
	for name, redact := range map[string]func() (Result, error){
		"key context": func() (Result, error) { return e.RedactField("password", v, ProfileDefault, o) },
		"by position": func() (Result, error) { return e.RedactAs(v, marker.Token, "set-cookie", o) },
		"JSON member": func() (Result, error) { return e.Redact(`{"password":"`+v+`"}`, ProfileDefault, o) },
	} {
		res, err := redact()
		if err != nil || !strings.Contains(res.Text, v) || len(res.Findings) != 0 {
			t.Errorf("%s: %q %v", name, res.Text, err)
		}
		if st.Registered(ms[0].ID) {
			t.Fatalf("%s: the exempted value was registered again", name)
		}
	}
}

func TestRedactSweepsNewValues(t *testing.T) {
	e, st := newEngine(t, Config{})
	text := "DB_PASSWORD=hunter2! and later: echo hunter2!"
	res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	ms := marker.FindAll(res.Text)
	if len(ms) != 2 || ms[0].ID != ms[1].ID {
		t.Fatalf("want the same marker twice, got %q", res.Text)
	}
	if strings.Contains(res.Text, "hunter2") {
		t.Fatalf("value left in output: %q", res.Text)
	}
	en, ok := st.Lookup(ms[0].ID)
	if !ok || en.Value != "hunter2!" || !en.InSandbox {
		t.Fatalf("store entry wrong: %+v", en)
	}
	// Deterministic: redacting again gives the identical text (N1).
	res2, _ := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if res2.Text != res.Text {
		t.Fatalf("not deterministic:\n%q\n%q", res.Text, res2.Text)
	}
	// Already-redacted text is left alone.
	res3, _ := e.Redact(res.Text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if res3.Text != res.Text {
		t.Fatalf("redacting a redacted text changed it: %q", res3.Text)
	}
}

func TestPersonalCount(t *testing.T) {
	e, _ := newEngine(t, Config{})
	res, _ := e.Redact("a@corp.io b@corp.io c@corp.io 10.1.2.3", ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if res.Personal != 3 {
		t.Fatalf("Personal = %d, want 3", res.Personal)
	}
}

func TestProfiles(t *testing.T) {
	e, _ := newEngine(t, Config{})
	log := "commit abc\nAuthor: Alice <alice@corp.io>\n"
	if fs := e.Scan(log, ProfileAuthorship); len(fs) != 0 {
		t.Fatalf("authorship email flagged: %s", describe(fs))
	}
	if fs := e.Scan(log, ProfileDefault); len(fs) != 1 {
		t.Fatalf("default profile should flag the email: %s", describe(fs))
	}
	env := "SERVICE_KEY=abc123xyz\nHOME=/root\nRANDOM_THING=Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5\nDEBUG=true\n"
	fs := e.Scan(env, ProfileSecretHeavy)
	got := map[string]bool{}
	for _, f := range fs {
		got[f.Value] = true
	}
	if !got["abc123xyz"] || !got["Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5"] || len(got) != 2 {
		t.Fatalf("secret-heavy findings wrong: %s", describe(fs))
	}
}

func TestDecoding(t *testing.T) {
	e, _ := newEngine(t, Config{})
	b64 := base64.StdEncoding.EncodeToString([]byte("aws_access_key_id = " + "AKIA" + "IOSFODNN7EXAMPLE"))
	spanCovered(t, e, "blob: "+b64+" end", b64)
	hx := hex.EncodeToString([]byte("password=hunter2xyz"))
	spanCovered(t, e, "payload "+hx, hx)
	var esc strings.Builder
	for _, r := range "AKIA" + "IOSFODNN7EXAMPLE" {
		fmt.Fprintf(&esc, `\u%04x`, r)
	}
	spanCovered(t, e, `s = "`+esc.String()+`"`, esc.String())
	pct := "q=ghp%5F1234567890abcdefghijklmnopqrstuvwxYZ%20x"
	spanCovered(t, e, "GET /?"+pct, pct)
}

func TestMergeCoversOverlaps(t *testing.T) {
	e, st := newEngine(t, Config{})
	st.Register("bob-1234", marker.Declared, store.Origin{Source: store.SourceFile})
	fs := e.Scan("mail bob-1234@corp.io now", ProfileDefault)
	if len(fs) != 1 || fs[0].Value != "bob-1234@corp.io" {
		t.Fatalf("overlapping findings not merged: %s", describe(fs))
	}
}

func TestKeyType(t *testing.T) {
	cases := map[string]marker.Type{
		"DB_PASSWORD": marker.Password, "dbPassword": marker.Password, "PGPASSWORD": marker.Password,
		"MYSQL_PWD": marker.Password, "GITHUB_TOKEN": marker.Token, "access_token": marker.Token,
		"client_secret": marker.APIKey, "AWS_SECRET_ACCESS_KEY": marker.APIKey, "apiKey": marker.APIKey,
		"x-api-key": marker.APIKey, "private_key": marker.PrivateKey, "auth": marker.Token,
		"sessionId": marker.Token,
	}
	for k, want := range cases {
		if got, ok := keyType(k); !ok || got != want {
			t.Errorf("keyType(%q) = %s,%v want %s", k, got, ok, want)
		}
	}
	for _, k := range []string{"compass", "bypass", "max_tokens", "key", "primary_key", "oauth", "passwordHash"} {
		if got, ok := keyType(k); ok {
			t.Errorf("keyType(%q) = %s, want no match", k, got)
		}
	}
}

// A part of a finding cut off by a marker is registered only when it looks
// random on its own, word by word: an ordinary word, command or comment
// next to a marker must not become a known value that egress matching
// then finds in ordinary traffic. A random neighbour is still redacted.
func TestClipExemptNeighbours(t *testing.T) {
	sec, tok := testkit.GitHub(331), testkit.Entropy(24, 332)
	for _, c := range []struct {
		text  func(mk string) string
		field string
		keep  []string
		gone  []string
		heavy bool // gone only under the secret-heavy profile: main finds no value there by default either
	}{
		{text: func(mk string) string { return `{"password":"production ` + mk + `"}` }, keep: []string{"production"}},
		{text: func(mk string) string { return "passwd: " + mk + " production" }, keep: []string{"production"}},
		{text: func(mk string) string { return "PGPASSWORD=" + mk + " psql -h localhost -U admin production" }, keep: []string{"psql -h localhost -U admin production"}},
		{text: func(mk string) string { return "DB_PASSWORD=" + mk + " # rotate monthly" }, keep: []string{"# rotate monthly"}},
		{text: func(mk string) string { return "password=Bearer" + mk }, keep: []string{"Bearer"}},
		{text: func(mk string) string { return mk + " production" }, field: "password", keep: []string{"production"}},
		{text: func(mk string) string { return "password=" + mk + " " + tok }, gone: []string{tok}, heavy: true},
		{text: func(mk string) string { return `{"password":"production ` + mk + " " + tok + `"}` }, keep: []string{"production"}, gone: []string{tok}},
		{text: func(mk string) string { return mk + " " + tok }, field: "password", gone: []string{tok}},
	} {
		for _, p := range []Profile{ProfileSecretHeavy, ProfileDefault} {
			eng, st := newEngine(t, Config{})
			mk, err := st.Register(sec, marker.Token, store.Origin{})
			if err != nil {
				t.Fatal(err)
			}
			text := c.text(mk)
			var res Result
			if c.field != "" {
				res, err = eng.RedactField(c.field, text, p, store.Origin{})
			} else {
				res, err = eng.Redact(text, p, store.Origin{})
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range c.keep {
				if !strings.Contains(res.Text, k) {
					t.Errorf("%v %q: %q was redacted: %q", p, text, k, res.Text)
				}
			}
			for _, g := range c.gone {
				if strings.Contains(res.Text, g) && (!c.heavy || p == ProfileSecretHeavy) {
					t.Errorf("%v %q: %q is left: %q", p, text, g, res.Text)
				}
			}
			for _, w := range []string{"production", "localhost", "admin", "Bearer", "rotate monthly", "psql -h"} {
				if hits := eng.KnownHits("the " + w + " thing"); len(hits) > 0 {
					t.Errorf("%v %q: %q is a known value now", p, text, w)
				}
			}
		}
	}
}
