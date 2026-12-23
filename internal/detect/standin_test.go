package detect

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/mail"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What programs parse is redacted to something they can parse: an address
// to an address, a host name to a host name, an e-mail address to one, a
// JWT to a JWT. Each is its value's marker in another spelling. A password
// stays a marker.
func TestRedactGivesStandins(t *testing.T) {
	e, st := newEngine(t, Config{})
	sig := testkit.Entropy(43, 31)
	jwt := testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"aud":"billing","exp":1900000000,"email":"alice@acme-corp.io","iss":"https://sso.corp.internal"}`, sig)
	pw := testkit.Entropy(20, 32)
	in := "server: https://10.1.2.3:6443\nallow: 10.8.0.0/24\npeer: fd00:12::7\nhost: db-1.corp.internal\nmail: Jane Doe <jane.doe@acme-tools.io>\ntoken: " + jwt + "\npassword: " + pw + "\n"
	res, err := e.Redact(in, ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, res.Text, "redacted text", "10.1.2.3", "10.8.0.0", "fd00:12::7", "db-1.corp.internal", "jane.doe@acme-tools.io", sig, pw, "alice@acme-corp.io", "sso.corp.internal")
	field := func(key string) string {
		_, rest, _ := strings.Cut(res.Text, key+": ")
		v, _, _ := strings.Cut(rest, "\n")
		return v
	}
	if h, _, err := net.SplitHostPort(strings.TrimPrefix(field("server"), "https://")); err != nil || net.ParseIP(h) == nil {
		t.Errorf("server %q: want an address and a port", field("server"))
	}
	if _, n, err := net.ParseCIDR(field("allow")); err != nil || n.String() != field("allow") {
		t.Errorf("allow %q: want a network (%v)", field("allow"), err)
	}
	if ip := net.ParseIP(field("peer")); ip == nil || ip.To4() != nil {
		t.Errorf("peer %q: want an IPv6 address", field("peer"))
	}
	if h := field("host"); !strings.HasSuffix(h, standin.HostSuffix) {
		t.Errorf("host %q: want a name under %s", h, standin.HostSuffix)
	}
	addr, err := mail.ParseAddress(field("mail"))
	if err != nil || addr.Name != "Jane Doe" || !strings.HasSuffix(addr.Address, "@"+standin.EmailDomain) {
		t.Fatalf("mail %q: want the name and an address at %s (%v)", field("mail"), standin.EmailDomain, err)
	}
	if m := marker.FindAll(field("password")); len(m) != 1 || m[0].Type != marker.Password {
		t.Errorf("password %q: want its marker", field("password"))
	}
	parts := strings.Split(field("token"), ".")
	if len(parts) != 3 {
		t.Fatalf("token %q: want three parts", field("token"))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err != nil || json.Unmarshal(payload, &claims) != nil {
		t.Fatalf("token payload %q: want JSON (%v)", payload, err)
	}
	if claims["aud"] != "billing" || claims["exp"] != float64(1900000000) {
		t.Errorf("token payload %q: aud and exp changed", payload)
	}

	// Each stand-in is found as the marker of its value.
	var types []string
	for _, m := range standin.FindAll(st, res.Text) {
		en, ok := st.Lookup(m.ID)
		if !ok || !strings.Contains(in, en.Value) {
			t.Errorf("%q is no registered value's marker", res.Text[m.Start:m.End])
		}
		types = append(types, string(m.Type))
	}
	if got := strings.Join(types, " "); got != "ip ip ip hostname email jwt password" {
		t.Errorf("found %q", got)
	}

	// Redacted text is left as it is: on its own, inside a JSON document,
	// and under base64, where detection decodes.
	doc, _ := json.Marshal(map[string]string{"out": res.Text})
	for name, text := range map[string]string{"text": res.Text, "JSON": string(doc),
		"base64": "data: " + base64.StdEncoding.EncodeToString([]byte(strings.Join([]string{field("server"), field("allow"), field("peer"), field("host"), addr.Address}, " ")))} {
		again, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
		if err != nil || again.Text != text {
			t.Errorf("%s redacted twice changed (%v):\n%q\n%q", name, err, text, again.Text)
		}
	}
	// The same value gets the same stand-in wherever it is seen again.
	if again, _ := e.Redact("ping 10.1.2.3", ProfileDefault, store.Origin{Source: store.SourceSandbox}); !strings.Contains(field("server"), strings.TrimPrefix(again.Text, "ping ")) {
		t.Errorf("10.1.2.3 is %q in one place and %q in another", field("server"), again.Text)
	}
}

// An address a program encoded is hidden as before, by a marker: only what
// reads as an address has a stand-in, in a URL's user part as well.
func TestEmailStandinOnlyForAddresses(t *testing.T) {
	e, st := newEngine(t, Config{})
	red := func(text string) string {
		t.Helper()
		res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		return res.Text
	}
	const addr = "jane.doe@acme-tools.io"
	a := red(addr)
	for name, c := range map[string]struct{ text, want string }{
		"a URL's user":           {"smtp://jane.doe%40acme-tools.io@smtp.example.net", "smtp://" + strings.Replace(a, "@", "%40", 1) + "@smtp.example.net"},
		"mailto":                 {"mailto:" + addr + "?subject=Hi", "mailto:" + a + "?subject=Hi"},
		"another case":           {"Jane.Doe@Acme-Tools.io", "E" + a[1:]},
		"a remote of ssh":        {"scp x " + addr + ":/srv", "scp x " + a + ":/srv"},
		"a longer local part":    {"mary" + addr, ""},
		"its stand-in, redacted": {a, a},
		"tagged by a program":    {strings.Replace(a, "@", "+ci@", 1), strings.Replace(a, "@", "+ci@", 1)},
	} {
		got := red(c.text)
		if strings.Contains(got, "acme-tools") || c.want != "" && got != c.want {
			t.Errorf("%s: %q gives %q, want %q", name, c.text, got, c.want)
		}
	}
	for name, text := range map[string]string{"hex": hex.EncodeToString([]byte(addr)), "base64": base64.StdEncoding.EncodeToString([]byte(addr))} {
		if ms := marker.FindAll(red("x " + text)); len(ms) != 1 || ms[0].Type != marker.Email {
			t.Errorf("%s: %q gives %q, want a marker", name, text, red("x "+text))
		}
	}
	// What is no longer a value (the user exempted it) leaves its stand-in in
	// the sandbox's files: it is nobody's address and stays as it is, in a
	// secret file too.
	if err := st.Exempt(st.ID(addr)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
		res, err := e.Redact("ADMIN_EMAIL="+a, p, store.Origin{Source: store.SourceSandbox})
		if err != nil || res.Text != "ADMIN_EMAIL="+a {
			t.Errorf("profile %v: a stand-in the store no longer knows becomes %q (%v)", p, res.Text, err)
		}
	}
}

// A project's tests check tokens that are committed with them, by a key that
// stands in the code as it is, JWT_SECRET_KEY: str = "fastapi"
// (teamhide/fastapi-boilerplate). A token's stand-in has another signature.
func TestTokenFitsAKeyInTheCode(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	sign := func(s string) string {
		m := hmac.New(sha256.New, []byte("fastapi"))
		m.Write([]byte(s))
		return b64(m.Sum(nil))
	}
	signed := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64([]byte(`{"sub":"refresh","user_id":1}`))
	got := redactNamed(t, "tests/support/token.py", `USER_ID_1_TOKEN = "`+signed+"."+sign(signed)+"\"\n")
	token := strings.Split(strings.Split(got, `"`)[1], ".")
	if len(token) != 3 {
		t.Fatalf("no token in %q", got)
	}
	testkit.Check(t, testkit.Wrong, token[2] == sign(token[0]+"."+token[1]), "the token in %q isn't signed with the key", got)
}

// A test that logs in with NAHUEL@GMAIL.COM after nahuel@gmail.com has signed up
// (ndelvalle/rustapi) compares the two without regard to case. So do their
// stand-ins, and each still leads back to its own spelling.
func TestSpellingsOfAnAddress(t *testing.T) {
	e, st := newEngine(t, Config{})
	seen := map[string]string{}
	first := ""
	for _, addr := range []string{"jane.doe@acme-tools.io", "Jane.Doe@Acme-Tools.io", "JANE.DOE@ACME-TOOLS.IO", "Jane.doe@acme-tools.io", "jane.doe@Acme-tools.io"} {
		res, err := e.Redact(addr, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		got := res.Text
		if first == "" {
			first = got
		}
		if !strings.EqualFold(got, first) || seen[got] != "" {
			t.Errorf("%s became %s, and %s %s", addr, got, seen[got], first)
		}
		seen[got] = addr
		if id, ok := st.AliasID(got); !ok {
			t.Errorf("%s leads to no address", got)
		} else if en, _ := st.Lookup(id); en.Value != addr {
			t.Errorf("%s leads to %s, not to %s", got, en.Value, addr)
		}
	}
}

// In a secret file a role's and an example's address are hidden like any
// other value that looks random, and what reads the file still finds an
// address there. A password's or a key's name decides first: what stands
// after it keeps its marker, whatever it looks like.
func TestSecretFileAddresses(t *testing.T) {
	seed := testkit.Entropy(24, 41)
	for _, c := range []struct {
		line    string
		want    marker.Type // "" for a line that stays
		address bool        // hidden by an address, not by a marker
	}{
		{"FIRST_SUPERUSER=admin@example.com", marker.Token, true},
		{"MAIL_DEFAULT_EMAIL=noreply@example.com", marker.Token, true},
		{`EMAILS_FROM_EMAIL="info@example.com"`, marker.Token, true},
		{"MAIL_FROM_ADDRESS=noreply@acme-tools.io", marker.Token, true},
		{"GIT_REMOTE_USER=git@git.acme-tools.io", marker.Token, true},
		{"EMAIL_FROM_DEFAULT=default@from.email", marker.Token, true},
		{"SMTP_AUTH=mailer@acme-tools.io", marker.Token, true},
		{"SMTP_AUTH_USER=mailer.prod@acme-tools.io", marker.Token, true},
		{"SMTP_AUTH_USER=me@example.com", marker.Token, true},
		{"LETSENCRYPT_CERT_CONTACT='ops.team@acme-tools.io'", marker.Token, true},
		{"GOOGLE_CLIENT_EMAIL=firebase-adminsdk-x7k2p@acme-prod.iam.gserviceaccount.com", marker.Token, true},
		// The top-level domain is a file's extension too.
		{"FIRST_SUPERUSER=ion.popa@posta-acme.md", marker.Token, true},
		// Too short to look random: a person's is found by the email rule.
		{"ADMIN=bob@acme.io", marker.Email, true},
		{"ADMIN=me@example.com", "", false},
		{"SMTP_PASSWORD=Winter-Mail2024@acme-tools.io", marker.Password, false},
		{"SMTP_PASSWORD=Winter-Mail2024@example.com", marker.Password, false},
		{"MAILER_SECRET=noreply.x81kq@example.com", marker.APIKey, false},
		{"FIRST_SUPERUSER=" + seed, marker.Token, false},
		{"MAIL_DEFAULT_EMAIL=" + seed + "@", marker.Token, false},
		{"SENTRY_DSN=" + seed + "@example.com/42", marker.Token, false},
	} {
		e, st := newEngine(t, Config{})
		red := func(text string, p Profile) string {
			t.Helper()
			res, err := e.Redact(text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			return res.Text
		}
		_, value, _ := strings.Cut(c.line, "=")
		value = strings.Trim(value, `"'`)
		got := red(c.line+"\n", ProfileSecretHeavy)
		ms := standin.FindAll(st, got)
		if c.want == "" {
			if got != c.line+"\n" {
				t.Errorf("%s becomes %q, want it as it is", c.line, got)
			}
			continue
		}
		if len(ms) != 1 || ms[0].Type != c.want || strings.Contains(got, value) || c.address == strings.Contains(got, "__redacted_") {
			t.Errorf("%s becomes %q, want a value of type %s", c.line, got, c.want)
			continue
		}
		// Once known, it is the same everywhere.
		if other := red("to: "+value, ProfileDefault); other != "to: "+got[ms[0].Start:ms[0].End] {
			t.Errorf("%s becomes %q in another file, want what stands in %q", value, other, got)
		}
	}
	// Where no secret file holds it, such an address is no secret.
	e, _ := newEngine(t, Config{})
	const text = "noreply@acme-tools.io, git@git.acme-tools.io:web/shop.git, admin@example.com, info@mail.example"
	if res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil || res.Text != text {
		t.Errorf("%q becomes %q (%v)", text, res.Text, err)
	}
}

// Base64 of an address's stand-in (a Secret's data) is the stand-in in
// another form, as base64 of a marker is.
func TestEmailStandinInBase64(t *testing.T) {
	e, st := newEngine(t, Config{})
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	o := store.Origin{Source: store.SourceResponse}
	for i, v := range []string{"jane.doe@acme-tools.io", "ops@acme-tools.io\n", "Joe@Acme-Tools.io"} {
		in := "kind: Secret\ndata:\n  contact: " + enc(v) + "\n"
		res, err := e.RedactEncoded(in, ProfileSecretHeavy, o)
		if err != nil {
			t.Fatal(err)
		}
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(res.Text[strings.Index(res.Text, "contact: ")+9:]))
		if ms := standin.FindAll(st, string(dec)); err != nil || len(ms) != 1 || ms[0].Type != marker.Email || strings.Contains(string(dec), "__redacted_") {
			t.Errorf("%d: %q becomes %q, which decodes to %q; want it with the address's stand-in", i, v, res.Text, dec)
		}
		if !MayHoldB64Marker(res.Text) {
			t.Errorf("%d: %q is taken to hold no marker under base64", i, res.Text)
		}
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			if again, err := e.Redact(res.Text, p, o); err != nil || again.Text != res.Text {
				t.Errorf("%d: redacted again, profile %v: %q becomes %q (%v)", i, p, res.Text, again.Text, err)
			}
		}
	}
	// A secret next to it in the run is not carried past detection.
	a, _ := st.Alias(st.ID("jane.doe@acme-tools.io"))
	smuggled := enc(a + " " + testkit.GitHub(9))
	if res, err := e.Redact("output: "+smuggled, ProfileDefault, o); err != nil || strings.Contains(res.Text, smuggled) {
		t.Errorf("a secret next to a stand-in in base64 passed: %q (%v)", res.Text, err)
	}
}
