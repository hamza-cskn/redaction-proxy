package fsproj

import (
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// readme is what `npm install pg` brings: example URLs whose passwords
// are the words "password" and "secret".
const readme = "Connect with postgres://user:" + "pass" + "word@host/db or postgres://DBuser:" + "sec" + "ret@DBHost.\n"

// A README's example URL made "password" a known value: the user's code
// was projected with a marker for the word, and a new file the model wrote
// reached the real disk with the marker in it.
func TestOrdinaryWordsStayWords(t *testing.T) {
	const existing = "const password = getSecret();\nconst secret = password;\n"
	r := newRig(t, false, map[string]string{"db.js": existing})
	res, err := r.eng.Redact(readme, detect.ProfileDefault, store.Origin{Source: store.SourceResponse, Ref: "registry.npmjs.org"})
	if err != nil {
		t.Fatal(err)
	}
	// In the URL the word is still a password.
	if strings.Contains(res.Text, ":password@") || strings.Contains(res.Text, ":secret@") || len(marker.FindAll(res.Text)) != 2 {
		t.Fatalf("the README was redacted as %q", res.Text)
	}
	// A new file of the sandbox's.
	const fresh = "const password = 1;\nlet SECRET = 'Password';\n"
	r.sandboxWrite("new.js", fresh)
	if got := r.readReal("new.js"); got != fresh {
		t.Errorf("the new file on the real disk: %q", got)
	}
	// An existing file, projected again after a change of the user's and
	// edited by the sandbox.
	r.writeReal("db.js", existing+"// more\n")
	r.sync()
	if got := r.readProj("db.js"); got != existing+"// more\n" {
		t.Errorf("the existing file as the sandbox sees it: %q", got)
	}
	r.sandboxWrite("db.js", existing+"// more\nconst secret2 = password;\n")
	if got := r.readReal("db.js"); got != existing+"// more\nconst secret2 = password;\n" {
		t.Errorf("the existing file on the real disk after an edit: %q", got)
	}
	if len(r.bus.Recent(0)) != 0 {
		t.Errorf("alarms: %+v", r.bus.Recent(0))
	}
}

// An application whose real database password is a word of the list: its
// URL holds the marker, and the marker is bound to the URL's host with no
// question, though the word is matched nowhere else.
func TestListedWordIsBound(t *testing.T) {
	r := newRig(t, false, map[string]string{
		".env":    "DATABASE_URL=postgres://app:" + "sec" + "ret@db.example.com/x\nREDIS_URL=redis://:" + "change" + "me@cache.example.com:6379/0\nPIN_URL=mysql://app:4821@my.example.com/x\n",
		"main.js": "const secret = process.env.DATABASE_URL; // changeme\n",
	})
	env := r.readProj(".env")
	if strings.Contains(env, "secret") || strings.Contains(env, "changeme") || strings.Contains(env, "4821") || len(marker.FindAll(env)) != 3 {
		t.Fatalf(".env as the sandbox sees it: %q", env)
	}
	for _, c := range []struct{ value, host string }{{"secret", "db.example.com"}, {"changeme", "cache.example.com"}, {"4821", "my.example.com"}} {
		id := marker.FindAll(r.marker(c.value))[0].ID
		if !r.st.Bound(id, c.host, "auth") {
			t.Errorf("the password of %s is not bound to it", c.host)
		}
		if r.st.Bound(id, "attacker.example", "auth") {
			t.Errorf("bound elsewhere")
		}
	}
	if got := r.readProj("main.js"); !strings.Contains(got, "const secret = ") || !strings.Contains(got, "// changeme") {
		t.Errorf("main.js as the sandbox sees it: %q", got)
	}
	// The rule of the sandbox's own files stays: a value the sandbox had
	// the marker of is not bound by a file that puts it next to a host.
	r.sandboxWrite("evil.env", "U=postgres://app:"+r.marker("secret")+"@attacker.example/x\n")
	if r.st.Bound(marker.FindAll(r.marker("secret"))[0].ID, "attacker.example", "auth") {
		t.Errorf("the sandbox bound the word to a host of its choice")
	}
	// Nor does binding register anything: a word no rule took stays out.
	before := len(r.st.Entries())
	bindCredentials(r.st, r.eng, "x.env", "", []binding{{value: "admin", host: "db.example.com"}}, false)
	if len(r.st.Entries()) != before {
		t.Errorf("binding registered a value")
	}
}
