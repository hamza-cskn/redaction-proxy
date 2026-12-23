package detect

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The name of the rules is made of every source file of this package, and of
// no test: a rule in a file that is missing could change without a store being
// read anew.
func TestRuleSet(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		_, err := ruleText.ReadFile(f)
		if in, want := err == nil, !strings.HasSuffix(f, "_test.go"); in != want {
			t.Errorf("%s: in the rules' text %v, want %v", f, in, want)
		}
	}
	if len(ruleSet()) != 16 {
		t.Errorf("ruleSet() = %q", ruleSet())
	}
}

// A store that other rules wrote: what they took for a secret is a known value
// again once these find it, and until then it stands in text as it is. Its
// marker is one all along.
func TestStoreOfOtherRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	open := func() *store.Store {
		t.Helper()
		st, err := store.Open(path, bytes.Repeat([]byte{4}, 32), "test")
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	token, key := testkit.GitHub(1), testkit.PrivateKey("RSA", testkit.Entropy(64, 2))
	pass, answer := testkit.Entropy(14, 3), testkit.Entropy(20, 4)
	st := open()
	st.SetRules("before")
	file := store.Origin{Source: store.SourceFile, Ref: "gone.yml", Rule: "assignment"}
	markers := map[string]string{}
	reg := func(v string, typ marker.Type, o store.Origin) {
		t.Helper()
		mk, err := st.Register(v, typ, o)
		if err != nil {
			t.Fatal(err)
		}
		markers[v] = mk
	}
	reg("characters", marker.Token, file) // hooks.slack.com/services/some/random/characters
	reg("10.4.0.7", marker.IP, file)
	reg(token, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "api.example"})
	reg(answer, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "api.example"})
	reg(key, marker.PrivateKey, file)
	reg(pass, marker.Password, file)
	reg("Kestrel", marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"})
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}

	st = open()
	e := New(st, Config{})
	known := func(v string) bool { return len(e.KnownHits("so "+v+" is it")) > 0 }
	for _, tc := range []struct {
		name, v string
		want    bool
	}{
		{"a word that they took for a token", "characters", false},
		{"a token of a known form, from an answer", token, true},
		{"a private key, from a file that is gone", key, true},
		{"what the user declared", "Kestrel", true},
		{"an address", "10.4.0.7", true},
		{"a password whose place is gone", pass, true},
		{"a token of no form, from an answer", answer, true},
	} {
		if got := known(tc.v); got != tc.want {
			t.Errorf("%s: known %v, want %v", tc.name, got, tc.want)
		}
	}
	redact := func(s string) string {
		t.Helper()
		res, err := e.Redact(s, ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "x"})
		if err != nil {
			t.Fatal(err)
		}
		return res.Text
	}
	if got := redact("// all characters count"); got != "// all characters count" {
		t.Errorf("a comment: %q", got)
	}
	if in := "auth = " + markers["characters"]; redact(in) != in {
		t.Errorf("its marker: %q", redact(in))
	}
	if got := redact("ping 10.4.0.7"); strings.Contains(got, "10.4.0.7") {
		t.Errorf("an address: %q", got)
	}

	// By the marker it had, wherever it stands.
	if got := redact("it was " + pass + " before"); got != "it was "+markers[pass]+" before" {
		t.Errorf("a password whose place is gone: %q", got)
	}

	// The next start is one of the same rules.
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st = open()
	e = New(st, Config{})
	for v, want := range map[string]bool{pass: true, token: true, "characters": false, answer: true} {
		if got := known(v); got != want {
			t.Errorf("the next start: %q known %v, want %v", v, got, want)
		}
	}
}

// What only other rules found goes stale if these would not hide it everywhere
// were they shown it, and stays known otherwise: its place may be gone because
// the sandbox took it away, to read the value where a sentence has it. Next to
// each that goes stale stands a secret of the same kind.
func TestWhatOtherRulesFound(t *testing.T) {
	body := testkit.Entropy(64, 11) + "\n" + testkit.Entropy(64, 12) + "\n" + testkit.Entropy(64, 13)
	begin := "-----BEGIN RSA PRIVATE" + " KEY-----"
	cut := begin + "\n" + body // its END line is missing
	yml := store.Origin{Source: store.SourceFile, Ref: "app.yml", Rule: "key-context"}
	code := store.Origin{Source: store.SourceFile, Ref: "a.go", Rule: "assignment"}
	by := func(rule string) store.Origin { return store.Origin{Source: store.SourceFile, Ref: "x", Rule: rule} }
	for _, tc := range []struct {
		name, v string
		typ     marker.Type
		o       store.Origin
		want    bool
	}{
		{"a word", "characters", marker.Token, code, false}, // hooks.slack.com/services/some/random/characters
		{"a word and a number", "characters-9Kq2", marker.Token, code, true},
		{"a word in a file of settings", "sunshine", marker.Password, yml, false},
		{"a word in a secret file", "sunshine", marker.Token, by("secret-heavy-env"), true},
		{"a word in .env", "moonlight", marker.Declared, by("discover"), true},
		{"five digits", "86400", marker.Password, yml, false},
		{"digits among letters", "8b64a00", marker.Password, yml, true},
		{"a version", "1.12.3", marker.Token, code, false},
		{"to be filled in", "<your-password>", marker.Password, yml, false},
		{"a template's", "{{ .Values.password }}", marker.Password, yml, false},
		{"what begins like one", "changeme-9Kq2wX", marker.Password, yml, true},
		{"a password with a space", "9Kq2 wX71 pLm", marker.Password, yml, true},

		{"a key left out", begin + " ...';\n$publicKey = '", marker.PrivateKey, by("private-key"), false}, // firebase/php-jwt
		{"a key cut short", cut, marker.PrivateKey, by("private-key"), true},
		{"a key cut short, and the code behind it", cut + "\\n\";\n$payload = [];", marker.PrivateKey, by("private-key"), true},
		{"a key left out, by its name", begin + " ... " + testkit.Entropy(12, 14), marker.PrivateKey, yml, true},
		{"an address", "10.4.0.7", marker.IP, by("ipv4"), true},
		{"a version with a sign", "bridge@6.0.3-bridge.19.tsgo", marker.Email, by("email"), false}, // t3code
		{"a person's address", "jo.doe@corp-mail.net", marker.Email, by("email"), true},
	} {
		_, st := afterOthers(t, func(st *store.Store) error {
			_, err := st.Register(tc.v, tc.typ, tc.o)
			return err
		})
		en, _ := st.Find(tc.v)
		if en.Stale == tc.want || en.Kept && !tc.want {
			t.Errorf("%s: %q stale %v, kept %v, want it known %v", tc.name, tc.v, en.Stale, en.Kept, tc.want)
		}
	}
}

// A piece of a value, and a value in another form, are found through that value:
// they stay known as long as it does.
func TestPiecesOtherRulesFound(t *testing.T) {
	word, pass, like := "characters are many", testkit.Entropy(24, 15), "characters-9Kq2"
	e, _ := afterOthers(t, func(st *store.Store) (err error) {
		for v, rule := range map[string]string{
			"-----BEGIN RSA PRIVATE" + " KEY----- ...'; $payload = [ " + word: "private-key", // firebase/php-jwt
			"$payload = [ " + word: "known-value-partial",
			"-----BEGIN RSA PRIVATE" + " KEY----- ...'; $aud = '" + like: "private-key",
			like:      "known-value-partial", // it would pass for a password
			pass:      "key-context",
			pass[:16]: "known-value-partial",
		} {
			_, e := st.Register(v, marker.PrivateKey, store.Origin{Source: store.SourceFile, Ref: "README.md", Rule: rule})
			err = errors.Join(err, e)
		}
		return err
	})
	if hits := e.KnownHits("so $payload = [ " + word + " it is, and " + like + " too"); len(hits) != 0 {
		t.Errorf("a piece of what is no key: %+v", hits)
	}
	if got := redactAnew(t, e, "half of it is "+pass[:16]+", see", store.Origin{Source: store.SourceFile, Ref: "x"}); strings.Contains(got, pass[:16]) {
		t.Errorf("a piece of a password: %q", got)
	}
}

// afterOthers opens a store that other rules filled, as fill does.
func afterOthers(t *testing.T, fill func(*store.Store) error) (*Engine, *store.Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.bin")
	var st *store.Store
	for range 2 {
		var err error
		if st, err = store.Open(path, bytes.Repeat([]byte{4}, 32), "test"); err != nil {
			t.Fatal(err)
		}
		if len(st.Entries()) > 0 {
			break
		}
		if err := errors.Join(fill(st), st.Flush()); err != nil {
			t.Fatal(err)
		}
	}
	return New(st, Config{}), st
}
