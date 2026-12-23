package detect

import (
	"bytes"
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
		{"an address: found by its form where it is one", "10.4.0.7", false},
		// What it costs: nothing says what this is but the name it had, and
		// nobody has read that since.
		{"a password whose place is gone", pass, false},
		{"a token of no form, from an answer", answer, false},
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

	// Found again: from now on wherever it stands, by the marker it had.
	if got := redact("password: " + pass); got != "password: "+markers[pass] {
		t.Errorf("found again: %q", got)
	}
	if !known(pass) {
		t.Error("found again, and not known")
	}

	// The next start is one of the same rules.
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st = open()
	e = New(st, Config{})
	for v, want := range map[string]bool{pass: true, token: true, "characters": false, answer: false} {
		if got := known(v); got != want {
			t.Errorf("the next start: %q known %v, want %v", v, got, want)
		}
	}
}
