package store

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
)

// openStore opens the store at path, or stops the test.
func openStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A program from before there was a stand-in for an address of mail and for a
// network takes one for text of the sandbox's, and writes it over the user's
// value. This is the check it has.
func TestProgramFromBeforeRefusesTheStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	s.Register("jane@acme.example", marker.Email, Origin{Source: SourceFile, Ref: ".env"})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:8]) == "RPSTORE1" {
		t.Error("a program from before opens the store")
	}
	if s := openStore(t, path); len(s.Entries()) != 1 {
		t.Error("this program doesn't read what it wrote")
	}
}

// writeFirst writes the store file that a program from before writes for c.
func writeFirst(t *testing.T, s *Store, c contents) {
	t.Helper()
	plain, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{7}, s.aead.NonceSize())
	if err := writeAtomic(s.path, s.aead.Seal(append([]byte("RPSTORE1"), nonce...), nonce, plain, []byte("RPSTORE1"))); err != nil {
		t.Fatal(err)
	}
}

// What a program from before wrote is read, with all its markers and their
// second spellings, and is of the new format once it is written.
func TestStoreFromBeforeIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	id := s.ID("db.acme.internal")
	writeFirst(t, s, contents{Entries: []*Entry{{ID: id, Type: marker.Hostname, Value: "db.acme.internal", Containers: []string{"c1"}}},
		Aliases: map[string]string{id: "h1.redacted.internal"}})
	s = openStore(t, path)
	if e, ok := s.InScope(id); !ok || e.Value != "db.acme.internal" {
		t.Errorf("InScope: %+v, %v", e, ok)
	}
	if got, _ := s.AliasID("h1.redacted.internal"); got != id {
		t.Errorf("AliasID = %q", got)
	}
	s.SetRules("today")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data[:len(fileMagic)]) != fileMagic {
		t.Errorf("written again as %q", data[:len(fileMagic)])
	}
}

// A store of a format to come is refused, as this one is by a program from
// before, and the user is told what to do. What is no store is called that.
func TestStoreToComeIsRefused(t *testing.T) {
	for head, want := range map[string]string{"RPSTORE9": "redactproxy reset", "SQLite f": "not a store file", "RPST": "not a store file"} {
		path := filepath.Join(t.TempDir(), "store.bin")
		if err := os.WriteFile(path, []byte(head+strings.Repeat("x", 100)[:len(head)/8*100]), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, key(1), "c1"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", head, err, want)
		}
	}
}

// What only other rules found is stale: no known value, but its marker, its
// second spelling and where it may go stay. What the user said stays as it was.
func TestOtherRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	s.SetRules("before")
	reg := func(v string, typ marker.Type, o Origin) string {
		t.Helper()
		mk, err := s.Register(v, typ, o)
		if err != nil {
			t.Fatal(err)
		}
		return marker.FindAll(mk)[0].ID
	}
	file := Origin{Source: SourceFile, Ref: "a.yml", Rule: "assignment"}
	ids := map[string]string{
		"found":      reg("characters", marker.Token, file),
		"again":      reg("k3Wq9Zr1", marker.Password, file),
		"plain":      reg("sunshine", marker.Password, file),
		"response":   reg("9f8e7d6c5b", marker.Token, Origin{Source: SourceResponse, Ref: "api.example", Rule: "json-key"}),
		"discover":   reg("staging-eu", marker.Declared, Origin{Source: SourceFile, Ref: ".env", Rule: "discover"}),
		"declared":   reg("Kestrel", marker.Declared, Origin{Source: SourceFile, Ref: "declared"}),
		"alsoByHand": reg("Osprey42", marker.Token, file),
		"vendor":     reg("vk-1234567", marker.APIKey, Origin{Source: SourceFile, Ref: "vendor:x", Rule: "vendor-key"}),
		"everywhere": reg("lighthouse", marker.Password, file),
		"exempt":     reg("not-a-secret", marker.Token, file),
	}
	reg("Osprey42", marker.Declared, Origin{Source: SourceFile, Ref: "declared"})
	s.MatchEverywhere(ids["everywhere"], AsWord)
	s.SetAlias(ids["found"], "alias-of-it")
	s.Bind(ids["found"], Binding{Host: "api.example", Position: "auth"})
	if err := s.Exempt(ids["exempt"]); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}

	// The same rules: nothing changes.
	s = openStore(t, path)
	if left := s.SetRules("before"); left != nil {
		t.Fatalf("the same rules left %d behind", len(left))
	}

	// Others. What was registered since the store was opened stays, and so
	// does what one of these finds later.
	s = openStore(t, path)
	reg("k3Wq9Zr1", marker.Password, file)
	left := s.SetRules("today")
	stale := func() (out []string) {
		for name, id := range ids {
			if e, _ := s.Lookup(id); e.Stale {
				out = append(out, name)
			}
		}
		slices.Sort(out)
		return out
	}
	if got, want := strings.Join(stale(), " "), "discover found plain response"; got != want || len(left) != 4 {
		t.Errorf("stale: %s, want %s (%d returned)", got, want, len(left))
	}
	if e, ok := s.InScope(ids["found"]); !ok || e.Value != "characters" || e.Marker() == "" {
		t.Errorf("its marker stands for nothing: %+v, %v", e, ok)
	}
	if id, ok := s.AliasID("alias-of-it"); !ok || id != ids["found"] {
		t.Error("its second spelling is gone")
	}
	if !s.Bound(ids["found"], "api.example", "auth") {
		t.Error("it may not go any more where it went")
	}
	if !s.Exempted("not-a-secret") {
		t.Error("what the user said is no secret is forgotten")
	}

	// It is written down, and a third set of rules returns it again.
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, path)
	if left := s.SetRules("today"); left != nil || len(stale()) != 4 {
		t.Errorf("read again: %v, %d returned", stale(), len(left))
	}
	s = openStore(t, path)
	if left := s.SetRules("tomorrow"); !slices.ContainsFunc(left, func(e Entry) bool { return e.ID == ids["found"] }) {
		t.Error("what is stale already isn't returned")
	}

	// Found again, it is as these rules say, not as those did: the origin and
	// the marker stay.
	v := s.Version()
	reg("characters", marker.Password, Origin{Source: SourceResponse, Ref: "other.example"})
	reg("sunshine", marker.Password, Origin{Source: SourceFile, Unmatched: true, Guess: true})
	if e, _ := s.Lookup(ids["found"]); e.Stale || e.Unmatched || e.Type != marker.Token || e.Ref != "a.yml" || e.Learned <= v {
		t.Errorf("found again: %+v", e)
	}
	if e, _ := s.Lookup(ids["plain"]); e.Stale || !e.Unmatched || !e.Guess {
		t.Errorf("found again, to be hidden there only: %+v", e)
	}
	s.Renew(ids["response"])
	if e, _ := s.Lookup(ids["response"]); e.Stale {
		t.Error("Renew did nothing")
	}
	if !s.MatchEverywhere(ids["discover"], AsWord) {
		t.Error("a stale value can't be matched everywhere")
	}
	if got := stale(); !slices.Equal(got, []string{"again"}) { // which nothing found in this run
		t.Errorf("still stale: %v", got)
	}
}

// A name in the code that other rules took for a secret is as the code has it:
// a value of an earlier run is left alone only if these rules took it for one.
func TestNamesAfterOtherRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	s.SetRules("before")
	guess := Origin{Source: SourceFile, Ref: "README.md", Guess: true}
	for _, v := range []string{"time.Local", "cf_auth_type", "a.sure.one"} {
		s.Register(v, marker.Token, guess)
	}
	s.Settle()
	s.Flush()

	s = openStore(t, path)
	s.SetRules("today")
	s.Register("cf_auth_type", marker.Token, guess)                    // found again, by a guess
	s.Register("a.sure.one", marker.Token, Origin{Source: SourceFile}) // by a rule that is sure
	left := s.Names(map[string]marker.Type{"time.Local": marker.Token, "cf_auth_type": marker.Token, "a.sure.one": marker.Token}, Origin{Rule: "name"})
	if len(left) != 1 || left[0] != s.ID("cf_auth_type") {
		t.Errorf("left: %v", left)
	}
	for v, want := range map[string]bool{"time.Local": true, "cf_auth_type": true, "a.sure.one": false} {
		if got := s.Named(v); got != want {
			t.Errorf("%s: a name %v, want %v", v, got, want)
		}
	}
	// It stays one when a guess finds it later, and the sandbox may have had
	// its marker, whatever it is.
	s.Settle()
	s.Register("time.Local", marker.Token, guess)
	if e, _ := s.Find("time.Local"); !e.Name || !e.Unmatched || e.Stale || !e.Settled {
		t.Errorf("found later: %+v", e)
	}

	// Counter-test: with the same rules a value of an earlier run is none.
	s = openStore(t, path)
	s.SetRules("before")
	s.Names(map[string]marker.Type{"time.Local": marker.Token}, Origin{Rule: "name"})
	if s.Named("time.Local") {
		t.Error("a value of an earlier run became a name")
	}
}

// A large value is known by the sums of its pieces, and is as stale as an
// entry: matchers get none of them until a rule finds it again.
func TestLargeAfterOtherRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	s.SetRules("before")
	large := []string{strings.Repeat("a1", 5000), strings.Repeat("b2", 5000)}
	reg := func(v string, sum uint64) {
		s.RegisterLarge(v, marker.Token, false, Origin{Source: SourceFile}, func() Sums { return Sums{sum} })
	}
	reg(large[0], 1)
	reg(large[1], 2)
	s.Flush()

	s = openStore(t, path)
	s.SetRules("today")
	sums := func(n int, v uint64) (out []uint64, whole bool) {
		ls, ok := s.Larges(n, v)
		for _, l := range ls {
			out = append(out, l.Sums...)
		}
		return out, ok
	}
	if got, _ := sums(0, 0); len(got) != 0 {
		t.Errorf("sums before a rule found one: %v", got)
	}
	v := s.Version()
	reg(large[1], 99)
	if got, ok := sums(2, v); !ok || !slices.Equal(got, []uint64{2}) {
		t.Errorf("what came since: %v, %v", got, ok)
	}
	if _, ok := s.Facts(s.ID(large[0])); !ok {
		t.Error("nothing is known of a stale one")
	}
	s.Flush()
	s = openStore(t, path)
	s.SetRules("today")
	if got, _ := sums(0, 0); !slices.Equal(got, []uint64{2}) {
		t.Errorf("read again: %v", got)
	}
}
