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
	"redactproxy/internal/statedir"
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
	if magic := string(data[:8]); magic == "RPSTORE1" || magic == "RPSTORE2" {
		t.Errorf("a program from before opens the store: %s", magic)
	}
	if s := openStore(t, path); len(s.Entries()) != 1 {
		t.Error("this program doesn't read what it wrote")
	}
}

// writeFirst writes the store file that the first programs write for c, and writeAs the
// one that those of the format magic write.
func writeFirst(t *testing.T, s *Store, c contents) {
	t.Helper()
	writeAs(t, s, c, "RPSTORE1")
}

func writeAs(t *testing.T, s *Store, c contents, magic string) {
	t.Helper()
	plain, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{7}, s.aead.NonceSize())
	if err := statedir.Write(s.path, s.aead.Seal(append([]byte(magic), nonce...), nonce, plain, []byte(magic)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// What a program from before wrote is read, with all its markers and their
// second spellings, and is of the new format once it is written.
func TestStoreFromBeforeIsRead(t *testing.T) {
	for _, magic := range []string{"RPSTORE1", "RPSTORE2"} {
		path := filepath.Join(t.TempDir(), "store.bin")
		s := openStore(t, path)
		id := s.ID("db.acme.internal")
		writeAs(t, s, contents{Entries: []*Entry{{ID: id, Type: marker.Hostname, Value: "db.acme.internal", Containers: []string{"c1"}}},
			Aliases: map[string]string{id: "h1.redacted.internal"}}, magic)
		s = openStore(t, path)
		if e, ok := s.InScope(id); !ok || e.Value != "db.acme.internal" {
			t.Errorf("%s: InScope: %+v, %v", magic, e, ok)
		}
		if got, _ := s.AliasID("h1.redacted.internal"); got != id {
			t.Errorf("%s: AliasID = %q", magic, got)
		}
		s.SetRules("today")
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(path); string(data[:len(fileMagic)]) != fileMagic {
			t.Errorf("%s written again as %q", magic, data[:len(fileMagic)])
		}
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

// A value too large to be an entry is no word, number or name: one that a rule
// took for a secret stays known. What was only too much to judge is stale until it
// is seen again.
func TestLargeAfterOtherRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	s.SetRules("before")
	large := []string{strings.Repeat("a1", 5000), strings.Repeat("b2", 5000), strings.Repeat("c3", 5000)}
	reg := func(i int, sum uint64) {
		s.RegisterLarge(large[i], marker.Token, i > 0, Origin{Source: SourceFile}, func() Sums { return Sums{sum} })
	}
	for i := range large {
		reg(i, uint64(i+1))
	}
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
	if got, _ := sums(0, 0); !slices.Equal(got, []uint64{1}) {
		t.Errorf("sums before one is seen again: %v", got)
	}
	v := s.Version()
	reg(1, 99)
	if got, ok := sums(3, v); !ok || !slices.Equal(got, []uint64{2}) {
		t.Errorf("what came since: %v, %v", got, ok)
	}
	if _, ok := s.Facts(s.ID(large[0])); !ok {
		t.Error("nothing is known of what a rule found")
	}
	s.Flush()
	s = openStore(t, path)
	s.SetRules("today")
	if got, _ := sums(0, 0); !slices.Equal(got, []uint64{1, 2}) {
		t.Errorf("read again: %v", got)
	}
}

// A value that the rules of today would hide, were they shown it, is known though
// they haven't found it (Keep). They have their say first in each run (Recall):
// what they find for sure is theirs, what they would hide in one place only stays
// known everywhere, and so does what they don't find.
func TestKeptValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	s.SetRules("before")
	values := []string{"sure-9Kq2", "weak-9Kq2", "gone-9Kq2", "user-9Kq2"}
	reg := func(v string, typ marker.Type, o Origin) {
		t.Helper()
		if _, err := s.Register(v, typ, o); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range values {
		reg(v, marker.Password, Origin{Source: SourceFile, Ref: "a.yml", Rule: "key-context"})
	}
	s.Flush()
	is := func(when string, want ...string) {
		t.Helper()
		for i, v := range values {
			e, ok := s.Find(v)
			got := "known"
			switch {
			case !ok:
				got = "no secret"
			case e.Stale:
				got = "stale"
			case e.Unmatched:
				got = "in its place"
			}
			if e.Kept {
				got += ", kept"
			}
			if got != want[i] {
				t.Errorf("%s: %s is %s, want %s", when, v, got, want[i])
			}
		}
	}

	s = openStore(t, path)
	left := s.SetRules("today")
	is("other rules", "stale", "stale", "stale", "stale")
	v := s.Version()
	for _, e := range left {
		s.Keep(e.ID, false)
	}
	is("they would hide them", "known, kept", "known, kept", "known, kept", "known, kept")
	if learned, _, ok := s.Since(v); !ok || len(learned) != len(values) {
		t.Errorf("learned: %d values, %v", len(learned), ok)
	}
	s.Keep(s.ID("nobody has it"), false)

	reg("user-9Kq2", marker.Declared, Origin{Source: SourceFile, Ref: "declared"})
	back := s.Recall()
	is("they have their say", "stale, kept", "stale, kept", "stale, kept", "known")
	reg("sure-9Kq2", marker.Password, Origin{Source: SourceFile, Ref: "b.yml"})
	reg("weak-9Kq2", marker.Password, Origin{Source: SourceFile, Ref: "b.go", Unmatched: true, Guess: true})
	v = s.Version()
	for range 2 { // the second one does nothing
		back()
		is("and after it", "known", "known, kept", "known, kept", "known")
	}
	if learned, _, ok := s.Since(v); !ok || len(learned) != 2 {
		t.Errorf("learned after it: %d values, %v", len(learned), ok)
	}

	// The next run, which ends before they have had their say.
	s.Flush()
	s = openStore(t, path)
	s.SetRules("today")
	s.Recall()
	s.Flush()
	s = openStore(t, path)
	s.SetRules("today")
	is("ended too early", "known", "known, kept", "known, kept", "known")

	// The user says that one is none.
	back = s.Recall()
	if err := s.Exempt(s.ID("gone-9Kq2")); err != nil {
		t.Fatal(err)
	}
	v = s.Version()
	back()
	is("the user says it is none", "known", "known, kept", "no secret", "known")
	if learned, _, ok := s.Since(v); !ok || len(learned) != 1 {
		t.Errorf("learned then: %d values, %v", len(learned), ok)
	}
	s.Flush()

	// A third set of rules is asked about all of them again.
	s = openStore(t, path)
	s.SetRules("tomorrow")
	is("a third set of rules", "stale", "stale", "no secret", "known")
	s.Keep(s.ID("weak-9Kq2"), false)
	s.MatchEverywhere(s.ID("weak-9Kq2"), AsWord) // the sandbox put it where no rule finds it: no rule is asked any more
	is("matched everywhere", "stale", "known", "no secret", "known")
}

// What stays known can be a name of the code's for once, if it is from a store
// from before the code was asked. Later the sandbox could have put the value
// there itself, by its marker, to read it wherever it stands.
func TestKeptNames(t *testing.T) {
	guess := Origin{Source: SourceFile, Ref: "README.md", Guess: true}
	for _, tc := range []struct {
		name, rules string
		asked       bool // the run ended after it asked the code
		want        bool
	}{
		{"a store from before", "", false, true},
		{"the run after the update ended too early", "", true, false},
		{"a store that says its rules", "before", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.bin")
			s := openStore(t, path)
			s.SetRules(tc.rules)
			s.Register("cf_auth_type", marker.Token, guess) // esphome
			s.Settle()
			s.Flush()

			s = openStore(t, path)
			for _, e := range s.SetRules("today") {
				s.Keep(e.ID, true)
			}
			if tc.asked {
				s.Settle()
			}
			s.Flush()
			s = openStore(t, path)
			s.SetRules("today")
			left := s.Names(map[string]marker.Type{"cf_auth_type": marker.Token}, Origin{Rule: "name"})
			e, _ := s.Find("cf_auth_type")
			if s.Named("cf_auth_type") != tc.want || e.Unmatched != tc.want || e.Kept == tc.want || (len(left) == 1) != tc.want {
				t.Errorf("a name: %+v, left %v, want %v", e, left, tc.want)
			}
		})
	}
}

// What was found through a value goes with it: it is kept while that is, and is
// no secret once the user says that of it. One that a rule has found for itself
// since is a secret of its own.
func TestPieceOfAValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s := openStore(t, path)
	s.SetRules("before")
	reg := func(v, rule string, kept bool) string {
		t.Helper()
		if _, err := s.Register(v, marker.Password, Origin{Source: SourceFile, Ref: "a.txt", Rule: rule, Kept: kept}); err != nil {
			t.Fatal(err)
		}
		return s.ID(v)
	}
	whole := reg("one-two-three-four-five", "key-context", false)
	reg("three-four", "known-value-partial", false)
	s.Flush()
	s = openStore(t, path)
	s.SetRules("today")
	s.Keep(whole, false)
	reg("one-two", "known-value-partial", true)
	reg("two-three", "known-value-partial", true)
	reg("two-three", "assignment", false)
	reg("three-four", "known-value-partial", true) // found before too
	reg("four-five", "assignment", false)
	reg("six-seven", "known-value-partial", true) // of another one
	is := func(when, want string) {
		t.Helper()
		var got []string
		for _, e := range s.Entries() {
			if got = append(got, e.Value); e.Kept {
				got[len(got)-1] += " kept"
			}
			if e.Stale {
				got[len(got)-1] += " stale"
			}
		}
		if slices.Sort(got); strings.Join(got, ", ") != want {
			t.Errorf("%s:\n%s, want\n%s", when, strings.Join(got, ", "), want)
		}
	}
	is("found through it", "four-five, one-two kept, one-two-three-four-five kept, six-seven kept, three-four kept, two-three kept")
	back := s.Recall()
	is("the rules have their say", "four-five, one-two kept stale, one-two-three-four-five kept stale, six-seven kept stale, three-four kept stale, two-three kept stale")
	reg("two-three", "assignment", false)
	back()
	is("and after it", "four-five, one-two kept, one-two-three-four-five kept, six-seven kept, three-four kept, two-three")
	// One that a rule hides only where it stands is no secret of its own, but one
	// that the sandbox has put somewhere by its marker is, or that marker would
	// come to the user's file as it is.
	if _, err := s.Register("one-two", marker.Password, Origin{Source: SourceFile, Ref: "a.go", Rule: "assignment", Unmatched: true}); err != nil {
		t.Fatal(err)
	}
	s.MatchEverywhere(s.ID("three-four"), AsWord)
	if err := s.Exempt(whole); err != nil {
		t.Fatal(err)
	}
	is("the user says it is none", "four-five, six-seven kept, three-four, two-three")
}
