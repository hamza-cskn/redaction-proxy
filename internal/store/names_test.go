package store

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
)

// A value that only guesses speak for and that is a name in the code is
// Unmatched, whatever guess finds it again, until something else says that
// it is a secret.
func TestNames(t *testing.T) {
	guess, sure := Origin{Source: SourceFile, Guess: true}, Origin{Source: SourceFile}
	name := map[string]marker.Type{"time.Local": marker.Hostname}
	type step func(s *Store)
	reg := func(o Origin) step {
		return func(s *Store) {
			if _, err := s.Register("time.Local", marker.Hostname, o); err != nil {
				t.Fatal(err)
			}
		}
	}
	names := func(s *Store) { s.Names(name, sure) }
	settle := func(s *Store) { s.Settle() }
	for _, c := range []struct {
		what    string
		steps   []step
		matched bool
	}{
		{"a guess", []step{reg(guess)}, true},
		{"a guess, then a name", []step{reg(guess), names}, false},
		{"a name, then a guess", []step{names, reg(guess)}, false},
		{"a guess on both sides of the name", []step{reg(guess), names, reg(guess)}, false},
		{"evidence before", []step{reg(sure), names}, true},
		{"evidence before, and a guess", []step{reg(sure), reg(guess), names}, true},
		{"evidence after a guess", []step{reg(guess), reg(sure), names}, true},
		{"evidence after", []step{names, reg(sure)}, true},
		{"evidence after, and a guess", []step{names, reg(sure), reg(guess)}, true},
		// The sandbox could have put it into the code itself.
		{"a guess, then the sandbox runs", []step{reg(guess), settle, names}, true},
		{"a name after the sandbox started", []step{settle, names, reg(guess)}, true},
		{"a name, then the sandbox runs", []step{reg(guess), names, settle, reg(guess)}, false},
	} {
		path, key := filepath.Join(t.TempDir(), "store.bin"), make([]byte, 32)
		s, err := Open(path, key, "c")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range c.steps {
			f(s)
		}
		if e, ok := s.Find("time.Local"); !ok || e.Unmatched == c.matched {
			t.Errorf("%s: %v %+v", c.what, ok, e)
		}
		// The next run reads the same, and leaves what the sandbox had the
		// marker of as it was.
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		if s, err = Open(path, key, "c"); err != nil {
			t.Fatal(err)
		}
		if e, ok := s.Find("time.Local"); !ok || e.Unmatched == c.matched {
			t.Errorf("%s, opened again: %v %+v", c.what, ok, e)
		}
		reg(guess)(s)
		if e, _ := s.Find("time.Local"); e.Unmatched == c.matched {
			t.Errorf("%s, opened again, and a guess: %+v", c.what, e)
		}
	}
}

// Names reports which values were matched until then: what holds their
// markers is redacted again.
func TestNamesReportsWhatChanged(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := s.Register("time.Local", marker.Hostname, Origin{Source: SourceFile, Guess: true})
	s.Register("sunshine", marker.Password, Origin{Source: SourceFile, Guess: true, Unmatched: true})
	s.Register("6.hours", marker.Declared, Origin{Source: SourceFile})
	v := s.Version()
	ids := s.Names(map[string]marker.Type{"time.Local": marker.Hostname, "sunshine": marker.Password, "6.hours": marker.Password, "opts.Args": marker.Password}, Origin{Source: SourceFile})
	if len(ids) != 1 || marker.Format(marker.Hostname, ids[0]) != mk {
		t.Errorf("changed: %v, want the ID of %s", ids, mk)
	}
	// Whoever follows the store has to read all of it: a value left.
	if _, _, ok := s.Since(v); ok || s.Version() == v {
		t.Error("the store says that nothing left it")
	}
	if e, ok := s.Find("opts.Args"); !ok || !e.Unmatched {
		t.Errorf("a name no guess found yet: %v %+v", ok, e)
	}
}

// MatchEverywhere holds from then on, whatever is found or read later and in
// the next run too, until the user says that the value is no secret.
func TestMatchEverywhere(t *testing.T) {
	guess, sure := Origin{Source: SourceFile, Guess: true}, Origin{Source: SourceFile}
	const value = "time.Local"
	path, key := filepath.Join(t.TempDir(), "store.bin"), make([]byte, 32)
	s, err := Open(path, key, "c")
	if err != nil {
		t.Fatal(err)
	}
	reg := func() string {
		if _, err := s.Register(value, marker.Hostname, guess); err != nil {
			t.Fatal(err)
		}
		e, _ := s.Find(value)
		return e.ID
	}
	names := func() { s.Names(map[string]marker.Type{value: marker.Hostname}, sure) }
	id := reg()
	names()
	v := s.Version()
	raised := s.MatchEverywhere(id, AsWord)
	news, _, ok := s.Since(v)
	if !raised || !ok || !slices.ContainsFunc(news, func(e Entry) bool { return e.ID == id && e.Everywhere == AsWord }) {
		t.Errorf("raised %v; since then: %v %+v", raised, ok, news)
	}
	if s.MatchEverywhere(id, AsWord) || s.MatchEverywhere(strings.Repeat("0", len(id)), AsWord) {
		t.Error("a second time, or a value the store doesn't have, is news")
	}
	if !s.MatchEverywhere(id, AsBytes) || s.MatchEverywhere(id, AsWord) {
		t.Error("by its bytes is more than as a word")
	}
	for _, when := range []string{"in the same run", "in the next one"} {
		reg()
		names()
		if e, _ := s.Find(value); e.Everywhere != AsBytes || e.Unmatched {
			t.Errorf("%s: %+v", when, e)
		}
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		if s, err = Open(path, key, "c"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Exempt(id); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find(value); ok || !s.Exempted(value) {
		t.Error("still a secret after the user said it is none")
	}
}

// A word that the code has as a name is matched nowhere, though more than a guess says
// that it is a secret, until the user declares it.
func TestWords(t *testing.T) {
	const v = "sunshine"
	type step func(s *Store)
	reg := func(typ marker.Type, o Origin) step {
		return func(s *Store) {
			o.Source = SourceFile
			if _, err := s.Register(v, typ, o); err != nil {
				t.Fatal(err)
			}
		}
	}
	found, rule, guess := reg(marker.Declared, Origin{Rule: "discover"}), reg(marker.Password, Origin{Rule: "secret-heavy-line"}), reg(marker.Password, Origin{Guess: true})
	user := reg(marker.Declared, Origin{Ref: "declared"})
	words := func(s *Store) { s.Words([]string{v}) }
	names := func(s *Store) { s.Names(map[string]marker.Type{v: marker.Password}, Origin{Source: SourceFile}) }
	settle := func(s *Store) { s.Settle() }
	launch := func(s *Store) { s.settled = false } // the next one
	known := reg(marker.Declared, Origin{Rule: "known-value"})
	for _, c := range []struct {
		what    string
		steps   []step
		matched bool
	}{
		{"found, seen again, and a word", []step{found, known, words, known}, false},
		{"found", []step{found}, true},
		{"found, and a word", []step{found, words}, false},
		{"found again, by a rule and by the next launch", []step{found, words, settle, rule, launch, found}, false},
		{"by a rule first, then by discover", []step{rule, words, settle, launch, found, words}, false},
		{"by a rule and by discover, then a word", []step{rule, found, words}, false},
		{"a word that nobody found", []step{words, found}, true},
		{"the sandbox had its marker", []step{found, settle, launch, words}, true},
		{"it was a name before, by a guess", []step{guess, names, settle, launch, found, words}, false},
		{"declared by the user", []step{user, words}, true},
		{"declared by the user after it was found", []step{found, user, words}, true},
		{"declared by the user after it was a word", []step{found, words, user, words}, true},
		{"as a word for all text", []step{found, func(s *Store) { e, _ := s.Find(v); s.MatchEverywhere(e.ID, AsWord) }, words}, true},
	} {
		path, key := filepath.Join(t.TempDir(), "store.bin"), make([]byte, 32)
		s, err := Open(path, key, "c")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range c.steps {
			f(s)
		}
		if e, ok := s.Find(v); !ok || e.Unmatched == c.matched || s.Named(v) {
			t.Errorf("%s: %v %+v", c.what, ok, e)
		}
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		if s, err = Open(path, key, "c"); err != nil {
			t.Fatal(err)
		}
		if e, ok := s.Find(v); !ok || e.Unmatched == c.matched {
			t.Errorf("%s, opened again: %v %+v", c.what, ok, e)
		}
	}
}
