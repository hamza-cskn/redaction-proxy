package store

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// A large value is kept as its sums: over a restart, once, and as no entry.
func TestLarge(t *testing.T) {
	path, key := filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32)
	open := func() *Store {
		s, err := Open(path, key, "c1")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	v, asked := testkit.Entropy(9000, 1), 0
	sums := func(n ...uint64) func() Sums {
		return func() Sums {
			asked++
			return n
		}
	}
	version := s.Version()
	s.RegisterLarge(v, marker.Password, false, Origin{Source: SourceFile, Ref: "a", Rule: "r"}, sums(3, 1<<63+7))
	s.RegisterLarge(v, marker.Token, false, Origin{Source: SourceResponse, Ref: "b", InSandbox: true}, sums(9))
	if asked != 1 || s.Version() != version+1 {
		t.Errorf("sums asked for %d times, %d new versions", asked, s.Version()-version)
	}
	// Text that reads as such is remembered, and matches nothing.
	s.RegisterLarge(v+"x", marker.Token, false, Origin{}, sums())
	if s.Version() != version+1 {
		t.Error("a value without sums is a new version")
	}
	// What nobody judged is found by a rule in the end.
	s.RegisterLarge(v+"y", marker.Token, true, Origin{}, sums(4))
	if _, ok := s.Facts(s.ID(v + "y")); ok {
		t.Error("what nobody judged is a known value")
	}
	s.RegisterLarge(v+"y", marker.Token, false, Origin{}, sums(4, 5))
	if _, ok := s.Facts(s.ID(v + "y")); !ok {
		t.Error("judged, it is none")
	}
	if _, err := s.Register("an-entry-1", marker.Token, Origin{}); err != nil {
		t.Fatal(err)
	}
	if es, _, ok := s.Since(version); !ok || len(es) != 1 || es[0].Value != "an-entry-1" {
		t.Errorf("learned: %+v, %v", es, ok)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); bytes.Contains(b, []byte(v[:20])) || len(b) > 4000 {
		t.Errorf("%d bytes on disk", len(b))
	}
	sumKey := s.SumKey()
	for _, s := range []*Store{s, open()} {
		ls, _ := s.Larges(0, 0)
		last, ok := s.Larges(3, s.Version())
		if len(ls) != 4 || !slices.Equal(ls[0].Sums, Sums{3, 1<<63 + 7}) || len(ls[1].Sums) != 0 || !ls[2].Unjudged || !ok || len(last) != 1 {
			t.Errorf("large values: %+v", ls)
		}
		e, ok := s.Facts(s.ID(v))
		if !ok || e.Type != marker.Password || e.Source != SourceFile || e.Ref != "a" || e.Rule != "r" || !e.InSandbox || e.Value != "" {
			t.Errorf("facts: %+v, %v", e, ok)
		}
		if _, ok := s.InScope(s.ID(v)); ok || s.Registered(s.ID(v)) || len(s.Entries()) != 1 {
			t.Error("it is an entry")
		}
		if s.SumKey() != sumKey || sumKey == 0 {
			t.Error("another key")
		}
	}
	other, err := Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{6}, 32), "c1")
	if err != nil || other.SumKey() == sumKey {
		t.Errorf("another store has the same key: %v", err)
	}
}

// The user can say of a large value that it is no secret: for good, and
// without a change to what is known of the others.
func TestLargeExempted(t *testing.T) {
	path, key := filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32)
	open := func() *Store {
		s, err := Open(path, key, "c1")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	v, w := testkit.Entropy(9000, 3), testkit.Entropy(9000, 4)
	for i, r := range []struct {
		value    string
		unjudged bool
	}{{v, false}, {v, true}, {w, false}} {
		s.RegisterLarge(r.value, marker.Token, r.unjudged, Origin{}, func() Sums { return Sums{uint64(i + 1)} })
	}
	known := s.Version()
	if err := s.Exempt(s.ID(v)); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Since(known); ok {
		t.Error("a matcher of before the change goes on")
	}
	if ls, ok := s.Larges(2, known); ok || len(ls) != 3 || len(ls[0].Sums)+len(ls[1].Sums) != 0 || !slices.Equal(ls[2].Sums, Sums{3}) {
		t.Errorf("large values: %+v", ls)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Store{s, open()} {
		if _, ok := s.Facts(s.ID(v)); ok || !s.Exempted(v) || s.Exempt(s.ID(v)) == nil {
			t.Error("it is still known")
		}
		if _, ok := s.Facts(s.ID(w)); !ok || s.Exempted(w) {
			t.Error("the other one isn't known")
		}
	}
	s = open()
	s.RegisterLarge(w, marker.Token, false, Origin{InSandbox: true}, nil)
	ls, _ := s.Larges(0, 0)
	if e, ok := s.Facts(s.ID(w)); !ok || !e.InSandbox || len(ls) != 1 {
		t.Errorf("after a restart: %+v, %v, %d large values", e, ok, len(ls))
	}
}

func TestSumsAsText(t *testing.T) {
	for _, s := range []Sums{{}, {0}, {1, 1<<64 - 1, 1 << 40}} {
		b, err := s.MarshalText()
		var got Sums
		if err != nil || got.UnmarshalText(b) != nil || !slices.Equal(got, s) {
			t.Errorf("%v: %q, %v", s, b, got)
		}
	}
	for _, bad := range []string{"AAAA", "?", "AAAAAAAAAAA"} {
		if new(Sums).UnmarshalText([]byte(bad)) == nil {
			t.Errorf("%q is taken", bad)
		}
	}
}
