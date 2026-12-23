package store

import (
	"path/filepath"
	"testing"

	"redactproxy/internal/marker"
)

// A value that was moved is hidden at its places in every file, and in the
// files that hold it at those that nobody knows. What a file shows is shown.
func TestSeenAt(t *testing.T) {
	file := filepath.Join(t.TempDir(), "store.bin")
	open := func() *Store {
		s, err := Open(file, key(1), "c")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	mk, err := s.Register("sunshine", marker.Password, Origin{Source: SourceFile, Ref: "a", Unmatched: true})
	if err != nil {
		t.Fatal(err)
	}
	id := marker.FindAll(mk)[0].ID
	none := Place{Exact: 1, Near: []uint64{0}}
	if s.Show(id, "a", none); s.SeenAt(id, "a", none) != InClear || s.Holds(id, "a") {
		t.Error("a value that was not moved")
	}
	version, moves := s.MovedVersion(), s.Moves()
	hidden := Place{1, []uint64{2, 3}, []uint64{0, 4, 5}, []uint64{6, 7}, []uint64{8}}
	if isNew, ok := s.Move(id, "a", AsWord, hidden); !isNew || !ok || s.MovedVersion() == version || s.Moves() == moves {
		t.Error("a first place is not new")
	}
	version, moves = s.MovedVersion(), s.Moves()
	if isNew, ok := s.Move(id, "a", AsWord, hidden); isNew || !ok || s.MovedVersion() != version || s.Moves() != moves {
		t.Error("the same place is new")
	}
	s.Show(id, "a", Place{21, []uint64{22}, []uint64{0, 24}, []uint64{26}, nil})
	s.Show(id, "d", Place{1, []uint64{2}, []uint64{0, 4}, []uint64{6}, nil})
	s.Show(id, "a", hidden) // hidden is hidden
	if !s.Holds(id, "a") || s.Holds(id, "d") {
		t.Error("the files that hold it")
	}
	near := func(sums ...uint64) []uint64 { return append([]uint64{0}, sums...) }
	for range 2 {
		for _, c := range []struct {
			what, file string
			at         Place
			want       Seen
		}{
			{"the place", "a", hidden, ByPlace},
			{"it in another file", "c", hidden, ByPlace},
			{"it in a file with no name", "", hidden, ByPlace},
			{"a part that tells it", "c", Place{Exact: 99, Telling: []uint64{98, 3}, Near: near()}, ByPlace},
			{"a part that doesn't, in another file", "c", Place{Exact: 99, Telling: []uint64{98}, Near: near(4), Loose: []uint64{6}}, InClear},
			{"a part that doesn't, in the file", "a", Place{Exact: 99, Telling: []uint64{98}, Near: near(4)}, ByPlace},
			{"one that nobody knows, in the file", "a", Place{Exact: 99, Near: near(98)}, ByFile},
			{"one that nobody knows", "c", Place{Exact: 99, Near: near(98)}, InClear},
			{"what the file shows", "a", Place{Exact: 21, Near: near()}, InClear},
			{"a part of that", "a", Place{Exact: 99, Near: near(24)}, InClear},
			{"parts of both", "a", Place{Exact: 99, Near: near(24, 4)}, ByPlace},
			{"what another file shows", "a", Place{Exact: 21, Near: near(4)}, InClear},
			{"what it hides and another one shows", "a", Place{Exact: 1, Near: near()}, ByPlace},
			{"what it shows and another one hides", "d", Place{Exact: 1, Telling: []uint64{2}, Near: near()}, InClear},
			{"a part of that, the rest is new", "d", Place{Exact: 99, Telling: []uint64{98, 2}, Near: near()}, InClear},
			{"with another part that is hidden", "d", Place{Exact: 99, Telling: []uint64{3, 2}, Near: near()}, ByPlace},
			{"in other letters", "a", Place{Exact: 99, Near: near(), Glued: []uint64{97}}, InClear},
			{"in the same letters", "a", Place{Exact: 99, Near: near(), Glued: []uint64{8}}, ByFile},
			{"a line alone", "a", Place{Loose: []uint64{7}}, ByFile},
			{"one that nobody knows, alone", "a", Place{Loose: []uint64{97}}, ByFile},
			{"one that the file shows, alone", "a", Place{Loose: []uint64{26}}, InClear},
			{"one that it shows and hides, alone", "a", Place{Loose: []uint64{6}}, ByFile},
			{"a line alone, in another file", "c", Place{Loose: []uint64{7}}, InClear},
			{"a line alone, in a file with no name", "", Place{Loose: []uint64{97}}, ByFile},
		} {
			if got := s.SeenAt(id, c.file, c.at); got != c.want {
				t.Errorf("%s: %v, want %v", c.what, got, c.want)
			}
		}
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		s = open()
		if got, _ := s.Moved(); len(got) != 1 || got[0].Value != "sunshine" || got[0].Everywhere != AsWord {
			t.Errorf("the values that were moved: %+v", got)
		}
	}
	if e, _ := s.Lookup(id); !e.Unmatched || e.Everywhere != 0 {
		t.Errorf("the value itself: %+v", e)
	}
}

// The places go with the value: when it is no secret, and when it is matched
// everywhere.
func TestMovedValueIsForgotten(t *testing.T) {
	for name, end := range map[string]func(s *Store, id string) bool{
		"no secret":  func(s *Store, id string) bool { return s.Exempt(id) == nil },
		"everywhere": func(s *Store, id string) bool { return s.MatchEverywhere(id, AsWord) },
	} {
		file := filepath.Join(t.TempDir(), "store.bin")
		s, err := Open(file, key(1), "c")
		if err != nil {
			t.Fatal(err)
		}
		mk, err := s.Register("sunshine", marker.Password, Origin{Source: SourceFile, Ref: "a", Unmatched: true})
		if err != nil {
			t.Fatal(err)
		}
		id, at := marker.FindAll(mk)[0].ID, Place{Exact: 1}
		s.Move(id, "a", AsWord, at)
		version := s.MovedVersion()
		if !end(s, id) || s.MovedVersion() == version {
			t.Errorf("%s: not done", name)
		}
		for range 2 {
			if got, _ := s.Moved(); len(got) != 0 || s.SeenAt(id, "a", at) != InClear || s.Holds(id, "a") {
				t.Errorf("%s: the place is still known", name)
			}
			if err := s.Flush(); err != nil {
				t.Fatal(err)
			}
			if s, err = Open(file, key(1), "c"); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
}

// The store doesn't grow without end by a sandbox that puts a value in ever new
// places: Move says so, and the value is matched everywhere then.
func TestTooManyPlaces(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store.bin"), key(1), "c")
	if err != nil {
		t.Fatal(err)
	}
	mk, err := s.Register("sunshine", marker.Password, Origin{Source: SourceFile, Ref: "a", Unmatched: true})
	if err != nil {
		t.Fatal(err)
	}
	id, n := marker.FindAll(mk)[0].ID, uint64(0)
	for ok := true; ok; n++ {
		if _, ok = s.Move(id, "a", AsWord, Place{Exact: n + 1}); n > mostPlaces {
			t.Fatal("no end")
		}
	}
	if n != mostPlaces+1 {
		t.Errorf("%d places", n)
	}
	if isNew, ok := s.Move(id, "a", AsWord, Place{Exact: 1}); isNew || !ok {
		t.Error("a place that is known is one too many")
	}
	for i := range uint64(2 * mostPlaces) {
		s.Show(id, "b", Place{Exact: 1<<40 + i})
	}
	if got := s.moved[id].size; got != 2*mostPlaces {
		t.Errorf("%d sums", got)
	}
}
