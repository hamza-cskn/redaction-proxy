package store

import (
	"errors"
	"maps"
	"slices"

	"redactproxy/internal/anycase"
)

// A plain word or a number is hidden where a rule finds it and nowhere else:
// matched in all text, a password "admin" makes a marker of every import of
// django.contrib.admin. But the sandbox has its marker, and can put it where no
// rule finds the value; git can take its line there. Such places are kept here.
// The value stays hidden at them, in whatever file they are, and in the rest of
// the files that hold or held one, but for what the sandbox reads there in
// clear all the same. Every other file stays as it is.
//
// A place is told by what stands around the value (detect's placeOf). Only sums
// of that are kept.

// Place is where a value stands in a text, by the sums of what is around it.
type Place struct {
	// Exact is of all that is looked at. 0: the text doesn't have that.
	Exact uint64
	// Telling are of parts of it that say enough to know the place in any file,
	// Near of those that do in the one that holds the value.
	Telling, Near []uint64
	// Loose are of what a line says by itself. In what git prints of a file
	// there is no more to go by.
	Loose []uint64
	// Glued are of the letters that the value touches, if any. "admin" is in
	// "phpmyadmin" too.
	Glued []uint64
}

// Seen says what becomes of a moved value at a place.
type Seen uint8

const (
	InClear Seen = iota // the sandbox reads it there
	ByFile              // hidden: the file holds the value at other places, and nobody knows this one
	ByPlace             // hidden: it was put there, or where a part of what is around it is the same
)

// mostPlaces is how many sums the store keeps for a value. A sandbox that puts
// it in more places than that has it matched everywhere (MatchEverywhere).
const mostPlaces = 1 << 17

// moved is what the store keeps of a value that was moved.
type moved struct {
	how   Matching
	files map[string]*places // by Origin.Ref, as anycase.Fold has it: git's name of a file can be the one that it had before
	// Those of all files together.
	hidden, shown map[uint64]bool
	size          int
}

type places struct {
	hidden, shown map[uint64]bool // the first are never among the second
}

// movedFile is places in the store's file.
type movedFile struct {
	Hidden Sums `json:"hidden,omitempty"`
	Shown  Sums `json:"shown,omitempty"`
}

type movedValue struct {
	How   Matching             `json:"how"`
	Files map[string]movedFile `json:"files"`
}

func newMoved(how Matching) *moved {
	return &moved{how: how, files: map[string]*places{}, hidden: map[uint64]bool{}, shown: map[uint64]bool{}}
}

func (m *moved) in(file string) *places {
	file = anycase.Fold(file)
	f := m.files[file]
	if f == nil {
		f = &places{map[uint64]bool{}, map[uint64]bool{}}
		m.files[file] = f
	}
	return f
}

func (m *moved) add(to, all map[uint64]bool, sum uint64) {
	if sum != 0 {
		to[sum], all[sum] = true, true
		m.size++
	}
}

// Move notes that the value with marker ID id is hidden at places of file where
// no rule finds it, and in whatever other file they are. how is how it stands
// there. It reports whether that is new, and false for ok if there are too many
// places already.
func (s *Store) Move(id, file string, how Matching, at ...Place) (new, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byID[id] == nil {
		return false, false
	}
	m := s.moved[id]
	if m == nil {
		m = newMoved(how)
		if s.moved == nil {
			s.moved = map[string]*moved{}
		}
		s.moved[id] = m
		s.matchers++
	} else if m.how < how {
		m.how, new = how, true
		s.matchers++
	}
	f := m.in(file)
	for _, pl := range at {
		for _, sum := range slices.Concat([]uint64{pl.Exact}, pl.Telling, pl.Near, pl.Loose, pl.Glued) {
			if sum == 0 || f.hidden[sum] {
				continue
			}
			if m.size >= mostPlaces {
				return new, false
			}
			m.add(f.hidden, m.hidden, sum)
			delete(f.shown, sum)
			new = true
		}
	}
	if new {
		s.moves++
		s.dirty = true
	}
	return new, true
}

// Holds reports whether file holds or held the value at a place that Move was
// called for.
func (s *Store) Holds(id, file string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.moved[id] != nil && s.moved[id].holds(file)
}

func (m *moved) holds(file string) bool {
	f := m.files[anycase.Fold(file)]
	return f != nil && len(f.hidden) > 0
}

// Show notes that the sandbox reads a moved value in clear at places of file.
func (s *Store) Show(id, file string, at ...Place) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.moved[id]
	if m == nil {
		return
	}
	f := m.in(file)
	for _, pl := range at {
		for _, sum := range slices.Concat([]uint64{pl.Exact}, pl.Telling, pl.Near, pl.Loose) {
			if !f.hidden[sum] && !f.shown[sum] && m.size < 2*mostPlaces { // beyond, it is hidden from the next run on
				m.add(f.shown, m.shown, sum)
				s.dirty = true
			}
		}
	}
}

// LostFile stands for one that the sandbox doesn't have: another branch has it,
// or it is gone. The user can have copied a line into it.
const LostFile = "\x00lost"

// SeenAt says what becomes of the value with marker ID id at a place of file. ""
// is a file that nobody can name.
func (s *Store) SeenAt(id, file string, at Place) Seen {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.moved[id]
	if m == nil {
		return InClear
	}
	has := func(sums []uint64, in map[uint64]bool) bool {
		return slices.ContainsFunc(sums, func(sum uint64) bool { return in[sum] })
	}
	f := m.files[anycase.Fold(file)]
	if f == nil {
		f = &places{}
	}
	switch {
	case f.shown[at.Exact]:
		return InClear
	case m.hidden[at.Exact], slices.ContainsFunc(at.Telling, func(sum uint64) bool { return m.hidden[sum] && !f.shown[sum] }):
		return ByPlace
	case file == LostFile && has(at.Loose, m.hidden) && !has(at.Loose, m.shown):
		return ByFile
	case file != "" && !m.holds(file), m.shown[at.Exact], at.Glued != nil && !has(at.Glued, m.hidden):
		return InClear
	case at.Near != nil && has(at.Near, m.hidden):
		return ByPlace
	case at.Near != nil && has(at.Near, m.shown), at.Near == nil && has(at.Loose, m.shown) && !has(at.Loose, m.hidden):
		return InClear
	}
	return ByFile
}

// MovedVersion changes with what Moved returns.
func (s *Store) MovedVersion() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.matchers
}

// Moved returns the values that were moved, each as its places have it matched
// (Entry.Everywhere), and the version of them.
func (s *Store) Moved() ([]Entry, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Entry
	for id, m := range s.moved {
		e := *s.byID[id]
		e.Containers, e.Everywhere, e.Stale = slices.Clone(e.Containers), m.how, false
		out = append(out, e)
	}
	return out, s.matchers
}

// Moves changes with every place where a value is hidden from then on (Move).
func (s *Store) Moves() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.moves
}

// unmove forgets the places of the value with marker ID id: it is no secret, or
// matched everywhere. s.mu is held.
func (s *Store) unmove(id string) {
	if s.moved[id] != nil {
		delete(s.moved, id)
		s.matchers++
	}
}

// SetMoved notes that the sandbox put the value with marker ID id, one that is
// matched everywhere, by its marker where no rule finds it. When the line is gone
// that a rule finds it in, nothing but this store knows it, so a reset takes it
// over (Carry).
func (s *Store) SetMoved(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.byID[id]; e != nil && !e.Moved {
		e.Moved, s.dirty = true, true
	} else if i, ok := s.largeAt[largeKey{id: id}]; ok && !s.large[i].Moved {
		s.large[i].Moved, s.dirty = true, true
	}
}

// onlyHere reports whether nothing but this store says that e is a secret where
// the sandbox put it, by its marker.
func (s *Store) onlyHere(e *Entry) bool {
	return e.Moved && !e.Stale || e.Everywhere != 0 || s.moved[e.ID] != nil
}

// Carried returns how many values Carry would take over from s.
func (s *Store) Carried() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, e := range s.byID {
		if s.onlyHere(e) {
			n++
		}
	}
	for _, l := range s.large {
		if l.Moved && !l.Stale {
			n++
		}
	}
	return n
}

// Carry takes over from another store with the same key what nothing else knows:
// the values that the sandbox put where no rule finds them, and those places, and
// the hosts that it named (hosts.go). It returns how many values these are.
func (s *Store) Carry(from *Store) int {
	from.mu.RLock()
	defer from.mu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, e := range from.byID {
		if !from.onlyHere(e) {
			continue
		}
		c := *e
		c.Containers, c.InSandbox, c.earlier = nil, false, true
		s.byID[id] = &c
		if places := from.moved[id]; places != nil {
			if s.moved == nil {
				s.moved = map[string]*moved{}
			}
			s.moved[id] = places
		}
		n++
	}
	for _, l := range from.large {
		if l.Moved && !l.Stale {
			l.InSandbox = false
			s.addLarge(l)
			n++
		}
	}
	s.rules = from.rules                // others will ask about them (SetRules)
	s.ran, s.gone = from.ran, from.gone // what a sandbox wrote is no word of the user's
	s.watched, s.named = from.watched, maps.Clone(from.named)
	s.version++
	s.base, s.learned, s.dirty = s.version, nil, true
	s.matchers++
	return n
}

// Share says that this sandbox has the marker of the value with marker ID id
// (InScope), as Register does of one that it finds.
func (s *Store) Share(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.byID[id]; e != nil && !slices.Contains(e.Containers, s.container) {
		e.Containers, s.dirty = append(e.Containers, s.container), true
	}
}

func (s *Store) loadMoved(values map[string]movedValue) error {
	for id, v := range values {
		if s.byID[id] == nil {
			return errors.New("store: corrupted contents")
		}
		m := newMoved(v.How)
		for file, sums := range v.Files {
			f := m.in(file)
			for _, sum := range sums.Hidden {
				m.add(f.hidden, m.hidden, sum)
			}
		}
		for file, sums := range v.Files {
			f := m.in(file)
			for _, sum := range sums.Shown {
				if !f.hidden[sum] { // an older version had Readme.md and README.md for two
					m.add(f.shown, m.shown, sum)
				}
			}
		}
		if s.moved == nil {
			s.moved = map[string]*moved{}
		}
		s.moved[id] = m
	}
	return nil
}

func (s *Store) movedValues() map[string]movedValue {
	sums := func(of map[uint64]bool) Sums { return slices.Sorted(maps.Keys(of)) }
	out := map[string]movedValue{}
	for id, m := range s.moved {
		v := movedValue{How: m.how, Files: map[string]movedFile{}}
		for file, f := range m.files {
			v.Files[file] = movedFile{sums(f.hidden), sums(f.shown)}
		}
		out[id] = v
	}
	return out
}
