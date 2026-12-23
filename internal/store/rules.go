package store

import (
	"slices"

	"redactproxy/internal/marker"
)

// The rules change with the program, and what one of them took for a secret by
// mistake is in the store. As a known value it would go on being replaced in
// all text, whatever the rules of today say. So the store says which rules
// wrote it, and what only others than these found is stale until these find it
// too: it is matched nowhere. Its marker and its stand-in go on standing for
// it, since files, git and the agent's session are full of them.

// SetRules says which rules the store is read and written by from now on. What
// nothing but others found becomes stale (Entry.Stale), and is returned with
// what was already. What was registered since the store was opened is not: the
// user declared it, or these rules found it.
func (s *Store) SetRules(id string) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rules == id {
		return nil
	}
	s.rules = id
	if len(s.byID)+len(s.large) == 0 {
		return nil
	}
	var out []Entry
	for _, e := range s.byID {
		if !e.earlier || !e.byRules() {
			continue
		}
		e.Stale = true
		c := *e
		c.Containers = slices.Clone(e.Containers)
		out = append(out, c)
	}
	for i := range s.large {
		s.large[i].Stale = s.large[i].ID != ""
	}
	// Since tells of values that came, not of those that left.
	s.version++
	s.base, s.learned, s.dirty = s.version, nil, true
	return out
}

// Renew says that the rules of today take the stale values with these marker
// IDs for secrets by themselves, wherever they stand.
func (s *Store) Renew(ids ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		if e := s.byID[id]; e != nil && e.Stale {
			e.Stale = false
			s.learn(id)
		}
	}
}

// byRules reports whether nothing but rules says that e is a secret: neither
// the user, who declared it or gave it as a vendor's key, nor the sandbox,
// which put its marker where no rule finds it (MatchEverywhere). What discover
// found is declared by its type alone.
func (e *Entry) byRules() bool {
	declared := e.Declared || e.Type == marker.Declared && e.Rule != "discover"
	return !declared && e.Rule != "vendor-key" && e.Everywhere == 0
}
