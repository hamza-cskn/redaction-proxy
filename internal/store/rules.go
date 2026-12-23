package store

import (
	"slices"
	"strings"

	"redactproxy/internal/marker"
)

// The rules change with the program, and what one of them took for a secret by
// mistake is in the store. As a known value it would go on being replaced in
// all text, whatever the rules of today say. So the store says which rules
// wrote it, and what only others than these found is stale until these find it
// too: it is matched nowhere. Its marker and its stand-in go on standing for
// it, since files, git and the agent's session are full of them.
//
// That these rules didn't find it can also mean that what tells is gone from its
// place: the line with a password's name. Who took it away may be the sandbox,
// which then waits for the next version and reads the value in a sentence about
// it. So a value stays known that these rules would hide in all text, if they
// were shown it (Keep).

// SetRules says which rules the store is read and written by from now on. What
// nothing but others found becomes stale (Entry.Stale), and is returned with
// what was already, for Keep and Renew. What was registered since the store was
// opened is not: the user declared it, or these rules found it. A value too
// large to be an entry is no word, number or name, and stays known if a rule
// found it.
func (s *Store) SetRules(id string) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rules == id {
		return nil
	}
	unasked := s.rules == "" // it is from before there were Names
	s.rules = id
	if len(s.byID)+len(s.large) == 0 {
		return nil
	}
	var out []Entry
	for _, e := range s.byID {
		if !e.earlier || !e.byRules() {
			continue
		}
		e.Stale, e.Kept, e.Again = true, false, unasked
		c := *e
		c.Containers = slices.Clone(e.Containers)
		out = append(out, c)
	}
	for i := range s.large {
		s.large[i].Stale = s.large[i].Unjudged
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

// Keep says that the rules of today would hide the stale value with this marker
// ID in all text, once they were shown it. guess says that those who found it
// only guessed (Origin.Guess).
func (s *Store) Keep(id string, guess bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.byID[id]; e != nil && e.Stale {
		e.Stale, e.Kept, e.Guess = false, true, guess
		s.learn(id)
	}
}

// Recall lets the rules of today have their say first: until back is called,
// what is only kept is matched nowhere, as if nobody had found it. Then it is
// known again, unless they found it themselves by then, and is a value that was
// learned just now, for whoever looks at what they left in clear.
func (s *Store) Recall() (back func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept []*Entry
	for _, e := range s.byID {
		if e.Kept {
			e.Stale = true
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		return func() {}
	}
	s.version++
	s.base, s.learned, s.dirty = s.version, nil, true
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, e := range kept {
			if e.Kept && s.byID[e.ID] == e && (e.Stale || e.Unmatched) {
				e.Stale, e.Unmatched = false, false
				s.learn(e.ID)
			}
		}
	}
}

// ofAnother reports whether rule finds a value through another one that is known:
// a piece of it, or the same in another form.
func ofAnother(rule string) bool { return strings.HasPrefix(rule, "known-value") }

// byRules reports whether nothing but rules says that e is a secret: neither
// the user, who declared it or gave it as a vendor's key, nor the sandbox,
// which put its marker where no rule finds it (MatchEverywhere). What discover
// found is declared by its type alone.
func (e *Entry) byRules() bool {
	declared := e.Declared || e.Type == marker.Declared && e.Rule != "discover"
	return !declared && e.Rule != "vendor-key" && e.Everywhere == 0
}
