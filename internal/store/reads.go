package store

import (
	"crypto/sha256"
	"slices"
	"strings"
)

// A URL has its password in escapes, postgres://app:Zq7%2FkP2m@db, and .env has the same
// password as it is. To a program they are one: it takes the escapes off when it reads the
// URL. So the text in a URL is an entry like any other, known in all text and with a marker
// of its own, and it says which entry a program has when it has read it (Entry.Reads).
// What the user decided of one holds for the other: where it may go, and that it is no
// secret.

// ReadAs says that a URL has the value with marker ID id as its password, and that a
// program which reads the URL has the one with the ID as then: the same, if the URL has no
// escapes where others would. What was said first holds.
func (s *Store) ReadAs(id, as string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.byID[id]; e != nil && e.Reads == "" && s.byID[as] != nil {
		e.Reads = as
		s.noteText(e)
		s.dirty = true
	}
}

// InURLs returns how the password with marker ID id stands in URLs, as far as the store
// was told (ReadAs), in order.
func (s *Store) InURLs(id string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, t := range s.texts[id] {
		out = append(out, s.byID[t].Value)
	}
	if e := s.byID[id]; e != nil && e.Reads == id {
		out = append(out, e.Value)
	}
	slices.Sort(out)
	return out
}

// Alike returns the marker IDs of the password that the one with marker ID id is, itself
// first: as a program reads it, and as URLs have it.
func (s *Store) Alike(id string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.alike(id)
}

// noteText notes e by the entry that it is read as. s.mu is held.
func (s *Store) noteText(e *Entry) {
	if e.Reads == "" || e.Reads == e.ID {
		return
	}
	if s.texts == nil {
		s.texts = map[string][]string{}
	}
	s.texts[e.Reads] = append(s.texts[e.Reads], e.ID)
}

// alike returns the marker IDs of the password that id is one of, itself first. s.mu is
// held.
func (s *Store) alike(id string) []string {
	ids := append([]string{id}, s.texts[id]...)
	if e := s.byID[id]; e != nil && e.Reads != "" && e.Reads != id {
		ids = append(ids, e.Reads)
		for _, t := range s.texts[e.Reads] {
			if t != id {
				ids = append(ids, t)
			}
		}
	}
	return ids
}

// copyOf is e for who asks. s.mu is held.
func (s *Store) copyOf(e *Entry) Entry {
	c := *e
	c.Containers = slices.Clone(e.Containers)
	if r := s.byID[e.Reads]; r != nil {
		c.read = r.Value
	} else if len(s.texts[e.ID]) > 0 { // it is what a program reads already
		c.read = e.Value
	}
	return c
}

// exemptEntry takes e out for Exempt, with the pieces of it that were found in other text,
// and keeps it out. s.mu is held.
func (s *Store) exemptEntry(e *Entry) {
	for _, piece := range s.byID {
		if ofAnother(piece.Rule) && piece != e && piece.byRules() && strings.Contains(e.Value, piece.Value) {
			s.drop(piece.ID)
		}
	}
	s.exemptHash(sha256.Sum256([]byte(e.Value)))
	s.drop(e.ID)
}

func (s *Store) exemptHash(hash [32]byte) {
	if s.exempt == nil {
		s.exempt = map[[32]byte]bool{}
	}
	s.exempt[hash] = true
}
