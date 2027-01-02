package store

import (
	"slices"

	"redactproxy/internal/marker"
)

// Returned is a value that the user said is no secret (Exempt), and the marker that stood
// for it. The proxy has written that marker into files of the user's, where the sandbox
// wrote the value or the marker: these get the value back (fsproj). So it is kept, as
// every value is while it is one.
type Returned struct {
	ID    string      `json:"id"`
	Type  marker.Type `json:"type"`
	Value string      `json:"value"`
}

// returns notes that e is no secret any more. s.mu is held.
func (s *Store) returns(e *Entry) {
	if e.Value != "" {
		s.returned = append(s.returned, Returned{ID: e.ID, Type: e.Type, Value: e.Value})
	}
}

// Returned returns the values that the user said are no secrets, in the order in which
// they said so.
func (s *Store) Returned() []Returned {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.returned)
}
