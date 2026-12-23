package store

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"

	"redactproxy/internal/marker"
)

// Large is what the store keeps of a value too large to be an entry
// (detect.apply): not its text, which no marker stands for and a matcher of
// known values takes megabytes for, but keyed sums of its pieces. By them
// detect knows the text again where nothing around it says what it is.
type Large struct {
	ID        string      `json:"id"` // Store.ID of its text
	Type      marker.Type `json:"type"`
	Source    Source      `json:"source"`
	Ref       string      `json:"ref,omitempty"`
	Rule      string      `json:"rule,omitempty"`
	InSandbox bool        `json:"in_sandbox,omitempty"`
	Foreign   bool        `json:"foreign,omitempty"` // Entry.Foreign
	// Unjudged: no rule took the text itself for a secret, it was too much to
	// judge, say. It is hidden again where it stands, and is no known value:
	// egress doesn't refuse it, and nobody is told of it.
	Unjudged bool `json:"unjudged,omitempty"`
	// Hash is the hex SHA-256 of its text: what Exempt goes by.
	Hash string `json:"hash,omitempty"`
	// Sums are the sums of its pieces. Text that reads as such has none.
	Sums Sums `json:"sums,omitempty"`
	// Learned is the store's version that brought the value (Entry.Learned).
	Learned uint64 `json:"-"`
	Stale   bool   `json:"stale,omitempty"` // Entry.Stale
	Moved   bool   `json:"moved,omitempty"` // Entry.Moved
}

// Sums are written as one string: as numbers they take twice the room.
type Sums []uint64

func (s Sums) MarshalText() ([]byte, error) {
	b := make([]byte, 0, 8*len(s))
	for _, n := range s {
		b = binary.LittleEndian.AppendUint64(b, n)
	}
	return base64.StdEncoding.AppendEncode(nil, b), nil
}

func (s *Sums) UnmarshalText(text []byte) error {
	b, err := base64.StdEncoding.AppendDecode(nil, text)
	if err != nil || len(b)%8 != 0 {
		return errors.New("store: corrupted sums")
	}
	*s = make(Sums, 0, len(b)/8)
	for ; len(b) > 0; b = b[8:] {
		*s = append(*s, binary.LittleEndian.Uint64(b))
	}
	return nil
}

// SumKey is the secret that sums of pieces are made with (Large).
func (s *Store) SumKey() uint64 { return s.sumKey }

// largeKey tells apart what a rule found and what wasn't judged: the same
// text can be both, with other sums.
type largeKey struct {
	id       string
	unjudged bool
}

// RegisterLarge records an observation of value, which is too large to be an
// entry. sums is asked for its sums when it is new.
func (s *Store) RegisterLarge(value string, t marker.Type, unjudged bool, o Origin, sums func() Sums) {
	k := largeKey{s.minter.ID(value), unjudged}
	seen := func() bool { // with s.mu held
		i, ok := s.largeAt[k]
		if ok && o.InSandbox && !s.large[i].InSandbox {
			s.large[i].InSandbox, s.dirty = true, true
		}
		if ok && s.large[i].Stale { // it takes a new place, as one that came now (Larges)
			l := s.large[i]
			l.Stale, s.large[i] = false, Large{}
			s.newLarge(l)
		}
		return ok
	}
	s.mu.Lock()
	ok := seen()
	s.mu.Unlock()
	if ok {
		return
	}
	hash := sha256.Sum256([]byte(value))
	l := Large{ID: k.id, Type: t, Source: o.Source, Ref: o.Ref, Rule: o.Rule, InSandbox: o.InSandbox, Foreign: s.foreign(o), Unjudged: unjudged,
		Hash: hex.EncodeToString(hash[:]), Sums: sums()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if seen() { // another scan was faster
		return
	}
	s.newLarge(l)
}

// newLarge adds l as a value found now. s.mu is held.
func (s *Store) newLarge(l Large) {
	s.addLarge(l)
	s.dirty = true
	if len(l.Sums) > 0 {
		s.learn("") // matchers take its sums up (Larges)
		s.large[len(s.large)-1].Learned = s.version
	}
}

func (s *Store) addLarge(l Large) {
	if l.ID == "" {
		return // taken out before the store was written
	}
	if s.largeAt == nil {
		s.largeAt = map[largeKey]int{}
	}
	s.largeAt[largeKey{l.ID, l.Unjudged}] = len(s.large)
	s.large = append(s.large, l)
}

// dropLarge takes out the large value with this ID, and what of the same text
// wasn't judged, and returns the hash of the text. s.mu is held.
func (s *Store) dropLarge(id string) (hash [32]byte, ok bool) {
	i, ok := s.largeAt[largeKey{id: id}]
	if !ok {
		return hash, false
	}
	b, err := hex.DecodeString(s.large[i].Hash)
	if err != nil || len(b) != len(hash) {
		return hash, false
	}
	for _, k := range []largeKey{{id, false}, {id, true}} {
		if i, ok := s.largeAt[k]; ok {
			s.large[i] = Large{} // the others keep their places (Larges)
			delete(s.largeAt, k)
		}
	}
	return [32]byte(b), true
}

// Larges returns the large values from the nth on, in the order they were
// registered in. One that was taken out, or is stale, leaves an empty one: when
// that was after version v, it returns all of them, and false.
func (s *Store) Larges(n int, v uint64) ([]Large, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	whole := v >= s.base
	if !whole {
		n = 0
	}
	out := slices.Clone(s.large[n:])
	for i := range out {
		if out[i].Stale {
			out[i] = Large{}
		}
	}
	return out, whole
}

// Facts returns the entry for a marker ID. For the ID of a large value it
// returns what an entry would say of it, without the value.
func (s *Store) Facts(id string) (Entry, bool) {
	if e, ok := s.Lookup(id); ok {
		return e, true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	i, ok := s.largeAt[largeKey{id: id}]
	if !ok {
		return Entry{}, false
	}
	l := s.large[i]
	return Entry{ID: l.ID, Type: l.Type, Source: l.Source, Ref: l.Ref, Rule: l.Rule, InSandbox: l.InSandbox, Foreign: l.Foreign}, true
}
