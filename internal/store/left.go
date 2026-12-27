package store

import "crypto/sha256"

// A project's tests are full of passwords, keys and addresses that are data: a rule
// that hid them would break the tests and protect nobody. So in a file that the
// engine takes for one of them (detect.Unredacted) what only a rule finds is left as
// it stands. What the store knows as a secret from anywhere else is hidden there
// like everywhere: only what no file but such a one has is left.
//
// A value that was left is noted until the proxy stops, so that the other ways out
// say the same of it: what git prints as text, what a host answers and what the user
// types have no file's name, and a rule that found the value there would make it a
// known one and hide it in the file after all. The note is no part of the store's
// file: each start reads the files again.

// AsIs says how much of what a rule finds in a file is left there.
type AsIs uint8

const (
	// AsIsNothing is every file's that nothing else is said of.
	AsIsNothing AsIs = iota
	// AsIsNamed leaves what a rule takes for a secret by the name in front of it
	// alone. What has a secret's form stays hidden.
	AsIsNamed
	// AsIsTests leaves all but a token whose form names who issued it: a file that
	// is a test's by its name or its folder's.
	AsIsTests
	// AsIsAll leaves all that only a rule finds: a file that the user said yes to.
	AsIsAll
)

// Leave notes that a file shows value as it stands.
func (s *Store) Leave(value string) {
	h := sha256.Sum256([]byte(value))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.left == nil {
		s.left = map[[32]byte]struct{}{}
	}
	s.left[h] = struct{}{}
}

// Left reports whether a file shows value as it stands, and no other one has
// made it a known value since.
func (s *Store) Left(value string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.left) == 0 {
		return false
	}
	_, ok := s.left[sha256.Sum256([]byte(value))]
	return ok
}

// Carries reports whether the sandbox took the marker of the value with this ID
// to a place where no rule finds the value. Such a value is left nowhere.
func (s *Store) Carries(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e := s.byID[id]
	return e != nil && s.onlyHere(e)
}
