package store

import "slices"

// Stand-ins as data, for certificates and keys in workspace files. A
// program that reads one (openssl, kubectl create secret tls) parses it and
// checks that a key matches its certificate, so the projection holds a
// self-signed certificate and a key made for it in place of the markers.
// They are data only: a record with Data set stands for one real value,
// Cert, Key or Pub, is trusted by nothing and is never presented (Standins
// leaves it out). Values with the same public key share KeyPEM, so a
// certificate, its key and its public key match wherever each is found.

// AllStandins returns every stand-in, those of workspace files after the
// others.
func (s *Store) AllStandins() []Standin {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := slices.Clone(s.standins)
	slices.SortStableFunc(out, func(a, b Standin) int {
		switch {
		case a.Data == b.Data:
			return 0
		case b.Data:
			return -1
		}
		return 1
	})
	return out
}

// AddDataStandin records the stand-in of one real value in workspace files.
func (s *Store) AddDataStandin(sd Standin) {
	sd.Data, sd.Hosts = true, nil
	s.mu.Lock()
	defer s.mu.Unlock()
	s.standins = append(s.standins, sd)
	s.dirty = true
}
