package store

import "slices"

// Signing keys. A provider that takes signed requests (AWS Signature
// Version 4) issues a key in parts: an ID that goes with the request, a
// secret that signs it and never goes anywhere, and with a temporary key a
// session token. The sandbox holds markers for them and signs with the
// secret's marker; the proxy, which knows the parts belong together, signs
// again with the real secret (egress).

// KeyPair is the parts of one signing key, by marker ID.
type KeyPair struct {
	// KeyID is the marker ID of the key's ID, or the ID itself where it is
	// no known value and the sandbox has it in clear.
	KeyID  string `json:"key_id"`
	Secret string `json:"secret"`          // marker ID of the secret
	Token  string `json:"token,omitempty"` // marker ID of the session token
	Ref    string `json:"ref"`             // the file or the host the key came from
	// Mounted: the key came from a credential file the user mounted. Only
	// such a key signs unasked, toward its provider's hosts.
	Mounted bool `json:"mounted,omitempty"`
	// Under: the provider issued the key in answer to a request this other
	// key (its KeyID) signed. Such a key is the same identity one step on:
	// it signs unasked while the chain it hangs on ends at a mounted key.
	Under string `json:"under,omitempty"`
}

// AddKeyPair records a signing key, in place of one with the same key ID.
// A key from a mounted file stays, and one issued under another stays
// against one that wasn't: what the sandbox can write (a workspace file)
// or any host can answer never takes its place.
func (s *Store) AddKeyPair(p KeyPair) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.keyPairs {
		if x.KeyID != p.KeyID {
			continue
		}
		if x == p || x.Mounted && !p.Mounted || x.Under != "" && !p.Mounted && p.Under == "" {
			return
		}
		s.keyPairs[i] = p
		s.dirty = true
		return
	}
	s.keyPairs = append(s.keyPairs, p)
	s.dirty = true
}

// KeyPair returns the signing key with the given key ID: its marker ID, or
// the ID itself (see KeyPair.KeyID).
func (s *Store) KeyPair(keyID string) (KeyPair, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := slices.IndexFunc(s.keyPairs, func(p KeyPair) bool { return p.KeyID == keyID })
	if i < 0 {
		return KeyPair{}, false
	}
	return s.keyPairs[i], true
}

// KeySignsUnasked reports whether the signing key with the given key ID
// signs toward its provider without the user's approval: a key of a file
// mounted at this launch, or one issued under such a key, however many
// steps on.
func (s *Store) KeySignsUnasked(keyID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for range 8 { // a chain of roles is short
		i := slices.IndexFunc(s.keyPairs, func(p KeyPair) bool { return p.KeyID == keyID })
		switch {
		case i < 0:
			return false
		case s.keyPairs[i].Mounted:
			return true
		}
		if keyID = s.keyPairs[i].Under; keyID == "" {
			return false
		}
	}
	return false
}

// ResetMounted forgets what earlier launches mounted: no key is a mounted
// file's or issued under one, and no host has a signed name, until this
// launch's files say so again. The pairs themselves stay, and ask.
func (s *Store) ResetMounted() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.keyPairs {
		if s.keyPairs[i].Mounted || s.keyPairs[i].Under != "" {
			s.keyPairs[i].Mounted, s.keyPairs[i].Under = false, ""
			s.dirty = true
		}
	}
	if len(s.signed) > 0 {
		s.signed, s.dirty = nil, true
	}
}

// SetSignedName records the name a mounted credential file gives the
// service at host, which a signature made for that service covers: an EKS
// cluster's name, for its API server.
func (s *Store) SetSignedName(host, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signed[host] == name {
		return
	}
	if s.signed == nil {
		s.signed = map[string]string{}
	}
	s.signed[host] = name
	s.dirty = true
}

// SignedName returns the name recorded for host.
func (s *Store) SignedName(host string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.signed[host]
	return n, ok
}
