package store

import (
	"slices"
)

// Stand-ins for certificates and keys. A program in the sandbox parses a
// certificate and checks that its key matches, so a marker can't take their
// place. The scrub writes a working stand-in instead: the proxy CA for a CA
// certificate, a dummy pair signed by the proxy CA for a client certificate
// and its key. The proxy presents the real pair in place of the dummy, and
// trusts the real CA for its own connections.

// Standin is the dummy pair that stands in for a real client certificate
// and its key. Neither half of the dummy is secret.
type Standin struct {
	Cert    string `json:"cert"`         // marker ID of the real certificate
	Key     string `json:"key"`          // marker ID of the real private key
	CertPEM string `json:"standin_cert"` // the dummy certificate
	KeyPEM  string `json:"standin_key"`  // the dummy key, PKCS#8
}

// Standin returns the stand-in for the real certificate with marker ID cert.
func (s *Store) Standin(cert string) (Standin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sd := range s.standins {
		if sd.Cert == cert {
			return sd, true
		}
	}
	return Standin{}, false
}

// Standins returns every stand-in.
func (s *Store) Standins() []Standin {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.standins)
}

// AddStandin records a stand-in, replacing one for the same certificate.
func (s *Store) AddStandin(sd Standin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.standins = slices.DeleteFunc(s.standins, func(x Standin) bool { return x.Cert == sd.Cert })
	s.standins = append(s.standins, sd)
	s.dirty = true
}

// TrustUpstream records that the CA certificate with marker ID id is
// trusted for the proxy's connections to allowlisted hosts.
func (s *Store) TrustUpstream(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.upstreamCAs, id) {
		s.upstreamCAs = append(s.upstreamCAs, id)
		s.dirty = true
	}
}

// ResetUpstream forgets every CA certificate trusted upstream. The launcher
// does it before each scrub, so only the CAs of this launch's credential
// files are trusted.
func (s *Store) ResetUpstream() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.upstreamCAs) > 0 {
		s.upstreamCAs = nil
		s.dirty = true
	}
}

// UpstreamCAs returns the marker IDs of the CA certificates the proxy
// trusts for its own connections.
func (s *Store) UpstreamCAs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.upstreamCAs)
}
