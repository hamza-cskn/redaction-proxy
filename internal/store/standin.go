package store

import (
	"encoding/base64"
	"slices"
	"strings"
)

// Stand-ins for client certificates and their keys in the credential files
// the user mounts. A program in the sandbox parses a client certificate and
// checks that its key matches, so a marker can't take their place: the
// sandbox's copy gets a pair the proxy CA signed instead, useless outside.
// The proxy presents the real pair in its place, toward the host the real
// key is bound to, or one the user approved (egress).

// Standin is the pair that stands in for a real client certificate and its
// key. Neither half is secret.
type Standin struct {
	Cert    string `json:"cert"`         // marker ID of the real certificate
	Key     string `json:"key"`          // marker ID of the real key
	CertPEM string `json:"standin_cert"` // the stand-in certificate
	KeyPEM  string `json:"standin_key"`  // the stand-in key, PKCS#8
	// Hosts the real pair goes to unasked: those the mounted file it came
	// from binds the real key to (its kubeconfig context's server), set
	// again at each launch. A binding of the key another file made, such
	// as one in the workspace, is none of them.
	Hosts []string `json:"hosts,omitempty"`
	// Data marks a stand-in for a workspace file (standin_data.go): never
	// presented, so not among Standins.
	Data bool `json:"data,omitempty"`
}

// Standin returns the stand-in for the real certificate with marker ID cert.
func (s *Store) Standin(cert string) (Standin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sd := range s.standins {
		if sd.Cert == cert {
			sd.Hosts = slices.Clone(sd.Hosts)
			return sd, true
		}
	}
	return Standin{}, false
}

// Bindings returns where the value with marker ID id may go.
func (s *Store) Bindings(id string) []Binding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.bindings[id])
}

// Standins returns every stand-in the proxy presents the real pair for.
func (s *Store) Standins() []Standin {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.DeleteFunc(slices.Clone(s.standins), func(x Standin) bool { return x.Data })
}

// AddStandin records a stand-in, replacing one for the same certificate.
func (s *Store) AddStandin(sd Standin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.standins = slices.DeleteFunc(s.standins, func(x Standin) bool { return x.Cert == sd.Cert })
	s.standins = append(s.standins, sd)
	s.dirty = true
}

// PEMValue returns the PEM text of a certificate or key value as detection
// registered it: PEM itself, or base64 of PEM (a kubeconfig's *-data
// field), maybe wrapped over indented lines. Anything else gives nil.
func PEMValue(v string) []byte {
	if strings.HasPrefix(v, "-----BEGIN ") {
		return []byte(v)
	}
	v = strings.Join(strings.Fields(v), "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(v); err == nil && strings.HasPrefix(string(b), "-----BEGIN ") {
			return b
		}
	}
	return nil
}
