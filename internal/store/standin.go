package store

import (
	"encoding/base64"
	"maps"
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
	KeyPEM  string `json:"standin_key"`  // the stand-in key: PKCS#8, or in a workspace file as the real one is
	// Pub is the marker ID of a real public key in a workspace file, and PubPEM what
	// stands in for it: the public half of KeyPEM.
	Pub    string `json:"pub,omitempty"`
	PubPEM string `json:"standin_pub,omitempty"`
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

// Bindings returns where the value with marker ID id may go: a password by any of its
// markers (ReadAs).
func (s *Store) Bindings(id string) []Binding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Binding
	for _, x := range s.alike(id) {
		for _, b := range s.bindings[x] {
			if !slices.ContainsFunc(out, func(o Binding) bool { return o.Host == b.Host && o.Position == b.Position }) {
				out = append(out, b)
			}
		}
	}
	return out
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

// Aliases: a second spelling of a marker, for a value of a type programs
// parse (an address, a host name, a JWT: package standin makes them). The
// sandbox holds the alias where it would hold the marker, and the alias is
// the marker wherever one is looked for.

// Alias returns the alias of the marker with ID id.
func (s *Store) Alias(id string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.aliases[id]
	return a, ok
}

// AliasID returns the ID of the marker that alias is a spelling of.
func (s *Store) AliasID(alias string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.byAlias[alias]
	return id, ok
}

// ID returns the ID value's marker has, or would have if value were
// registered: the name of a value the store doesn't hold.
func (s *Store) ID(value string) string { return s.minter.ID(value) }

// SetAlias records alias as the alias of the marker with ID id and returns
// the alias the marker has: the one it had already, if any. It fails when
// alias is another marker's.
func (s *Store) SetAlias(id, alias string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.aliases[id]; ok {
		return a, true
	}
	return s.alias(id, alias)
}

// Realias is SetAlias for an alias that follows what is known (a JWT's, with
// its payload redacted): a new one takes the place of the one before. That
// one stays the marker's too, for where the sandbox has it.
func (s *Store) Realias(id, alias string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aliases[id] == alias && alias != "" {
		return alias, true
	}
	return s.alias(id, alias)
}

func (s *Store) alias(id, alias string) (string, bool) {
	if of, taken := s.byAlias[alias]; taken && of != id || alias == "" {
		return "", false
	}
	if s.aliases == nil {
		s.aliases, s.byAlias = map[string]string{}, map[string]string{}
	}
	s.aliases[id], s.byAlias[alias] = alias, id
	s.noteKeyAlias(alias)
	s.dirty = true
	return alias, true
}

// KeyHead begins the alias of a key, in either case, and KeyStart is how many
// characters at its beginning tell it from the others (package standin makes them).
const (
	KeyHead  = "facade"
	KeyStart = 12
)

// noteKeyAlias notes alias by its beginning if it is a key's. s.mu is held.
func (s *Store) noteKeyAlias(alias string) {
	low := strings.TrimPrefix(strings.ToLower(alias), "0x")
	if len(low) < KeyStart || !strings.HasPrefix(low, KeyHead) || strings.ContainsAny(low, ".:@") {
		return
	}
	if s.keyAliases == nil {
		s.keyAliases = map[string][]string{}
	}
	if start := low[:KeyStart]; !slices.Contains(s.keyAliases[start], alias) {
		s.keyAliases[start] = append(slices.Clip(s.keyAliases[start]), alias)
	}
}

// KeyAliases returns the aliases of keys that begin with start, KeyStart characters
// in any case, behind the "0x" that one may have.
func (s *Store) KeyAliases(start string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyAliases[strings.ToLower(start)]
}

// replaced returns the aliases that another took the place of (Realias).
func (s *Store) replaced() map[string]string {
	old := maps.Clone(s.byAlias)
	maps.DeleteFunc(old, func(a, id string) bool { return s.aliases[id] == a })
	return old
}
