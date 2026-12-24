package store

import "slices"

// Login is the Position of a binding that is for a login to a database and for nothing
// else: the password and the address of its server stand beside each other in a file, on
// lines of their own. No request over HTTP has it, whatever host it is for.
const Login = "login"

// Beside a password only an address counts that the user wrote. A sandbox can write one
// too, where the user puts the password later. So the store keeps every address that a
// sandbox wrote at such a place, for good, and from the first sandbox on. What those of an
// earlier version of this program wrote nobody knows. A reference to a password that one
// wrote is kept among them, in a form that no host has (fsproj's references.go).

// maxHosts is how many of them are kept. A sandbox that writes more has no address counted
// from then on: tooMany stands for all of them.
const (
	maxHosts = 10000
	tooMany  = "*"
)

// SandboxNamed tells the store of hosts that a sandbox wrote into a file of the workspace,
// or may have, where the address of a password's server stands. It reports whether one is
// new.
func (s *Store) SandboxNamed(hosts []string) (isNew bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ran.IsZero() {
		return false
	}
	for _, h := range hosts {
		if s.named[h] || s.named[tooMany] {
			continue
		}
		if s.named == nil {
			s.named = map[string]bool{}
		}
		s.named[h] = true
		if len(s.named) > maxHosts {
			s.named = map[string]bool{tooMany: true}
		}
		isNew, s.dirty = true, true
	}
	return isNew
}

// UsersHost reports whether host is the user's own word where a file of the workspace names
// it: no sandbox has written it there. After one of an earlier version none is.
func (s *Store) UsersHost(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ran.IsZero() || s.watched && !s.named[host] && !s.named[tooMany]
}

// NamedBySandbox reports whether a sandbox is known to have written host there. For those of
// an earlier version it isn't.
func (s *Store) NamedBySandbox(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.named[host] || s.named[tooMany]
}

// Ran reports whether a sandbox ever ran with this store.
func (s *Store) Ran() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.ran.IsZero()
}

// HostsInDoubt reports whether a host in the workspace can be a sandbox's. Only this store
// knows it: a reset takes it over (Carry), or the next launch would have all for the user's.
func (s *Store) HostsInDoubt() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.named) > 0 || !s.ran.IsZero() && !s.watched
}

// namedHosts is what of it the store's file has.
func (s *Store) namedHosts() (hosts []string) {
	for h := range s.named {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	return hosts
}
