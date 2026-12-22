package store

import "slices"

// A service that got a value in place of its marker can answer with it, now or
// later (an echo, a note it keeps). A value that is matched in every text is
// found there. A plain word, a number or a very short value is matched only
// where a rule finds it, so for those the store keeps who got them.

// Sent is a value that a host got, and how it is matched in what that answers.
type Sent struct {
	ID  string   `json:"id"`
	How Matching `json:"how"`
}

// SendTo notes that host got the value with marker ID id in place of its
// marker: in what host answers it is matched from now on, as how says
// (SentTo). In the files and everywhere else nothing changes.
func (s *Store) SendTo(id, host string, how Matching) {
	s.mu.Lock()
	defer s.mu.Unlock()
	got := s.sent[host]
	if i := slices.IndexFunc(got, func(x Sent) bool { return x.ID == id }); i < 0 {
		got = append(slices.Clip(got), Sent{id, how})
	} else if got[i].How < how {
		got = slices.Clone(got)
		got[i].How = how
	} else {
		return
	}
	if s.sent == nil {
		s.sent = map[string][]Sent{}
	}
	s.sent[host] = got
	s.dirty = true
}

// SentTo returns the values that SendTo was called for with host.
func (s *Store) SentTo(host string) []Sent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sent[host]
}
