package store

import "time"

// The user is told of a value by its name and its file, when they are asked
// whether it may go somewhere (Approval). Both have to be the user's own
// words: a sandbox could give a file, or a variable in it, a name that speaks
// to them. So the store knows when one could write into the workspace: from
// the first start with this store (ran) until the last sandbox was gone
// (gone), and since this one started (began).

// Changed is when a file changed: its content, and the file itself with its
// name, which git moves for the sandbox and leaves the first time as it was.
// Zero: it is none that a sandbox can write.
type Changed [2]time.Time

// Now is the Changed of what the sandbox may just have written.
func Now() Changed { return Changed{time.Now(), time.Now()} }

// SandboxGone says when the last sandbox was gone, before the next one
// starts, and returns it; the zero time: nobody knows, so now. What that one
// asked for and nobody answered waits no more: the next one asks for itself.
func (s *Store) SandboxGone(at time.Time) time.Time {
	if at.IsZero() {
		at = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ran.IsZero() { // there was one
		s.gone, s.pending, s.dirty = at.UTC(), nil, true
	}
	return at
}

// SandboxWrites says that what the last sandbox left is written into the
// workspace now, before the next one starts. The time since it was gone is not
// the user's alone then, and none could be told from the other: the disk has a
// clock of its own, some milliseconds behind this one, so a file that is
// written now can be older than began.
func (s *Store) SandboxWrites() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.gone.IsZero() {
		s.gone, s.dirty = time.Time{}, true
	}
}

// BySandbox reports whether a sandbox may have made the last change to a file.
func (s *Store) BySandbox(c Changed) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bySandbox(c)
}

func (s *Store) bySandbox(c Changed) bool {
	for _, at := range c {
		if !s.ran.IsZero() && !at.Before(s.ran) && (s.gone.IsZero() || !at.After(s.gone)) || !s.began.IsZero() && !at.Before(s.began) {
			return true
		}
	}
	return false
}

// foreign reports whether what o says of a value's name and file may be the
// sandbox's words. While one runs, all of it may be.
func (s *Store) foreign(o Origin) bool {
	return o.Source == SourceFile && o.Changed != Changed{} && (s.settled || s.bySandbox(o.Changed))
}

// name takes the user's own words for the value of e from o, where it has
// none yet.
func (s *Store) name(e *Entry, o Origin) {
	if o.Source == SourceFile && e.Source == SourceFile && e.Rule != "vendor-key" && !s.foreign(o) && (e.Foreign || e.Key == "" && o.Key != "") {
		e.Ref, e.Key, e.Foreign, s.dirty = o.Ref, o.Key, false, true
	}
}
