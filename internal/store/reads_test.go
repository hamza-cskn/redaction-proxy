package store

import (
	"path/filepath"
	"slices"
	"testing"

	"redactproxy/internal/marker"
)

// one is a store with a password twice: as .env has it, and as a URL does.
func one(t *testing.T) (s *Store, reopen func() *Store, plain, inURL string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.bin")
	open := func() *Store {
		s, err := Open(path, key(1), "c1")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s = open()
	reopen = func() *Store {
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		return open()
	}
	return s, reopen, add(t, s, "Zq7/kP2m@x", "assignment"), add(t, s, "Zq7%2FkP2m%40x", "url-password")
}

func add(t *testing.T, s *Store, value, rule string) string {
	t.Helper()
	mk, err := s.Register(value, marker.Password, Origin{Source: SourceFile, Rule: rule})
	if err != nil {
		t.Fatal(err)
	}
	return marker.FindAll(mk)[0].ID
}

// What a program reads in a URL is what the store was told, whatever rule found the text
// first, and it isn't read once more: a password can look like an escape itself.
func TestReadAs(t *testing.T) {
	s, reopen, plain, inURL := one(t)
	percent, percentInURL := add(t, s, "Zq%41x/7", "url-password"), add(t, s, "Zq%2541x%2F7", "known-value-encoded")
	raw := add(t, s, "Zq7[kP2m", "url-password")
	s.ReadAs(inURL, plain)
	s.ReadAs(percentInURL, percent)
	s.ReadAs(raw, raw)
	s.ReadAs(inURL, raw)     // the first one holds
	s.ReadAs("none", plain)  // no such value
	s.ReadAs(percent, "one") // nor such a one
	for when, s := range map[string]*Store{"now": s, "later": reopen()} {
		for id, want := range map[string]string{plain: "Zq7/kP2m@x", inURL: "Zq7/kP2m@x", percent: "Zq%41x/7", percentInURL: "Zq%41x/7", raw: "Zq7[kP2m"} {
			if e, _ := s.Lookup(id); e.AsRead() != want {
				t.Errorf("%s: %q is read as %q, want %q", when, e.Value, e.AsRead(), want)
			}
		}
		for _, e := range s.Entries() {
			if e.ID == percentInURL && e.AsRead() != "Zq%41x/7" {
				t.Errorf("%s: among all entries %q is read as %q", when, e.Value, e.AsRead())
			}
		}
		for id, want := range map[string][]string{plain: {"Zq7%2FkP2m%40x"}, percent: {"Zq%2541x%2F7"}, raw: {"Zq7[kP2m"}, inURL: nil} {
			if got := s.InURLs(id); !slices.Equal(got, want) {
				t.Errorf("%s: in URLs %q is %q, want %q", when, id, got, want)
			}
		}
	}
	// A store of an earlier version doesn't say it: then the rule that found it does.
	old := add(t, s, "Wv9%2Fx", "url-password")
	if e, _ := s.Lookup(old); e.AsRead() != "Wv9/x" {
		t.Errorf("%q is read as %q", e.Value, e.AsRead())
	}
}

// Where a password may go, and what the user said of it, holds for both of its markers,
// in whatever order it came. It says nothing of another password, host or place.
func TestOnePasswordOneDecision(t *testing.T) {
	for _, linkedFirst := range []bool{true, false} {
		for _, swap := range []bool{false, true} {
			s, reopen, a, b := one(t)
			other := add(t, s, "Zq7%2FkP2m%40y", "url-password")
			if linkedFirst {
				s.ReadAs(b, a)
			}
			told, asked := a, b
			if swap {
				told, asked = b, a
			}
			s.Bind(told, Binding{Host: "db", Position: "auth", Ref: ".env"})
			s.Queue(Approval{ID: told, Host: "yes", Position: "auth"})
			s.Queue(Approval{ID: told, Host: "no", Position: "auth"})
			if err := s.Decide(0, true); err != nil {
				t.Fatal(err)
			}
			if err := s.Decide(0, false); err != nil {
				t.Fatal(err)
			}
			s.Queue(Approval{ID: told, Host: "open", Position: "auth"})
			if !linkedFirst {
				if s.Bound(asked, "db", "auth") || s.Approved(asked, "yes", "auth") {
					t.Error("two passwords nobody said are one count as one")
				}
				s.ReadAs(b, a)
			}
			if !s.Bound(asked, "db", "auth") || !s.BoundHost(asked, "db") || len(s.Bindings(asked)) != 1 || !s.Approved(asked, "yes", "auth") {
				t.Errorf("linked first %v, swapped %v: one of two markers of a password is not allowed where the other is", linkedFirst, swap)
			}
			if !s.Queue(Approval{ID: asked, Host: "no", Position: "auth"}) {
				t.Error("the user said no to it, and is asked for its other marker")
			}
			if s.Queue(Approval{ID: asked, Host: "open", Position: "auth"}); len(s.Pending()) != 1 || s.Pending()[0].Count != 2 {
				t.Errorf("one password waits as %d requests", len(s.Pending()))
			}
			for when, s := range map[string]*Store{"now": s, "later": reopen()} {
				if s.Bound(asked, "db2", "auth") || s.Bound(asked, "db", Login) || s.Approved(asked, "db", "auth") || s.Approved(asked, "yes", "body") {
					t.Errorf("%s: allowed where neither is", when)
				}
				if s.Bound(other, "db", "auth") || s.BoundHost(other, "db") || len(s.Bindings(other)) > 0 || s.Approved(other, "yes", "auth") {
					t.Errorf("%s: another password may go where this one may", when)
				}
				if !s.Bound(asked, "db", "auth") || !s.Approved(asked, "yes", "auth") {
					t.Errorf("%s: it may not", when)
				}
			}
		}
	}
}

// The sandbox can hold one marker of a password that is new by its other form: what it may
// have written binds nothing. And what the user calls no secret is none in either form.
func TestOnePasswordSettledAndExempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	inURL := add(t, s, "Zq7%2FkP2m%40x", "url-password")
	s.Settle()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path, key(1), "c1"); err != nil { // not settled yet in this run
		t.Fatal(err)
	}
	plain, other := add(t, s, "Zq7/kP2m@x", "assignment"), add(t, s, "Zq7/kP2m@y", "assignment")
	if s.Settled("Zq7/kP2m@x") {
		t.Fatal("a new value is settled")
	}
	s.ReadAs(inURL, plain)
	if !s.Settled("Zq7/kP2m@x") || !s.Settled("Zq7%2FkP2m%40x") || s.Settled("Zq7/kP2m@y") {
		t.Error("the sandbox had the marker of the password in a URL, and the password counts as new")
	}
	if err := s.Exempt(plain); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"Zq7/kP2m@x", "Zq7%2FkP2m%40x"} {
		if _, ok := s.Find(v); ok || !s.Exempted(v) {
			t.Errorf("%q stays a secret when the user says that the password is none", v)
		}
	}
	if _, ok := s.Lookup(other); !ok || s.Exempted("Zq7/kP2m@y") {
		t.Error("and another password goes with it")
	}
}
