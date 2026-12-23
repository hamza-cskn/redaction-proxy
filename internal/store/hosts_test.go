package store

import (
	"fmt"
	"path/filepath"
	"testing"

	"redactproxy/internal/marker"
)

// The addresses that a sandbox named are kept over the runs, and none counts where nobody
// kept them: an earlier version's store, or one that a sandbox filled.
func TestHostsThatASandboxNamed(t *testing.T) {
	key := make([]byte, 32)
	open := func(path string) *Store {
		t.Helper()
		s, err := Open(path, key, "c")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	path := filepath.Join(t.TempDir(), "store.bin")
	s := open(path)
	if s.SandboxNamed([]string{"a.example"}) || !s.UsersHost("a.example") {
		t.Error("before the first sandbox an address isn't the user's")
	}
	s.Settle()
	if !s.UsersHost("a.example") || s.HostsInDoubt() {
		t.Error("an address that no sandbox wrote isn't the user's")
	}
	if !s.SandboxNamed([]string{"b.example", "c.example"}) || s.SandboxNamed([]string{"b.example"}) {
		t.Error("new is what wasn't there")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = open(path)
	s.Settle()
	for h, users := range map[string]bool{"a.example": true, "b.example": false, "c.example": false} {
		if s.UsersHost(h) != users || s.NamedBySandbox(h) == users {
			t.Errorf("in the next run %s is the user's: %v", h, !users)
		}
	}
	var many []string
	for i := range maxHosts {
		many = append(many, fmt.Sprintf("h%d.example", i))
	}
	s.SandboxNamed(many)
	if s.UsersHost("a.example") || !s.NamedBySandbox("a.example") || s.SandboxNamed([]string{"z.example"}) {
		t.Error("more addresses than are kept, and one counts")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if s = open(path); s.UsersHost("a.example") || !s.NamedBySandbox("a.example") || !s.HostsInDoubt() {
		t.Error("and in the next run")
	}

	path = filepath.Join(t.TempDir(), "store.bin")
	s = open(path)
	s.Settle()
	s.watched = false // what an earlier version writes
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = open(path)
	s.Settle()
	if s.UsersHost("a.example") || !s.HostsInDoubt() {
		t.Error("an earlier version's sandbox may have written it")
	}
	if s.NamedBySandbox("a.example") || !s.SandboxNamed([]string{"b.example"}) || !s.NamedBySandbox("b.example") {
		t.Error("what one writes from now on is known all the same")
	}
	next := open(filepath.Join(t.TempDir(), "store.bin")) // after a reset
	next.Carry(s)
	next.Settle()
	if next.UsersHost("a.example") {
		t.Error("and it may after a reset")
	}
}

// A binding for a login to a database is one for nothing else.
func TestLoginBindingIsForNothingElse(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	mk, err := s.Register("orange-lamp-77", marker.Password, Origin{Source: SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	id := marker.FindAll(mk)[0].ID
	s.Bind(id, Binding{Host: "db.example", Position: Login})
	if !s.Bound(id, "db.example", Login) || s.Bound(id, "db.example", "auth") || s.Bound(id, "db.example", "header") || s.BoundHost(id, "db.example") {
		t.Errorf("%+v", s.Bindings(id))
	}
	s.Bind(id, Binding{Host: "db.example", Position: "auth"})
	if !s.BoundHost(id, "db.example") {
		t.Error("a URL's password is no longer bound to its host")
	}
}
