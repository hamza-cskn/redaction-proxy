package database

import (
	"strings"
	"testing"
)

func at(kind Kind, host string, port uint16) Named {
	return Named{Address: Address{Host: host, Port: port}, Kind: kind}
}

// states is the book in one line: what it has, and which of that is open.
func states(b *Book) string {
	var out []string
	for _, s := range b.List() {
		out = append(out, s.String()+map[bool]string{true: " open", false: " named"}[s.Open])
	}
	return strings.Join(out, "; ")
}

type closer bool

func (c *closer) Close() error { *c = true; return nil }

// Only the user opens a database: what the files name is there to read, and stays closed.
func TestOnlyTheUserOpens(t *testing.T) {
	b := NewBook(Config{Open: []string{"localhost:6380", "localhost:7100", "localhost:2375", "nonsense"}, Closed: []uint16{7100}})
	b.Names([]Named{at(Postgres, Local, 5432), at(MySQL, Local, 9001), at(MySQL, Local, 7100), at(Redis, Local, 2375)})
	if got, want := states(b), "localhost:5432 named; localhost:6380 open; localhost:9001 named"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if _, ok := b.Find(Local, 5432); ok {
		t.Error("a file opened a database")
	}
	for _, entry := range []string{"127.0.0.1:5432", "LOCALHOST:9001", "[::1]:8080"} {
		if s, ok, err := b.Allow(entry); !ok || err != nil || !s.Open {
			t.Errorf("allow %s: %v %v", entry, ok, err)
		}
	}
	for entry, ok := range map[string]bool{"localhost": false, "localhost:x": false, "localhost:0": false, "localhost:": false, "localhost:7100": true, "localhost:2375": true} {
		if _, got, err := b.Allow(entry); got != ok || ok && err == nil {
			t.Errorf("allow %s: %v %v", entry, got, err)
		}
	}
	if got, want := states(b), "localhost:5432 open; localhost:6380 open; localhost:8080 open; localhost:9001 open"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, host := range append([]string{"localhost.", "127.0.0.2", "::", "::ffff:127.0.0.1"}, LocalNames...) {
		if a, ok := b.Find(host, 5432); !ok || a.Host != Local {
			t.Errorf("%s isn't this computer: %v %v", host, a, ok)
		}
	}
}

// Deny closes one, and ends the connections there. What the files name opens it no more than
// before.
func TestUserCloses(t *testing.T) {
	b := NewBook(Config{Open: []string{"localhost:5432"}})
	var closed closer
	done, ok := b.Hold(Address{Host: Local, Port: 5432}, &closed)
	if !ok {
		t.Fatal("no connection to an open one")
	}
	defer done()
	if err := b.Deny("127.0.0.1:5432"); err != nil || !bool(closed) {
		t.Errorf("deny: %v; the connection there ended: %v", err, closed)
	}
	b.Names([]Named{at(Postgres, Local, 5432)})
	if _, ok := b.Hold(Address{Host: Local, Port: 5432}, &closed); ok {
		t.Error("a connection to one that the user closed")
	}
	for _, entry := range []string{"localhost:5432", "localhost:8080", "3:"} {
		if b.Deny(entry) == nil {
			t.Errorf("deny took %s, where nothing is open", entry)
		}
	}
}
