package database

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Named is an address of a database that the project's files have, and which one it is as far
// as they say.
type Named struct {
	Address
	Kind Kind   `json:"kind,omitempty"`
	File string `json:"file,omitempty"` // the first of them that has it
}

// State is a database that is open, or one that the files name.
type State struct {
	Named
	Open bool `json:"open"`
	// Up: it is on the user's computer, and something answers there.
	Up bool `json:"up"`
}

// Say is what the user is told of it.
func (s State) Say() string {
	switch {
	case !s.Open:
		where := ""
		if s.Host != Local {
			where = " on another computer"
		}
		return "The project's files name a database" + where + ": " + s.String() + " (" + string(s.Kind) + "). To let the sandbox use it, type: allow " + s.String()
	case s.Host == Local && !s.Up:
		return "The sandbox can use the database at " + s.String() + ". Nothing answers there now: start it when you need it. To close it, type: deny " + s.String()
	}
	return "The sandbox can use the database at " + s.String() + ". To close it, type: deny " + s.String()
}

// Config is what a Book needs.
type Config struct {
	// Open are the addresses that the user opened earlier, as they type them.
	Open []string
	// Closed are the ports of the user's computer that nothing opens, beside Docker's.
	Closed []uint16
	// Never says of an address that the proxy never connects to it, whatever anybody says.
	Never func(netip.Addr) bool
	// Dial connects to a port of the user's computer (Computer.Dial).
	Dial func(ctx context.Context, port uint16) (net.Conn, error)
	// Every is how often a database that doesn't answer is asked again; default 1s.
	Every time.Duration
}

// Book has the databases that the sandbox may connect to: those that the user opened, and no
// other. What a file says opens none. It is safe for concurrent use. A nil Book has none.
type Book struct {
	cfg Config

	mu    sync.RWMutex
	named map[string]Named
	open  map[string]Address            // by Address.String
	live  map[string]map[io.Closer]bool // the connections there
	up    map[uint16]bool               // the ports of the user's computer that answer (local.go)
	turn  chan struct{}                 // closed when those that are open and answer change
}

// NewBook returns a book.
func NewBook(cfg Config) *Book {
	if cfg.Every <= 0 {
		cfg.Every = time.Second
	}
	b := &Book{cfg: cfg, named: map[string]Named{}, open: map[string]Address{}, live: map[string]map[io.Closer]bool{}, up: map[uint16]bool{}, turn: make(chan struct{})}
	for _, entry := range cfg.Open {
		if a, err := Parse(entry); err == nil && !b.never(a) {
			b.open[a.String()] = a
		}
	}
	return b
}

// Names says what the project's files name, for the user to read.
func (b *Book) Names(names []Named) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, n := range names {
		if _, ok := b.named[n.String()]; !ok && !b.never(n.Address) {
			b.named[n.String()] = n
		}
	}
}

// Dockers are the ports on which Docker takes commands. Whoever may give it any has the
// whole machine.
var Dockers = []uint16{2375, 2376}

// never reports whether nothing opens a.
func (b *Book) never(a Address) bool {
	if slices.Contains(Dockers, a.Port) || a.Host == Local {
		return slices.Contains(Dockers, a.Port) || slices.Contains(b.cfg.Closed, a.Port)
	}
	ip, err := netip.ParseAddr(a.Host)
	return err == nil && b.cfg.Never != nil && b.cfg.Never(ip)
}

// Find returns the database that the sandbox may connect to at host and port. ok is false if
// there is none.
func (b *Book) Find(host string, port uint16) (a Address, ok bool) {
	if b == nil {
		return a, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	a, ok = b.open[Address{Host: Host(host), Port: port}.String()]
	return a, ok
}

// List returns the databases that are open and those that the files name.
func (b *Book) List() []State {
	out := []State{}
	if b == nil {
		return out
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	all := maps.Clone(b.named)
	for key, a := range b.open {
		n := all[key]
		n.Address = a
		all[key] = n
	}
	for _, key := range slices.Sorted(maps.Keys(all)) {
		out = append(out, b.state(all[key]))
	}
	return out
}

func (b *Book) state(n Named) State {
	_, open := b.open[n.String()]
	return State{Named: n, Open: open, Up: n.Host == Local && b.up[n.Port]}
}

var errNoAddress = errors.New("not the address of a database: HOST:PORT")

// Parse reads an address as the user types it, "host:port".
func Parse(s string) (Address, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return Address{}, errNoAddress
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || host == "" || strings.ContainsAny(host, " \t/*,") {
		return Address{}, errNoAddress
	}
	return Address{Host: Host(host), Port: uint16(n)}, nil
}

var errNever = errors.New("the proxy never connects to that address")

// Allow opens an address by the user's word. ok is false for one that is no database's: it is
// on another server, no file names it, and the port is none of theirs.
func (b *Book) Allow(entry string) (s State, ok bool, err error) {
	a, err := Parse(entry)
	if b == nil || err != nil {
		return s, false, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n, named := b.named[a.String()]
	if n.Address = a; b.never(a) {
		return s, true, errNever
	} else if a.Host != Local && !named && ByPort(a.Port) == "" {
		return s, false, nil
	}
	b.open[a.String()] = a
	b.turned()
	return b.state(n), true, nil
}

// Deny closes an address by the user's word, and ends the connections there.
func (b *Book) Deny(entry string) error {
	a, err := Parse(entry)
	if b == nil || err != nil {
		return errNoAddress
	}
	key := a.String()
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.open[key]; !ok {
		return errors.New("no database is open there")
	}
	delete(b.open, key)
	for c := range b.live[key] {
		c.Close()
	}
	b.turned()
	return nil
}

// Hold keeps c, a connection to a, for Deny to end. done says that it has ended by itself.
// ok is false if the address was closed meanwhile.
func (b *Book) Hold(a Address, c io.Closer) (done func(), ok bool) {
	key := a.String()
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.open[key]; !ok {
		return func() {}, false
	}
	if b.live[key] == nil {
		b.live[key] = map[io.Closer]bool{}
	}
	b.live[key][c] = true
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if delete(b.live[key], c); len(b.live[key]) == 0 {
			delete(b.live, key)
		}
	}, true
}
