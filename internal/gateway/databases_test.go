package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/database"
)

// pgStartup is a Postgres client's first packet.
func pgStartup() []byte {
	body := append(binary.BigEndian.AppendUint32(nil, 3<<16), "user\x00app\x00\x00"...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...)
}

const redisPing = "*1\r\n$4\r\nPING\r\n"

// databaseRig is a gateway for the databases on the user's computer, each a handler that
// says what it is, and a server there that counts who comes.
type databaseRig struct {
	h    *gwHarness
	book *database.Book
	up   *upstream
	told events
}

func newDatabaseRig(t *testing.T, server func(net.Conn), cfg database.Config) *databaseRig {
	t.Helper()
	r := &databaseRig{up: startUpstream(t, server)}
	says := func(what string) func(net.Conn, Destination, string) {
		return func(c net.Conn, d Destination, refused string) {
			defer c.Close()
			fmt.Fprintf(c, "%s at %s %s", what, d.Database, refused)
			io.Copy(io.Discard, c)
		}
	}
	var k taken
	r.h = newGW(t, harnessOpts{strict: true, mysql: k.handler, dial: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", r.up.port))
	}, postgres: says("PG"), redis: says("Redis"), alarm: r.told.raise,
		inspect: func(c net.Conn, _ Destination, _ Kind) { fmt.Fprint(c, "inspected"); c.Close() },
		databases: func() *database.Book {
			cfg.Dial = func(ctx context.Context, port uint16) (net.Conn, error) {
				return net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", r.up.port))
			}
			r.book = database.NewBook(cfg)
			return r.book
		}})
	return r
}

// ask sends what to a port of the user's computer as the helper in the sandbox does, and
// returns all that comes back.
func (r *databaseRig) ask(t *testing.T, to netip.AddrPort, what []byte) string {
	t.Helper()
	c := r.h.connect(t, to)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(what)
	if what != nil {
		c.(*net.TCPConn).CloseWrite()
	}
	var b bytes.Buffer
	buf := make([]byte, 512)
	for {
		n, err := c.Read(buf)
		if b.Write(buf[:n]); err != nil || what == nil && b.Len() >= len("handled:")+len(greetingBytes) {
			return b.String()
		}
	}
}

// The port of a database takes that database's protocol and nothing else, and the other
// ports take nothing.
func TestDatabasePortTakesItsProtocolAlone(t *testing.T) {
	inside := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(database.Inside, port) }
	open := []string{"localhost:5432", "localhost:6379", "localhost:3306", "localhost:7777"}
	const get = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
	hello := []byte{0x16, 3, 1, 0, 50, 1, 0, 0, 46}
	for name, c := range map[string]struct {
		port uint16
		send []byte // nil: the client waits
		want string
	}{
		"Postgres":                           {5432, pgStartup(), "PG at localhost:5432 "},
		"Redis":                              {6379, []byte(redisPing), "Redis at localhost:6379 "},
		"MySQL":                              {3306, nil, "handled:" + string(greetingBytes)},
		"Postgres where it could be either":  {7777, pgStartup(), "PG at localhost:7777 "},
		"MySQL where it could be either":     {7777, nil, "handled:" + string(greetingBytes)},
		"HTTP on Postgres' port":             {5432, []byte(get), ""},
		"HTTP on Redis' port":                {6379, []byte(get), ""},
		"HTTP where it could be either":      {7777, []byte(get), ""},
		"TLS on Postgres' port":              {5432, hello, ""},
		"TLS on Redis' port":                 {6379, hello, ""},
		"a line of Redis' on Postgres' port": {5432, []byte(redisPing), ""},
		"Postgres on Redis' port":            {6379, pgStartup(), ""},
		"Redis where it could be any":        {7777, []byte(redisPing), "Redis at localhost:7777 "},
		"words on Redis' port":               {6379, []byte("CONFIG GET *\r\n"), ""},
		"Postgres on another port":           {5433, pgStartup(), ""},
		"HTTP on another port":               {8080, []byte(get), ""},
		"MySQL on another port":              {3307, []byte("x"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newDatabaseRig(t, mysqlServer, database.Config{Open: open})
			if got := r.ask(t, inside(c.port), c.send); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if n := r.up.conns.Load(); n != 0 && !strings.HasPrefix(name, "MySQL") {
				t.Errorf("%d connections to the user's computer", n)
			}
		})
	}
}

// By the name that Docker has for the user's computer it is the same database, and its
// other ports stay closed.
func TestDatabaseByDockersName(t *testing.T) {
	r := newDatabaseRig(t, mysqlServer, database.Config{Open: []string{"localhost:5432"}})
	to := r.h.lookup(t, "host.docker.internal")
	if got := r.ask(t, netip.AddrPortFrom(to, 5432), pgStartup()); got != "PG at localhost:5432 " {
		t.Errorf("got %q", got)
	}
	for _, port := range []uint16{5433, 80, 443, 2375, 7100} {
		if got := r.ask(t, netip.AddrPortFrom(to, port), []byte("GET / HTTP/1.1\r\n\r\n")); got != "" {
			t.Errorf("port %d: %q", port, got)
		}
	}
}

// A server that greets otherwise is no MySQL server: neither side hears of the other.
func TestNoMySQLServerThere(t *testing.T) {
	var got atomic.Value
	got.Store("")
	r := newDatabaseRig(t, func(c net.Conn) {
		fmt.Fprint(c, "SSH-2.0-OpenSSH_9.6\r\n")
		b, _ := io.ReadAll(c)
		got.Store(string(b))
	}, database.Config{Open: []string{"localhost:3306"}})
	if back := r.ask(t, netip.AddrPortFrom(database.Inside, 3306), []byte("SSH-2.0-x\r\n")); back != "" || got.Load() != "" {
		t.Errorf("the client got %q, the server %q", back, got.Load())
	}
}

// What is closed is closed at once, connections that are open too.
func TestClosedDatabase(t *testing.T) {
	to := netip.AddrPortFrom(database.Inside, 5432)
	r := newDatabaseRig(t, mysqlServer, database.Config{})
	if got := r.ask(t, to, pgStartup()); got != "" {
		t.Errorf("before the user opened it: %q", got)
	}
	if _, ok, err := r.book.Allow("localhost:5432"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	c := r.h.connect(t, to)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(pgStartup())
	want := "PG at localhost:5432 "
	if b := make([]byte, len(want)); func() error { _, err := io.ReadFull(c, b); return err }() != nil || string(b) != want {
		t.Errorf("when the user opened it: %q", b)
	}
	if err := r.book.Deny("localhost:5432"); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("the connection goes on: %q", b)
	}
	if got := r.ask(t, to, pgStartup()); got != "" {
		t.Errorf("when the user closed it: %q", got)
	}
	r.h.lookup(t, "host.docker.internal")
	r.ask(t, netip.AddrPortFrom(r.h.lookup(t, "host.docker.internal"), 5432), pgStartup())
	hint := "to let the sandbox use the database on this computer, type: allow localhost:5432"
	if es := r.told.all(); len(es) != 1 || es[0].Detail != hint {
		t.Errorf("the user isn't told how to open it: %+v", es)
	}
}

// Nobody is there: the user hears it once.
func TestLocalDatabaseThatIsOff(t *testing.T) {
	r := newDatabaseRig(t, mysqlServer, database.Config{Open: []string{"localhost:3306"}})
	r.up.port = 1
	for range 3 {
		if got := r.ask(t, netip.AddrPortFrom(database.Inside, 3306), []byte{}); got != "" {
			t.Errorf("got %q", got)
		}
	}
	es := r.told.all()
	if len(es) != 1 || es[0].Severity != alarm.Notice || es[0].Dest != "localhost:3306" || !strings.Contains(es[0].Kind, "nothing answers there") {
		t.Errorf("told: %+v", es)
	}
}
