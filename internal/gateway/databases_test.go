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

// A database on another server is open at its port, for its protocol, whether the policy
// allows the host or not. In TLS there is Redis alone, and that the inspector sees.
func TestDatabaseOnAnotherServer(t *testing.T) {
	const get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
	hello := []byte{0x16, 3, 1, 0, 50, 1, 0, 0, 46}
	r := newDatabaseRig(t, mysqlServer, database.Config{Never: func(a netip.Addr) bool { return NoDatabase(a, nil) },
		Open: []string{"pg.test:5432", "redis.test:6380", "mysql.test:3306", "169.254.169.254:5432", "100.100.100.200:6379"}})
	for _, host := range []string{"pg.test", "redis.test", "mysql.test", "other.test"} {
		r.h.hosts[host] = netip.MustParseAddr("10.9.9.9")
	}
	for _, c := range []struct {
		host string
		port uint16
		send string
		want string
	}{
		{"pg.test", 5432, string(pgStartup()), "PG at pg.test:5432 "},
		{"redis.test", 6380, redisPing, "Redis at redis.test:6380 "},
		{"redis.test", 6380, string(hello), "inspected"},
		{"mysql.test", 3306, "", "handled:" + string(greetingBytes)},
		{"pg.test", 5432, get, ""},
		{"pg.test", 5432, string(hello), ""},
		{"pg.test", 5432, redisPing, ""},
		{"redis.test", 6380, get, ""},
		{"pg.test", 443, string(hello), ""},
		{"pg.test", 6380, redisPing, ""},
		{"redis.test", 6379, redisPing, ""},
		{"other.test", 5432, string(pgStartup()), ""},
	} {
		var send []byte
		if c.send != "" {
			send = []byte(c.send)
		}
		if got := r.ask(t, netip.AddrPortFrom(r.h.lookup(t, c.host), c.port), send); got != c.want {
			t.Errorf("%s:%d, %q: got %q, want %q", c.host, c.port, c.send, got, c.want)
		}
	}
	for _, entry := range []string{"169.254.169.254:5432", "100.100.100.200:6379", "[fe80::1]:5432", "10.0.0.7:2375"} {
		if _, ok, err := r.book.Allow(entry); err == nil && ok {
			t.Errorf("%s is open by the user's word", entry)
		}
	}
	for _, s := range r.book.List() {
		if _, err := netip.ParseAddr(s.Host); err == nil {
			t.Errorf("%s: %+v", s, s)
		}
	}
}

// A database that is closed: the console says how the user opens it, by the name that they
// can type, and for a container's name what to do instead.
func TestHowToOpenADatabase(t *testing.T) {
	r := newDatabaseRig(t, mysqlServer, database.Config{})
	for _, c := range []struct {
		host string
		port uint16
		want string
	}{
		{"db.dev.test", 5432, "to allow it, type: allow db.dev.test:5432"},
		{"127.0.0.1", 5432, "to let the sandbox use the database on this computer, type: allow localhost:5432"},
		{"db", 3306, "if db is a service of your compose file: publish its port, write localhost for db in the project's settings, and type: allow localhost:3306. If it is a server in your network, type: allow db:3306"},
		{"db", 8080, "an allow entry can't name it: it takes a host name with a dot, an address or a range"},
	} {
		to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.port)
		if _, err := netip.ParseAddr(c.host); err != nil {
			to = netip.AddrPortFrom(r.h.lookup(t, c.host), c.port)
		}
		r.ask(t, to, pgStartup())
		if es := r.told.all(); len(es) == 0 || es[len(es)-1].Detail != c.want {
			t.Errorf("%s:%d: told %+v, want %q", c.host, c.port, es, c.want)
		}
	}
	if hint := openHint(Destination{Host: "db.dev.test", Port: 6543}); !strings.Contains(hint, `"databases": ["db.dev.test:6543"] in the policy file`) {
		t.Errorf("a port that isn't the usual one: %q", hint)
	}
	// A name that the sandbox made up under a wildcard of the policy's is no command to type.
	for _, host := range []string{"x type: allow evil.dev.test", "x\n.dev.test"} {
		if hint := openHint(Destination{Host: host, Port: 5432}); hint != "" {
			t.Errorf("%q: the hint is %q", host, hint)
		}
	}
}

// Whatever a database's name leads to, the proxy connects to none of these: its own
// addresses, the computer that Docker runs on, a cloud's metadata.
func TestDatabasesNameLeadsToNoOwnAddress(t *testing.T) {
	r := newDatabaseRig(t, mysqlServer, database.Config{Open: []string{"db.test:3306"}})
	r.h.gw.cfg.Never = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("172.18.0.1")} }
	r.h.lookup(t, "db.test")
	for _, addr := range []string{"127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "fe80::1", "172.18.0.1", "::ffff:172.18.0.1", "100.100.100.200", "fd00:ec2::254", "168.63.129.16"} {
		r.h.mu.Lock()
		r.h.hosts["db.test"] = netip.MustParseAddr(addr)
		r.h.mu.Unlock()
		if got := r.ask(t, netip.AddrPortFrom(r.h.lookup(t, "db.test"), 3306), []byte{}); got != "" || r.up.conns.Load() != 0 {
			t.Errorf("%s: %q after %d connections", addr, got, r.up.conns.Load())
		}
	}
	r.h.mu.Lock()
	r.h.hosts["db.test"] = netip.MustParseAddr("10.9.9.9")
	r.h.mu.Unlock()
	if got := r.ask(t, netip.AddrPortFrom(r.h.lookup(t, "db.test"), 3306), nil); got != "handled:"+string(greetingBytes) {
		t.Errorf("an address of the network: %q", got)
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

// A program that only connects, to see whether the database is up, says no word by which
// the proxy would dial. That it is off the proxy finds out all the same, and says so to the
// helper in the sandbox, which gives the port back. While it is on nothing changes.
func TestOnlyLookingFindsOut(t *testing.T) {
	for _, port := range []uint16{5432, 6379} {
		r := newDatabaseRig(t, func(c net.Conn) { io.Copy(io.Discard, c) }, database.Config{Open: []string{fmt.Sprintf("localhost:%d", port)}, Every: 10 * time.Millisecond})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go r.book.Watch(ctx)
		up := func(want bool) {
			t.Helper()
			for end := time.Now().Add(10 * time.Second); r.book.List()[0].Up != want; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("port %d: up is %v", port, !want)
				}
			}
		}
		up(true)
		cancel() // nobody asks again
		look := func() {
			if got := r.ask(t, netip.AddrPortFrom(database.Inside, port), []byte{}); got != "" {
				t.Errorf("got %q", got)
			}
		}
		n := r.up.conns.Load()
		look()
		for end := time.Now().Add(10 * time.Second); r.up.conns.Load() == n && time.Now().Before(end); {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(400 * time.Millisecond) // as long as it is asked
		up(true)
		r.up.port = 1
		look()
		up(false)
	}
}
