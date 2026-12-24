package gateway

import (
	"bytes"
	"context"
	"io"
	"net"
	"time"

	"redactproxy/internal/audit"
	"redactproxy/internal/database"
)

// A database that the user opened is open at one port and in its own protocol
// (internal/database). The connection goes to the handler that logs in for
// the sandbox, and to no other: nothing reaches that port but a login to that database.
// Uninspected lets a host's other ports and protocols through too, so no such host is one.

// inside takes a connection from the helper in the sandbox (database.Listen).
func (g *Gateway) inside(c net.Conn, port uint16) {
	d := Destination{Host: database.Local, Port: port, Asked: database.Local}
	var ok bool
	switch d.Database, ok = g.cfg.Databases.Find(d.Host, port); {
	case port == database.PortsPort:
		g.cfg.Databases.Follow(c)
	case ok:
		g.database(c, d)
	default:
		g.record(audit.Blocked, d, "", "no database that is open")
		c.Close()
	}
}

// database takes a connection to d, a database.
func (g *Gateway) database(c net.Conn, d Destination) {
	done, ok := g.cfg.Databases.Hold(d.Database, c)
	defer done()
	if !ok { // closed just now
		c.Close()
		return
	}
	// The port says which database it is, or else what the connection begins with. A MySQL
	// client waits for the server's greeting, so at its port nobody is waited for.
	pc, kind, quiet, is := c, KindRaw, true, database.ByPort(d.Port)
	may := func(k database.Kind) bool { return is == "" || is == k }
	switch is {
	case database.MySQL:
	case "":
		pc, kind, quiet = g.sniff(c, g.cfg.SniffTimeout)
	default:
		pc, kind, quiet = g.sniff(c, max(g.cfg.SniffTimeout, patience))
	}
	switch {
	case kind == KindPostgres && may(database.Postgres) && g.cfg.Postgres != nil:
		g.record(audit.Allowed, d, "databases", "")
		g.cfg.Postgres(pc, d, "")
	case kind == KindRedis && may(database.Redis) && g.cfg.Redis != nil:
		g.record(audit.Allowed, d, "databases", "")
		g.cfg.Redis(pc, d, "")
	case quiet && may(database.MySQL) && g.cfg.MySQL != nil:
		g.record(audit.Allowed, d, "databases", "")
		g.mysql(pc, d)
	case quiet: // it only looked whether somebody is there
		pc.Close()
	default:
		reason := "it is not the protocol of the database that is open there"
		g.cfg.Log.Warn("connection blocked", "reason", reason, "host_sha256", hashed(d.Host), "port", d.Port)
		g.record(audit.Blocked, d, "databases", reason)
		g.blocked(d, reason, "")
		pc.Close()
	}
}

// mysql connects c to a MySQL server, which has to say that it is one.
func (g *Gateway) mysql(c net.Conn, d Destination) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	up, err := g.DialDestination(ctx, d)
	cancel()
	if err != nil {
		g.cfg.Log.Warn("upstream connection failed", "host_sha256", hashed(d.Host), "port", d.Port)
		c.Close()
		return
	}
	up.SetReadDeadline(time.Now().Add(dialTimeout))
	first, greeting := mysqlGreeting(up)
	up.SetReadDeadline(time.Time{})
	if !greeting {
		g.cfg.Log.Warn("connection blocked", "reason", "no MySQL server is there", "host_sha256", hashed(d.Host), "port", d.Port)
		c.Close()
		up.Close()
		return
	}
	g.cfg.MySQL(c, &prefixConn{Conn: up, r: io.MultiReader(bytes.NewReader(first), up)}, d, "")
}

// dialLocal connects to a database on the user's own computer. The console is told when
// nobody is there.
func (g *Gateway) dialLocal(ctx context.Context, d Destination) (net.Conn, error) {
	c, err := g.cfg.Databases.Dial(ctx, d.Database.Port)
	if err != nil {
		g.tell(d, "the sandbox can't reach a database on this computer: nothing answers there", "start it, for example with: docker compose up -d")
	}
	return c, err
}
