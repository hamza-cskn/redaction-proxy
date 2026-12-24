package gateway

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"redactproxy/internal/audit"
	"redactproxy/internal/database"
)

// A database that the user opened is open at one port and in its own protocol
// (internal/database). The connection goes to the handler that logs in for
// the sandbox, and to no other: nothing reaches that port but a login to that database.
// Uninspected lets a host's other ports and protocols through too, so no such host is one.

// notOpen is what a database's client is told, by the handler of its protocol, where the
// policy allows the host and not more. It doesn't name the host: that can be a value which the
// sandbox doesn't have.
const notOpen = "this database is not open to the sandbox. The user can open it where redactproxy launch runs: allow HOST:PORT"

// openHint tells the user how to open d, a database.
func openHint(d Destination) string {
	a := database.Address{Host: database.Host(d.Host), Port: d.Port}
	switch {
	case a.Host == database.Local:
		return "to let the sandbox use the database on this computer, type: allow " + a.String()
	case d.Marker:
		return "the name stands for a value of the store: to let the sandbox use this database, type allow with the real name and the port"
	case consoleName(d) != d.Host: // the sandbox chose it, under a wildcard of the policy's: nothing to type
		return ""
	case database.ByPort(d.Port) == "": // there the console's allow is the policy's
		return `to let the sandbox use this database, and nothing else there, write "databases": ["` + a.String() + `"] in the policy file and start again`
	}
	return "to let the sandbox use this database, and nothing else there, type: allow " + a.String()
}

// serviceHint is that for a name without a dot: mostly it is a container's, in the network of
// the project's compose file, which the sandbox isn't in.
func serviceHint(d Destination) string {
	port := strconv.Itoa(int(d.Port))
	return "if " + d.Host + " is a service of your compose file: publish its port, write localhost for " + d.Host + " in the project's settings, and type: allow localhost:" + port +
		". If it is a server in your network, type: allow " + d.Host + ":" + port
}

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
	case kind == KindTLS && may(database.Redis) && d.Database.Host != database.Local && g.cfg.Inspect != nil:
		g.record(audit.Allowed, d, "databases", "") // rediss://: what is in it, the inspector sees
		g.cfg.Inspect(pc, d, kind)
	case quiet: // it only looked whether somebody is there
		pc.Close()
		g.cfg.Databases.Look(d.Database)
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

// metadata are the addresses of clouds' metadata services that aren't link-local, as
// 169.254.169.254 is: Alibaba Cloud's, AWS's in IPv6, Azure's, Oracle's.
var metadata = []netip.Addr{netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("192.0.0.192")}

// NoDatabase reports whether a is never taken for the address of a database, whoever names
// it: one that the gateway never dials, own's or another. own is Config.Never.
func NoDatabase(a netip.Addr, own func() []netip.Addr) bool {
	return neverOf(a, own) || slices.Contains(metadata, a.Unmap())
}

// dialLocal connects to a database on the user's own computer. The console is told when
// nobody is there.
func (g *Gateway) dialLocal(ctx context.Context, d Destination) (net.Conn, error) {
	c, err := g.cfg.Databases.Dial(ctx, d.Database.Port)
	if err != nil {
		g.tell(d, "the sandbox can't reach a database on this computer: nothing answers there", "start it, for example with: docker compose up -d", "")
	}
	return c, err
}
