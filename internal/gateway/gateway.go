// Package gateway is the agent container's transparent egress gateway.
// iptables redirects every outbound connection here; the
// gateway learns the original destination, maps synthetic addresses back
// to the name the agent resolved, enforces the allowlist on the
// real destination, and hands HTTP and TLS to the inspector. Other TCP
// passes through uninspected, as does TLS to pinned hosts; a
// Postgres, Redis or MySQL connection has its login done by the proxy
// first.
package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/database"
	"redactproxy/internal/marker"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/netutil"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Kind is what a connection carries, judged from its first bytes.
type Kind int

const (
	KindRaw Kind = iota
	KindTLS
	KindHTTP
	// KindPostgres is raw TCP whose first packet is a Postgres client's.
	KindPostgres
	// KindRedis is raw TCP that begins with a Redis client's command.
	KindRedis
)

// Destination is where a connection goes.
type Destination struct {
	Host   string // the real host name or IP literal: what the allowlist sees and the gateway dials
	Port   uint16
	Asked  string // the name the agent resolved (a hostname or a marker) or an address's stand-in; "" for an IP literal
	Marker bool   // Asked is an ip or hostname marker, or a stand-in of one
	// Database is set for a database that is open (databases.go), and says where it is.
	Database database.Address
}

// name is d's host as it may be shown: what the sandbox asked for where that stands
// for a value of the store.
func (d Destination) name() string {
	if d.Marker {
		return d.Asked
	}
	return d.Host
}

// Inspector handles an HTTP or TLS connection to an allowed destination.
// It owns c and must close it.
type Inspector func(c net.Conn, d Destination, k Kind)

// Names maps synthetic addresses back to names; *sinkhole.Server is one.
type Names interface {
	Lookup(netip.Addr) (sinkhole.Target, bool)
}

// Config configures a gateway.
type Config struct {
	Policy  *Policy
	OrigDst func(net.Conn) (netip.AddrPort, error) // SO_ORIGINAL_DST in the container
	Names   Names
	Store   *store.Store
	// Resolve looks up a real name; Dial connects. Neither is redirected:
	// the rules match the agent's traffic only.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// Proxy is the proxy the host's network has in front of the internet;
	// nil: none. Only DialVerified goes through it.
	Proxy   *netproxy.Proxy
	Inspect Inspector // nil: HTTP and TLS are refused (fail closed)
	// Postgres handles a Postgres connection, and must close it: one to a
	// host the policy lets go uninspected, to log in for the sandbox, or,
	// with refused set, one strict mode refuses, to tell the client why.
	// Nil: a Postgres connection is raw TCP like any other.
	Postgres func(c net.Conn, d Destination, refused string)
	// Redis handles a Redis connection in clear, under the same terms.
	Redis func(c net.Conn, d Destination, refused string)
	// MySQL handles a connection whose server spoke first, with the
	// greeting of a MySQL or MariaDB server, and must close both: c, on
	// which the client has sent nothing, and up, the connection to the
	// server with its greeting still to read. With refused set, strict
	// mode refuses the connection, to MySQL's port: up is nil, and the
	// client is told why. Nil: such a connection is raw TCP like any other.
	MySQL        func(c, up net.Conn, d Destination, refused string)
	Pool         netip.Prefix
	SniffTimeout time.Duration // how long to wait for a client that speaks first
	Log          *slog.Logger
	// Strict: the sandbox holds markers only. A destination named
	// in clear by a value the dictionary knows is a leak or a guess: refused,
	// with an alarm. Raw TCP and passthrough TLS go only to hosts the policy
	// lets go uninspected.
	Strict bool
	// Known finds a dictionary value in a name; Alarm raises an alarm.
	Known func(s string) (id, typ string, ok bool)
	Alarm func(alarm.Event)
	// Hides reports whether the proxy would hide something in a name, were it
	// in a text: an internal host's, or what looks like a secret. The console
	// is told of such a destination by itself. Nil: of each.
	Hides func(name string) bool
	// Never are more addresses never dialed in strict mode: the proxy's own
	// and its default gateway (the Docker host). It is asked each time: the
	// network for the TUI joins the proxy after its start.
	Never func() []netip.Addr
	// Databases are open for their protocol alone, whatever Policy says of them
	// (databases.go).
	Databases *database.Book
	// Audit records each connection's destination, let through or blocked.
	Audit *audit.Log
}

// Gateway accepts redirected connections. It is safe for concurrent use.
type Gateway struct {
	cfg  Config
	mu   sync.Mutex
	told map[string]time.Time // the blocked destinations the console was told of, and when
}

// A blocked destination's name is the sandbox's text. The console gets at
// most maxName bytes of it, and is told of a destination once in retell,
// of maxTold destinations at most in that time: the sandbox can neither
// forge a console line nor fill the console.
const (
	maxName = 100
	maxTold = 64
	retell  = 10 * time.Minute
)

const wasBlocked = "a connection from the sandbox was blocked: "

// blocked tells the console that a connection to d was refused and why,
// once per destination and reason in retell. hint says what the user can
// do about it, if anything. The log has the block already, with the name
// hashed.
func (g *Gateway) blocked(d Destination, reason, hint string) {
	g.tell(d, wasBlocked+reason, hint, "")
}

// Unreached tells the console, in the same measure, that a host which the
// sandbox may reach was not, and why. It returns the reason in plain words
// and without the name; "" for one that isn't the network's.
func (g *Gateway) Unreached(d Destination, err error) string {
	if errors.Is(err, context.Canceled) { // the sandbox gave up
		return ""
	}
	why, hint := netproxy.Why(err)
	switch {
	case why != "":
	case errors.Is(err, errNotPublic):
		why, hint = "its address isn't a public one", "a registry sent the request on to it"
	default:
		why = netutil.Why(err.Error())
	}
	if why != "" {
		g.tell(d, "the sandbox can't reach a host: "+why, hint, "")
	}
	return why
}

// tell raises the event. allow is its Allow.
func (g *Gateway) tell(d Destination, kind, hint, allow string) {
	if g.cfg.Alarm == nil {
		return
	}
	dest := ""
	if name := consoleName(d); name != "" {
		dest = name + ":" + strconv.Itoa(int(d.Port))
	}
	e := alarm.Event{Severity: alarm.Notice, Face: "gateway", Kind: kind, Dest: dest, Detail: hint, Allow: allow, ConsoleOnly: true}
	now := time.Now()
	g.mu.Lock()
	for k, t := range g.told {
		if now.Sub(t) >= retell {
			delete(g.told, k)
		}
	}
	key := dest + " " + kind
	if _, ok := g.told[key]; ok || len(g.told) > maxTold {
		g.mu.Unlock()
		return
	}
	if g.told == nil {
		g.told = map[string]time.Time{}
	}
	if len(g.told) == maxTold {
		key = "" // the last line: it takes the place that closes the list
		e = alarm.Event{Severity: alarm.Notice, Face: "gateway", ConsoleOnly: true,
			Kind: "more connections from the sandbox were blocked or failed; further destinations are not shown for a while (the proxy's log has each, the name hashed)"}
	}
	g.told[key] = now
	g.mu.Unlock()
	g.cfg.Alarm(e)
}

// answerRE is an answer to one of the console's questions, by its number.
var answerRE = regexp.MustCompile(`(?i)(?:approve|deny)[^a-z0-9]*[0-9]+`)

// Quiet is s, which the sandbox chose or can have chosen, without an answer
// in it: the user could take that for an advice, and type it.
func Quiet(s string) string { return answerRE.ReplaceAllString(s, "(misleading)") }

// consoleName is d's name for the console, with only the characters a host
// name or an address is made of. The end of a long one: that says whose it is.
func consoleName(d Destination) string {
	b := []byte(d.name())
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == ':') {
			b[i] = '?'
		}
	}
	name := Quiet(string(b))
	if len(name) > maxName {
		return "…" + name[len(name)-maxName:]
	}
	return name
}

// record writes what became of a connection to d to the audit trail.
func (g *Gateway) record(event string, d Destination, entry, reason string) {
	g.cfg.Audit.Record(audit.Event{Event: event, Face: "gateway", Host: d.name(), Port: d.Port, Entry: entry, Reason: reason})
}

// recordBlocked is record for a connection that is blocked, and writes it to
// the log too, where names are hashed.
func (g *Gateway) recordBlocked(d Destination, entry, reason string) {
	g.cfg.Log.Warn("connection blocked", "reason", reason, "host_sha256", netutil.Hashed(d.Host), "port", d.Port)
	g.record(audit.Blocked, d, entry, reason)
}

// NotADownload tells the console of a request to a host that is open for
// downloads only, and that this was none: GitHub's, without a login
// (Policy.PublicGitHub), and those of Policy.ReadOnly.
func (g *Gateway) NotADownload(d Destination) {
	reason, short := OnlyDownloads, "not a download without a login"
	if g.cfg.Policy.ReadOnly(d.Host) {
		reason, short = OnlyReads, "not a download"
	}
	g.record(audit.Blocked, d, "", short)
	g.blocked(d, reason, "to allow everything there, type: allow "+d.Host)
}

// HeldBack tells the console that a file from d, a host the sandbox may reach,
// was held back, since nobody can look into it (egress), and what would let it
// in. An allow entry, which the host has, doesn't.
func (g *Gateway) HeldBack(d Destination) {
	g.record(audit.Blocked, d, "", "a file that can't be redacted")
	hint := `to let its files in unread, add ` + consoleName(d) + ` to "registries" in the policy file and start again`
	_, err := hostPattern(d.Host)
	switch {
	case g.cfg.Policy.DataHost(d.Host):
		hint = `"data_hosts" in the policy file keeps them out`
	case d.Marker:
		hint = `its name stands for a value of the store: to let its files in unread, add that value's real name to "registries" in the policy file and start again`
	case err != nil || consoleName(d) != d.Host: // no entry can name it, or it isn't shown whole
		hint = ""
	}
	g.tell(d, "a file from a host was held back: it isn't text, so the proxy can't hide what is secret in it", hint, "")
}

// notListed writes down that a connection to d was blocked because the allow
// list doesn't hold it.
func (g *Gateway) notListed(d Destination) {
	g.recordBlocked(d, "", "not allowlisted")
	g.notAllowed(d)
}

// notAllowed tells the console of a destination the allow list doesn't
// hold, with the console command that allows it where one would.
func (g *Gateway) notAllowed(d Destination) {
	reason := "the destination is not in the policy's allow list"
	github := g.cfg.Policy.PublicGitHub(d.Host)
	if github {
		reason = OnlyDownloads
	}
	a, err := netip.ParseAddr(d.Host)
	named := err != nil
	switch {
	case g.cfg.Databases != nil && database.IsLocal(netutil.NormHost(d.Host)) && database.ByPort(d.Port) != "":
		g.blocked(d, reason, openHint(d))
	case d.Marker:
		g.blocked(d, reason, "the name stands for a value of the store: allow that value's real name or address")
	case g.cfg.Databases != nil && err != nil && !strings.Contains(d.Host, ".") && consoleName(d) == d.Host && database.ByPort(d.Port) != "":
		g.blocked(d, reason, serviceHint(d))
	case g.cfg.Policy.Anthropic(d.Host):
		g.blocked(d, "Anthropic's hosts are reached only through the proxy's LLM endpoint", "")
	case err == nil && g.cfg.Strict && g.never(a):
		g.blocked(d, "an address the proxy never connects to (loopback, link-local such as the cloud metadata address, or the proxy's own)", "")
	default:
		entry := d.Host
		if d.Port != 80 && d.Port != 443 {
			entry = net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port)))
		}
		// Only a command that would be taken, and would open this.
		r, err := parseAllow(entry)
		switch {
		case err != nil || !r.matches(netutil.NormHost(d.Host), d.Port):
			g.blocked(d, reason, "an allow entry can't name it: it takes a host name with a dot, an address or a range")
		case entry != consoleName(Destination{Host: entry}):
			g.blocked(d, reason, `its name is not shown whole here: to allow it, add it to "allow" in the policy file and start again`)
		default:
			allow := ""
			if named && entry == d.Host && !github && g.cfg.Hides != nil && !g.cfg.Hides(d.Host) {
				allow = entry
			}
			g.tell(d, wasBlocked+reason, "to allow it, type: allow "+entry, allow)
		}
	}
}

// New returns a gateway.
func New(cfg Config) *Gateway {
	if !cfg.Pool.IsValid() {
		cfg.Pool = netip.MustParsePrefix("198.18.0.0/15")
	}
	if cfg.SniffTimeout == 0 {
		cfg.SniffTimeout = 300 * time.Millisecond
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Gateway{cfg: cfg}
}

// Serve handles connections from l until it is closed.
func (g *Gateway) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go g.handle(c)
	}
}

func (g *Gateway) handle(c net.Conn) {
	orig, err := g.cfg.OrigDst(c)
	if err != nil {
		g.cfg.Log.Warn("connection without original destination", "err", err)
		c.Close()
		return
	}
	if g.cfg.Databases != nil && orig.Addr().Unmap() == database.Inside {
		g.inside(c, orig.Port())
		return
	}
	d, err := g.destination(orig)
	if err != nil {
		g.cfg.Log.Warn("connection blocked", "reason", err.Error(), "port", orig.Port())
		g.record(audit.Blocked, Destination{Port: orig.Port()}, "", err.Error())
		g.blocked(Destination{Port: orig.Port()}, err.Error(), "")
		c.Close()
		return
	}
	if g.namedInClear(d) {
		c.Close()
		return
	}
	entry, ok := g.cfg.Policy.AllowedBy(d.Host, d.Port)
	if a, named := g.cfg.Databases.Find(d.Host, d.Port); named && !(ok && g.cfg.Policy.Uninspected(d.Host)) {
		d.Database = a
		g.database(c, d)
		return
	}
	// GitHub can be open for downloads without a login. Which request is one
	// only the inspector sees, so nothing goes there but through it.
	github := !ok && !d.Marker && d.Port == 443 && g.cfg.Inspect != nil && g.cfg.Policy.PublicGitHub(d.Host)
	if !ok && !github {
		g.notListed(d)
		c.Close()
		return
	}
	// A MySQL client waits for the server's greeting. On MySQL's port,
	// toward a host that is reached uninspected anyway, the client is not
	// waited for: each new connection would pay the whole wait.
	wait, uninspected := g.cfg.SniffTimeout, g.cfg.Policy.Uninspected(d.Host)
	switch mysql := d.Port == mysqlPort && g.cfg.MySQL != nil; {
	case mysql && uninspected:
		wait = 0
	case !mysql && !uninspected && g.cfg.Strict, clientFirst(d.Port):
		wait = max(wait, patience)
	}
	pc, kind, quiet := g.sniff(c, wait)
	if github {
		if kind != KindTLS {
			g.notListed(d)
			pc.Close()
			return
		}
		g.cfg.Inspect(pc, d, kind) // which records what becomes of it
		return
	}
	// A database connection is raw TCP that a handler logs in first.
	var login func(net.Conn, Destination, string)
	switch kind {
	case KindPostgres:
		login = g.cfg.Postgres
	case KindRedis:
		login = g.cfg.Redis
	}
	raw := kind == KindRaw || kind == KindPostgres || kind == KindRedis
	if g.cfg.Strict && (raw || g.cfg.Policy.Passthrough(d.Host)) && !uninspected {
		g.recordBlocked(d, entry, "uninspected traffic in strict mode")
		if login == nil && kind == KindRaw && quiet && d.Port == mysqlPort && g.cfg.MySQL != nil {
			login = func(c net.Conn, d Destination, refused string) { g.cfg.MySQL(c, nil, d, refused) }
		}
		g.refuseUninspected(pc, d, login)
		return
	}
	switch {
	case login != nil && uninspected:
		g.record(audit.Allowed, d, entry, "")
		login(pc, d, "")
	case raw, kind == KindTLS && g.cfg.Policy.Passthrough(d.Host):
		g.record(audit.Allowed, d, entry, "")
		g.tunnel(pc, d, kind == KindRaw && quiet && g.cfg.MySQL != nil && uninspected)
	case g.cfg.Inspect == nil:
		g.recordBlocked(d, entry, "inspection unavailable")
		pc.Close()
	default:
		g.record(audit.Allowed, d, entry, "")
		g.cfg.Inspect(pc, d, kind)
	}
}

// namedInClear raises the alarm for a destination that strict mode refuses: the
// sandbox named it by a value that it knows by a marker only.
func (g *Gateway) namedInClear(d Destination) bool {
	if !g.cfg.Strict || d.Marker || g.cfg.Known == nil {
		return false
	}
	id, typ, ok := g.cfg.Known(d.Host)
	if ok {
		g.cfg.Alarm(alarm.Event{Face: "gateway", Kind: "a connection to a destination the dictionary knows, named in clear",
			MarkerID: id, Type: typ, Detail: "refused"})
		g.cfg.Audit.Record(audit.Event{Event: audit.Blocked, Face: "gateway", Port: d.Port, MarkerID: id, Type: typ,
			Reason: "a destination the dictionary knows, named in clear"})
	}
	return ok
}

// refuseUninspected tells the console, and a database's client by login, that
// strict mode refuses c. login is nil for what is no database.
func (g *Gateway) refuseUninspected(c net.Conn, d Destination, login func(c net.Conn, d Destination, refused string)) {
	reason, hint := "it is not HTTP or TLS the proxy can inspect (a database, another protocol, or TLS the policy passes through), "+
		`which goes only to a host under "uninspected"`, `to let it through unredacted, add the host to "uninspected" in the policy file and start again`
	if g.cfg.Databases != nil && login != nil {
		reason, hint = "it is a database that isn't open", openHint(d)
	}
	g.blocked(d, reason, hint)
	if login == nil {
		c.Close()
		return
	}
	login(c, d, notOpen)
}

var (
	errStale         = errors.New("synthetic address without a mapping")
	errUnknownMarker = errors.New("marker not registered in this container")
)

// destination maps the address the agent connected to back to the real
// destination.
func (g *Gateway) destination(orig netip.AddrPort) (Destination, error) {
	a := orig.Addr().Unmap()
	if standin.IPv4.Contains(a) || standin.IPv6.Contains(a) {
		// An address's stand-in: the connection goes to the real address,
		// which the policy then judges like any other.
		if g.cfg.Store == nil {
			return Destination{}, errUnknownMarker
		}
		id, _ := g.cfg.Store.AliasID(a.String())
		e, ok := g.cfg.Store.InScope(id)
		if !ok || e.Type != marker.IP {
			return Destination{}, errUnknownMarker
		}
		return Destination{Host: e.Value, Port: orig.Port(), Asked: a.String(), Marker: true}, nil
	}
	if !g.cfg.Pool.Contains(a) {
		return Destination{Host: a.String(), Port: orig.Port()}, nil
	}
	t, ok := g.cfg.Names.Lookup(a)
	if !ok {
		return Destination{}, errStale
	}
	d := Destination{Host: t.Name, Port: orig.Port(), Asked: t.Name, Marker: t.Marker}
	if t.Marker {
		ms := standin.FindAll(g.cfg.Store, t.Name)
		if len(ms) != 1 {
			return Destination{}, errUnknownMarker
		}
		e, ok := g.cfg.Store.InScope(ms[0].ID)
		if !ok || e.Type != ms[0].Type {
			return Destination{}, errUnknownMarker
		}
		d.Host = e.Value
	}
	return d, nil
}

// prefixConn replays bytes read while sniffing before the rest of the
// connection.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (p *prefixConn) CloseWrite() error { return netutil.CloseWrite(p.Conn) }

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("HEAD "), []byte("DELETE "),
	[]byte("PATCH "), []byte("OPTIONS "), []byte("CONNECT "), []byte("TRACE "),
	[]byte("PRI ")} // HTTP/2 in clear, by prior knowledge

// postgres reports whether b, a connection's first eight bytes, begin a
// Postgres client's first packet: its length, then the code of a request
// for TLS or GSSAPI encryption, of a cancel request, or protocol version 3.
func postgres(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	n, code := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
	switch {
	case code == 80877103, code == 80877104:
		return n == 8
	case code == 80877102:
		return n >= 16 && n <= 12+256
	}
	return code>>16 == 3 && n >= 8 && n <= 10000
}

// redis reports whether b, a connection's first eight bytes, begin a
// Redis client's command in RESP: an array of bulk strings,
// "*<n>\r\n$<len>\r\n", with neither number zero or written with a
// leading zero. A command in the inline form (a line of words) is not
// told from other traffic.
func redis(b []byte) bool { return len(b) == 8 && respRE.Match(b) }

var respRE = regexp.MustCompile(`^\*[1-9][0-9]*\r\n\$[1-9][0-9]*(\r\n?)?$`)

// sniff reads the first bytes the client sends, for as long as wait. A
// client that sends nothing in time speaks second (SMTP, MySQL): its
// connection is raw, and quiet.
// Postgres' packets begin with a zero byte of their length, and may hold a
// space in it: those are read to the eighth byte.
func (g *Gateway) sniff(c net.Conn, wait time.Duration) (pc net.Conn, kind Kind, quiet bool) {
	var buf [8]byte
	n := 0
	c.SetReadDeadline(time.Now().Add(wait))
	for wait > 0 && n < len(buf) {
		m, err := c.Read(buf[n:])
		n += m
		if err != nil || (n > 0 && buf[0] == 0x16) || (n > 0 && buf[0] != 0 && bytes.IndexByte(buf[:n], ' ') >= 0) {
			break
		}
	}
	c.SetReadDeadline(time.Time{})
	pc = &prefixConn{Conn: c, r: io.MultiReader(bytes.NewReader(bytes.Clone(buf[:n])), c)}
	switch {
	case n > 0 && buf[0] == 0x16:
		return pc, KindTLS, false
	case postgres(buf[:n]):
		return pc, KindPostgres, false
	case redis(buf[:n]):
		return pc, KindRedis, false
	case n > 0:
		for _, m := range httpMethods {
			if bytes.HasPrefix(buf[:n], m) {
				return pc, KindHTTP, false
			}
		}
	}
	return pc, KindRaw, n == 0
}

const mysqlPort = 3306

// patience is the wait for a client where strict mode refuses the one that
// speaks second, and where none does (clientFirst). A refusal has time; a client
// that is only slow, as each is on a busy machine, would be refused with it, or
// taken for a protocol the proxy doesn't know: its markers would stay markers.
const patience = 3 * time.Second

// clientFirst reports whether the client speaks first in the protocol of the port.
func clientFirst(port uint16) bool {
	k := database.ByPort(port)
	return port == 80 || port == 443 || k == database.Postgres || k == database.Redis
}

// mysqlGreeting reads a server's first bytes for as long as they may begin
// the greeting of a MySQL or MariaDB server: a packet's header (the length
// of a greeting in three bytes, then sequence number 0) and protocol
// version 10. It returns what it read, and whether that is such a
// beginning. Every byte is judged as it comes, so another protocol's
// first bytes are held back only while they read as these do.
func mysqlGreeting(r io.Reader) ([]byte, bool) {
	var b [5]byte
	for n := 0; ; {
		m, err := r.Read(b[n:])
		n += m
		for i, x := range b[:n] {
			// A greeting is some 80 bytes and the server's version.
			if (i == 1 && (x > 1 || x == 0 && b[0] < 40)) || (i == 2 || i == 3) && x != 0 || i == 4 && x != 10 {
				return b[:n], false
			}
		}
		if n == len(b) {
			return b[:], true
		}
		if err != nil {
			return b[:n], false
		}
	}
}

// DialDestination connects to d's real address. A name is resolved by the
// proxy itself; synthetic addresses are never dialed. The console is told
// when d can't be reached.
func (g *Gateway) DialDestination(ctx context.Context, d Destination) (net.Conn, error) {
	if d.Database.Host == database.Local {
		return g.dialLocal(ctx, d)
	}
	c, err := g.dial(ctx, d, func(a netip.Addr) bool {
		return !g.barred(a) && (d.Database.Host == "" || !NoDatabase(a, g.cfg.Never))
	})
	if err != nil {
		g.Unreached(d, err)
	}
	return c, err
}

// dial connects to d at an address that may says yes to.
func (g *Gateway) dial(ctx context.Context, d Destination, may func(netip.Addr) bool) (net.Conn, error) {
	port := strconv.Itoa(int(d.Port))
	if a, err := netip.ParseAddr(d.Host); err == nil {
		if !may(a) {
			return nil, errBarred
		}
		return g.cfg.Dial(ctx, "tcp", net.JoinHostPort(a.String(), port))
	}
	addrs, err := g.cfg.Resolve(ctx, d.Host)
	if err != nil {
		return nil, err
	}
	last := errNoAddress
	for _, a := range addrs {
		if !may(a) {
			continue
		}
		c, err := g.cfg.Dial(ctx, "tcp", net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// DialVerified is DialDestination for a caller that verifies the server's
// certificate for d.Host before it sends anything. Where the host's network
// has a proxy in front of the internet, the connection goes through that,
// and the proxy looks the name up: the address isn't seen here, and can't
// be judged. The certificate does it instead. Wherever a name is pointed to,
// a server has to prove there that it is d.Host, which no metadata
// endpoint, service on a loopback or Docker host can. Traffic without that
// proof (HTTP in clear, raw TCP, TLS passed through) never goes this way.
func (g *Gateway) DialVerified(ctx context.Context, d Destination) (net.Conn, error) {
	if !g.cfg.Proxy.Covers(d.Host, d.Port) {
		return g.DialDestination(ctx, d)
	}
	if a, err := netip.ParseAddr(d.Host); err == nil && g.barred(a) {
		return nil, errBarred
	}
	c, err := g.cfg.Proxy.DialContext(ctx, "tcp", net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port))))
	if err != nil {
		g.Unreached(d, err)
	}
	return c, err
}

// DialPublic is DialVerified for a host that the policy doesn't have, where a
// registry keeps a file (Policy.SendsOn). It connects to an address of the
// public internet and to no other, judged once the name is looked up: no
// redirect leads into the network this computer is in, whatever its name says.
func (g *Gateway) DialPublic(ctx context.Context, d Destination) (net.Conn, error) {
	c, err := g.dialPublic(ctx, d)
	if err != nil {
		g.Unreached(d, err)
	}
	return c, err
}

func (g *Gateway) dialPublic(ctx context.Context, d Destination) (net.Conn, error) {
	if _, err := netip.ParseAddr(d.Host); err == nil {
		return nil, errNotPublic // a registry names a host
	}
	if !g.cfg.Proxy.Covers(d.Host, d.Port) {
		c, err := g.dial(ctx, d, g.public)
		if err == errNoAddress {
			err = errNotPublic
		}
		return c, err
	}
	// The network's proxy looks the name up and its certificate judges what
	// it found (DialVerified).
	if !g.Public(ctx, d) {
		return nil, errNotPublic
	}
	return g.DialVerified(ctx, d)
}

// Public reports whether d is a host of the public internet: a name, and every
// address that it has here is one of the public's. A name that isn't known here is
// one if the host's network has a proxy in front of the internet, which looks it
// up: a name of the network's own is known here too.
func (g *Gateway) Public(ctx context.Context, d Destination) bool {
	if _, err := netip.ParseAddr(d.Host); err == nil {
		return false
	}
	look, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	addrs, _ := g.cfg.Resolve(look, d.Host)
	if len(addrs) == 0 {
		return g.cfg.Proxy.Covers(d.Host, d.Port)
	}
	return !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !g.public(a) })
}

// public is public without what is this proxy's own, whatever its address.
func (g *Gateway) public(a netip.Addr) bool {
	return public(a) && !g.cfg.Pool.Contains(a.Unmap()) && !g.never(a)
}

var errBarred = errors.New("gateway: refusing to dial a synthetic, local or link-local address")

var errNoAddress = errors.New("gateway: no address")

var errNotPublic = errors.New("gateway: refusing to follow a redirect to an address that isn't public")

// barred reports whether the gateway refuses to dial a.
func (g *Gateway) barred(a netip.Addr) bool {
	return g.cfg.Pool.Contains(a.Unmap()) || (g.cfg.Strict && g.never(a))
}

func (g *Gateway) never(a netip.Addr) bool { return neverOf(a, g.cfg.Never) }

func neverOf(a netip.Addr, own func() []netip.Addr) bool {
	return never(a) || own != nil && slices.ContainsFunc(own(), func(n netip.Addr) bool { return n.Unmap() == a.Unmap() })
}

// never: addresses the gateway never dials, whatever the policy says:
// loopback (the proxy's own listeners), link-local (the cloud metadata
// endpoint, 169.254.169.254), unspecified and multicast.
func never(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsInterfaceLocalMulticast()
}

// public reports whether a is an address of the public internet. The rest
// belongs to the network this computer is in or a provider's, to the computer
// itself, to nobody (documentation, benchmarks), or leads to an IPv4 address
// that can't be judged here (6to4, Teredo, NAT64).
func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && (a.Is4() || globalV6.Contains(a)) &&
		!slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) })
}

// globalV6 are the IPv6 addresses given out for the public internet, and
// notPublic what public takes out beyond the ranges that netip knows (IANA's
// registries of special-purpose addresses).
var (
	globalV6  = netip.MustParsePrefix("2000::/3")
	notPublic = func() (out []netip.Prefix) {
		for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
			"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}()
)

const dialTimeout = 15 * time.Second

// lookupTimeout is how long DialPublic waits for a name that the network's
// proxy looks up as well: where only that knows the names of the internet,
// this computer's resolver may not answer.
const lookupTimeout = 3 * time.Second

// connect is DialDestination for a connection that nobody inspects; nil: it
// failed, and the log says so.
func (g *Gateway) connect(d Destination) net.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	up, err := g.DialDestination(ctx, d)
	if err != nil {
		g.cfg.Log.Warn("upstream connection failed", "host_sha256", netutil.Hashed(d.Host), "port", d.Port)
		return nil
	}
	return up
}

// tunnel copies bytes both ways, uninspected. With watch set, the client
// has sent nothing yet and the server may be a MySQL server, which speaks
// first: if its first bytes begin a greeting and the client is still
// silent, the connection is the MySQL handler's. The client's bytes go to
// the server from the start, so a protocol in which the client speaks
// first, late, is not held up by the watch.
func (g *Gateway) tunnel(c net.Conn, d Destination, watch bool) {
	defer c.Close()
	up := g.connect(d)
	if up == nil {
		return
	}
	defer up.Close()
	type copied struct {
		n   int64
		err error
	}
	toServer := func() chan copied {
		done := make(chan copied, 1)
		go func() {
			n, err := io.Copy(up, c)
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				netutil.CloseWrite(up)
			}
			done <- copied{n, err}
		}()
		return done
	}
	done := toServer()
	var fromServer io.Reader = up
	if watch {
		first, greeting := mysqlGreeting(up)
		// Whatever was read is the next reader's: no byte is lost.
		fromServer = io.MultiReader(bytes.NewReader(first), up)
		if greeting {
			// The client is taken back from the copy: a read deadline in
			// the past ends its read with no byte taken.
			c.SetReadDeadline(time.Unix(1, 0))
			r := <-done
			c.SetReadDeadline(time.Time{})
			stopped := errors.Is(r.err, os.ErrDeadlineExceeded)
			if stopped && r.n == 0 {
				g.cfg.MySQL(c, &prefixConn{Conn: up, r: fromServer}, d, "")
				return
			}
			// The client spoke before the server did, as no MySQL client
			// does, or is gone: the tunnel goes on.
			done = nil
			if stopped {
				done = toServer()
			}
		}
	}
	io.Copy(c, fromServer)
	netutil.CloseWrite(c)
	if done != nil {
		<-done
	}
}
