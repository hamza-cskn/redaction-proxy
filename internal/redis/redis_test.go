package redis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/ca"
	"redactproxy/internal/database"
	"redactproxy/internal/dblogin"
	"redactproxy/internal/detect"
	"redactproxy/internal/egress"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// --- a fake Redis server -------------------------------------------------------

// server is as much of a Redis server as a login needs: a password for
// the default user, an ACL user, and a few commands.
type server struct {
	t  *testing.T
	ln net.Listener

	mu      sync.Mutex
	conf                 // read by a connection when it begins
	seen    bytes.Buffer // every byte the server read, after TLS
	cmds    []string     // every command it read, its arguments joined by spaces
	conns   int
	usedTLS bool
}

// conf is how the server behaves.
type conf struct {
	tls            *tls.Config // nil: it speaks in clear
	pass           string      // the default user's password
	user, userPass string      // an ACL user
	// old is a server from before HELLO: "quiet" answers it as an unknown
	// command, "quoting" quotes its arguments in the error, as Redis 5 does.
	old   string
	raw   bool // no Redis at all: it echoes, but for the proxy's own first command
	alone bool // the face isn't in between, so that command doesn't come
	split int  // CONFIG GET's reply goes out in two writes, cut after this many bytes
}

func newServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			k := s.conf
			s.conns++
			s.mu.Unlock()
			go k.handle(s, c)
		}
	}()
	return s
}

// set changes how the server behaves, from the next connection on.
func (s *server) set(f func(*conf)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.conf)
}

// read is what reached the server so far.
func (s *server) read() (seen string, cmds []string, conns int, usedTLS bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen.String(), slices.Clone(s.cmds), s.conns, s.usedTLS
}

func bulk(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }

func (k conf) handle(s *server, c net.Conn) {
	defer c.Close()
	if k.tls != nil {
		tc := tls.Server(c, k.tls)
		if tc.Handshake() != nil {
			return
		}
		s.mu.Lock()
		s.usedTLS = true
		s.mu.Unlock()
		c = tc
	}
	authed := k.pass == ""
	login := func(user, pass string) bool {
		ok := (user == "default" && pass == k.pass) || (k.user != "" && user == k.user && pass == k.userPass)
		authed = authed || ok
		return ok
	}
	// The proxy's own first command. What the rest reads is the client's.
	ping := make([]byte, len("*1\r\n$4\r\nPING\r\n"))
	if k.alone {
	} else if _, err := io.ReadFull(c, ping); err != nil || string(ping) != "*1\r\n$4\r\nPING\r\n" {
		return
	} else if authed {
		c.Write([]byte("+PONG\r\n"))
	} else {
		c.Write([]byte("-NOAUTH Authentication required.\r\n"))
	}
	data := map[string]string{}
	var in []byte
	buf := make([]byte, 64<<10)
	for {
		n, err := c.Read(buf)
		s.mu.Lock()
		s.seen.Write(buf[:n])
		s.mu.Unlock()
		if k.raw {
			c.Write(buf[:n])
		}
		if err != nil {
			return
		}
		if k.raw {
			continue
		}
		in = append(in, buf[:n]...)
		for {
			raw, n, err := command(in)
			if err != nil {
				c.Write([]byte("-ERR Protocol error\r\n"))
				return
			}
			if n == 0 {
				break
			}
			in = in[n:]
			args := make([]string, len(raw))
			for i, a := range raw {
				args[i] = string(a)
			}
			s.mu.Lock()
			s.cmds = append(s.cmds, strings.Join(args, " "))
			s.mu.Unlock()
			name := strings.ToUpper(args[0])
			switch {
			case name == "AUTH" && len(args) == 2 && login("default", args[1]), name == "AUTH" && len(args) == 3 && login(args[1], args[2]):
				c.Write([]byte("+OK\r\n"))
			case name == "AUTH" && (len(args) == 2 || len(args) == 3):
				c.Write([]byte("-WRONGPASS invalid username-password pair or user is disabled.\r\n"))
			case name == "AUTH":
				c.Write([]byte("-ERR wrong number of arguments for 'auth' command\r\n"))
			case name == "HELLO" && k.old == "quiet":
				c.Write([]byte("-ERR unknown command 'HELLO'\r\n"))
			case name == "HELLO" && k.old == "quoting":
				c.Write([]byte("-ERR unknown command `HELLO`, with args beginning with: `" + strings.Join(args[1:], "`, `") + "`, \r\n"))
			case name == "HELLO":
				if i := slices.IndexFunc(args, func(a string) bool { return strings.EqualFold(a, "AUTH") }); i > 1 && i+2 < len(args) && !login(args[i+1], args[i+2]) {
					c.Write([]byte("-WRONGPASS invalid username-password pair or user is disabled.\r\n"))
				} else if !authed {
					c.Write([]byte("-NOAUTH HELLO must be called with the client already authenticated\r\n"))
				} else {
					c.Write([]byte("%2\r\n$6\r\nserver\r\n$5\r\nredis\r\n$5\r\nproto\r\n:" + args[1] + "\r\n"))
				}
			case !authed:
				c.Write([]byte("-NOAUTH Authentication required.\r\n"))
			case name == "PING":
				c.Write([]byte("+PONG\r\n"))
			case name == "ECHO" && len(args) == 2:
				c.Write([]byte(bulk(args[1])))
			case name == "SET" && len(args) == 3:
				data[args[1]] = args[2]
				c.Write([]byte("+OK\r\n"))
			case name == "GET" && len(args) == 2:
				c.Write([]byte(bulk(data[args[1]])))
			case name == "CONFIG" && len(args) == 3 && strings.EqualFold(args[2], "requirepass"):
				reply := "*2\r\n" + bulk("requirepass") + bulk(k.pass)
				c.Write([]byte(reply[:k.split]))
				if k.split > 0 {
					time.Sleep(3 * time.Millisecond)
				}
				c.Write([]byte(reply[k.split:]))
			default:
				c.Write([]byte("+OK\r\n"))
			}
		}
	}
}

// --- the proxy between a client and the server ---------------------------------

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type names struct{ r *rig }

func (n names) Lookup(netip.Addr) (sinkhole.Target, bool) {
	return sinkhole.Target{Name: n.r.host.Load().(string)}, true
}

// rig is a gateway with egress and the face behind it, as the proxy runs
// them, in front of a fake server that every allowed name leads to.
type rig struct {
	t    *testing.T
	srv  *server
	st   *store.Store
	bus  *alarm.Bus
	ca   *ca.CA
	logs *syncBuffer
	addr string
	// upstream is where every allowed name leads: the fake server.
	upstream atomic.Value
	host     atomic.Value // the name the next connection asks for (a string)
	secret   string       // the server's password, a value of the store's
	marker   string
	id       string
	// got is everything a client got from the proxy, after TLS.
	gotMu sync.Mutex
	got   bytes.Buffer
}

// serverCA makes a CA and a server certificate for names.
func serverCA(t *testing.T, names ...string) (*x509.CertPool, *tls.Config) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
}

// Server TLS as the rig sets it up.
const (
	noTLS         = iota
	tlsUnverified // a certificate of a CA the proxy does not know
	tlsWrongName  // a certificate of a CA the proxy knows, for another name
	tlsVerified
)

// rigSecret, when set, is the server's password in place of a random one.
// With rigWord it is matched only where it was found.
var (
	rigSecret string
	rigWord   bool
)

// listedWord has the rigs made in f use a word of detect's list as the
// server's password: one that is matched nowhere but where it was found.
func listedWord(t *testing.T, f func()) {
	t.Helper()
	rigSecret = "changeme"
	defer func() { rigSecret = "" }()
	f()
}

func newRig(t *testing.T, serverTLS int) *rig {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	r := &rig{t: t, srv: newServer(t), logs: &syncBuffer{}, secret: testkit.Entropy(24, 91)}
	if rigSecret != "" {
		r.secret = rigSecret
	}
	var err error
	if r.st, err = store.Open(filepath.Join(dir, "store.bin"), key, "rp-test"); err != nil {
		t.Fatal(err)
	}
	if r.marker, err = r.st.Register(r.secret, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Unmatched: rigWord}); err != nil {
		t.Fatal(err)
	}
	r.id = marker.FindAll(r.marker)[0].ID
	r.st.Bind(r.id, store.Binding{Host: "db.test", Position: "auth", Ref: ".env"})
	r.upstream.Store(r.srv.ln.Addr().String())
	r.host.Store("db.test")
	if r.ca, err = ca.LoadOrCreate(filepath.Join(dir, "ca.bin"), key); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	var tc *tls.Config
	switch serverTLS {
	case tlsUnverified:
		_, tc = serverCA(t, "db.test", "other.test", "named.test")
	case tlsWrongName:
		roots, tc = serverCA(t, "elsewhere.test")
	case tlsVerified:
		roots, tc = serverCA(t, "db.test", "other.test", "named.test")
	}
	r.srv.set(func(k *conf) { k.pass, k.tls = r.secret, tc })
	log := slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r.bus = alarm.New(alarm.Config{Log: log})
	policy, err := gateway.ParsePolicy(gateway.PolicyConfig{
		Allow: []string{"db.test:6379", "other.test:6379", "closed.test:6379"}, Uninspected: []string{"db.test", "other.test"}})
	if err != nil {
		t.Fatal(err)
	}
	var gw *gateway.Gateway
	dial := func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialDestination(ctx, d) }
	eng := detect.New(r.st, detect.Config{})
	face := New(Config{Engine: eng, Store: r.st, UpstreamRoots: roots, Alarms: r.bus, Log: log, Dial: dial, Linger: 300 * time.Millisecond})
	eg := egress.New(egress.Config{Policy: policy, CA: r.ca, Engine: eng, Store: r.st, UpstreamRoots: roots, Log: log, Strict: true,
		Alarms: r.bus, Dial: dial, Redis: face.ServeTLS})
	book := database.NewBook(database.Config{Open: []string{"localhost:6379", "named.test:6379"}, Dial: func(ctx context.Context, port uint16) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", r.upstream.Load().(string))
	}})
	gw = gateway.New(gateway.Config{Policy: policy, Names: names{r}, Store: r.st, Strict: true, Log: log, Redis: face.Serve, Inspect: eg.Inspect, Databases: book,
		OrigDst: func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("198.18.0.7:6379"), nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.9.9.9")}, nil
		},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, r.upstream.Load().(string))
		}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.addr = ln.Addr().String()
	go gw.Serve(ln)
	t.Cleanup(func() {
		ln.Close()
		// Whatever the test did: the password is in no log and in nothing
		// a client got, and the log names no host.
		r.gotMu.Lock()
		got := r.got.String()
		r.gotMu.Unlock()
		testkit.AssertNoLeak(t, r.logs.String(), "the proxy's log", r.secret)
		testkit.AssertNoLeak(t, got, "what the client got", r.secret)
		for _, e := range r.bus.Recent(0) {
			testkit.AssertNoLeak(t, fmt.Sprintf("%+v", e), "an alarm", r.secret)
		}
		for _, a := range r.st.Pending() {
			testkit.AssertNoLeak(t, fmt.Sprintf("%+v", a), "an approval", r.secret)
		}
		for _, line := range strings.Split(r.logs.String(), "\n") {
			// An alarm names its destination to the user; nothing else does.
			if strings.Contains(line, ".test") && !strings.Contains(line, "dest=") {
				t.Errorf("the log names a host: %s", line)
			}
		}
	})
	return r
}

// client is a Redis client, as far as the tests need one.
type client struct {
	net.Conn
	t     *testing.T
	br    *bufio.Reader
	split bool // every byte in a write of its own
}

// tee keeps what a client reads.
type tee struct {
	net.Conn
	r *rig
}

func (c tee) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.r.gotMu.Lock()
	c.r.got.Write(b[:n])
	c.r.gotMu.Unlock()
	return n, err
}

// dial connects through the proxy: in clear, or over TLS as a Redis
// client does it, verifying the proxy as the server it asked for.
func (r *rig) dial(encrypted bool) *client {
	r.t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if encrypted {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(r.ca.CertPEM())
		c = tls.Client(c, &tls.Config{ServerName: r.host.Load().(string), RootCAs: roots})
	}
	c = tee{c, r}
	return &client{Conn: c, t: r.t, br: bufio.NewReader(c)}
}

func cmd(args ...string) []byte {
	raw := make([][]byte, len(args))
	for i, a := range args {
		raw[i] = []byte(a)
	}
	return encode(raw)
}

// send writes commands in one write: a pipeline.
func (c *client) send(cmds ...[]byte) {
	b := bytes.Join(cmds, nil)
	if !c.split {
		c.Write(b)
		return
	}
	for i := range b {
		c.Write(b[i : i+1])
		time.Sleep(100 * time.Microsecond)
	}
}

// reply reads one reply: a line as it is, a bulk string's text, an
// array's or a map's elements in brackets. "closed" if none comes.
func (c *client) reply() string {
	line, err := c.br.ReadString('\n')
	if err != nil || len(line) < 3 {
		return "closed"
	}
	line = strings.TrimSuffix(line, "\r\n")
	n, _ := strconv.Atoi(line[1:])
	switch line[0] {
	case '$':
		if n < 0 {
			return "(nil)"
		}
		b := make([]byte, n+2)
		if _, err := io.ReadFull(c.br, b); err != nil {
			return "closed"
		}
		return string(b[:n])
	case '%':
		n *= 2
		fallthrough
	case '*':
		parts := make([]string, n)
		for i := range parts {
			parts[i] = c.reply()
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	return line
}

func (c *client) do(args ...string) string {
	c.send(cmd(args...))
	return c.reply()
}

func (r *rig) alarms() []alarm.Event {
	var out []alarm.Event
	for _, e := range r.bus.Recent(0) {
		if e.Severity == alarm.Alarm {
			out = append(out, e)
		}
	}
	return out
}

// reached waits until the server has read want commands, and returns them.
func (r *rig) reached(want int) []string {
	r.t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, cmds, _, _ := r.srv.read(); len(cmds) >= want || time.Now().After(end) {
			return cmds
		}
	}
}

// --- the tests -----------------------------------------------------------------

// Every form of a login: the marker becomes the password where the server
// reads one, and nowhere else; what follows passes through.
func TestLoginForms(t *testing.T) {
	const hello3 = "[server redis proto :3]"
	for _, encrypted := range []bool{false, true} {
		for _, split := range []bool{false, true} {
			for _, c := range []struct {
				login []string // with MARKER for the marker
				want  string
			}{
				{[]string{"AUTH", "MARKER"}, "+OK"},
				{[]string{"auth", "default", "MARKER"}, "+OK"},
				{[]string{"AUTH", "app", "MARKER"}, "+OK"},
				{[]string{"HELLO", "3", "AUTH", "default", "MARKER"}, hello3},
				{[]string{"HELLO", "2", "AUTH", "app", "MARKER", "SETNAME", "worker"}, "[server redis proto :2]"},
				{[]string{"hello", "3", "setname", "worker", "auth", "default", "MARKER"}, hello3},
			} {
				serverTLS := noTLS
				if encrypted {
					serverTLS = tlsVerified
				}
				r := newRig(t, serverTLS)
				r.srv.set(func(k *conf) { k.user, k.userPass = "app", r.secret })
				cl := r.dial(encrypted)
				cl.split = split
				login := strings.Split(strings.ReplaceAll(strings.Join(c.login, "\x00"), "MARKER", r.marker), "\x00")
				name := fmt.Sprintf("%v, tls %v, split %v", c.login, encrypted, split)
				if got := cl.do(login...); got != c.want {
					t.Fatalf("%s: %q", name, got)
				}
				// The connection is the client's from here on.
				if got := cl.do("SET", "k", "v"); got != "+OK" {
					t.Fatalf("%s: SET: %q", name, got)
				}
				if got := cl.do("GET", "k"); got != "v" {
					t.Fatalf("%s: GET: %q", name, got)
				}
				_, cmds, _, usedTLS := r.srv.read()
				if want := strings.ReplaceAll(strings.Join(c.login, " "), "MARKER", r.secret); len(cmds) != 3 || cmds[0] != want {
					t.Fatalf("%s: the server read %d commands", name, len(cmds))
				}
				if usedTLS != encrypted {
					t.Fatalf("%s: TLS to the server: %v", name, usedTLS)
				}
				if !strings.Contains(r.logs.String(), "marker_id="+r.id) || !strings.Contains(r.logs.String(), "method="+strings.ToLower(c.login[0])) {
					t.Fatalf("%s: the login is not in the log", name)
				}
				if len(r.st.Pending()) != 0 || len(r.alarms()) != 0 {
					t.Fatalf("%s: approvals %v, alarms %v", name, r.st.Pending(), r.alarms())
				}
			}
		}
	}
}

// What client libraries do when they connect: several setup commands in
// one write, the login among them, and the first command of their work
// right behind. Every reply comes back, in order.
func TestPipelinedSetup(t *testing.T) {
	for _, split := range []bool{false, true} {
		r := newRig(t, noTLS)
		cl := r.dial(false)
		cl.split = split
		cl.send(cmd("CLIENT", "SETINFO", "LIB-NAME", "rig"), cmd("HELLO", "3", "AUTH", "default", r.marker), cmd("CLIENT", "SETNAME", "worker"),
			cmd("SELECT", "0"), cmd("READONLY"), cmd("INFO"), cmd("SET", "k", r.marker), cmd("GET", "k"), cmd("AUTH", r.marker))
		// Before the login the server refuses; the last AUTH, behind the
		// first command of the client's work, is not read: it goes as it is.
		want := []string{"-NOAUTH Authentication required.", "[server redis proto :3]", "+OK", "+OK", "+OK", "+OK", "+OK", r.marker,
			"-WRONGPASS invalid username-password pair or user is disabled."}
		for i, w := range want {
			if got := cl.reply(); got != w {
				t.Fatalf("split %v: reply %d: %q, want %q", split, i, got, w)
			}
		}
		_, cmds, _, _ := r.srv.read()
		if len(cmds) != 9 || cmds[1] != "HELLO 3 AUTH default "+r.secret || cmds[6] != "SET k "+r.marker || cmds[8] != "AUTH "+r.marker {
			t.Fatalf("split %v: the server read %d commands", split, len(cmds))
		}
	}
}

// A client that waits for each reply before its next command gets it: the
// server's bytes flow while the setup is still read.
func TestRepliesFlowDuringSetup(t *testing.T) {
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.old = "quiet" })
	cl := r.dial(false)
	if got := cl.do("PING"); got != "-NOAUTH Authentication required." {
		t.Fatalf("PING: %q", got)
	}
	// An old server knows no HELLO: the client falls back to AUTH.
	if got := cl.do("HELLO", "3", "AUTH", "default", r.marker); got != "-ERR unknown command 'HELLO'" {
		t.Fatalf("HELLO: %q", got)
	}
	if got := cl.do("AUTH", r.marker); got != "+OK" {
		t.Fatalf("AUTH: %q", got)
	}
	if got := cl.do("ECHO", r.marker); got != r.marker {
		t.Fatalf("ECHO: %q", got)
	}
	if got := cl.do("PING"); got != "+PONG" {
		t.Fatalf("PING: %q", got)
	}
}

// A marker resolves in the password of a login and nowhere else: not in
// the user's place, not in a command that is no login, not in a login
// the server would not take.
func TestMarkerElsewhereStaysAMarker(t *testing.T) {
	for _, c := range [][]string{
		{"AUTH", "MARKER", "x"},
		{"AUTH", "a", "b", "MARKER"},
		{"ECHO", "MARKER"},
		{"CLIENT", "SETNAME", "MARKER"},
		{"HELLO", "3", "SETNAME", "AUTH", "x", "MARKER"},
		{"HELLO", "3", "AUTH", "a", "b", "AUTH", "default", "MARKER"},
		{"HELLO", "3", "AUTH", "default", "MARKER", "FUTURE"},
		{"HELLO", "4", "AUTH", "default", "MARKER"},
		{"HELLO", "AUTH", "default", "MARKER"},
		{"SET", "k", "MARKER"},
	} {
		r := newRig(t, noTLS)
		cl := r.dial(false)
		cl.send(cmd(strings.Split(strings.ReplaceAll(strings.Join(c, "\x00"), "MARKER", r.marker), "\x00")...))
		if cmds := r.reached(1); len(cmds) != 1 || cmds[0] != strings.ReplaceAll(strings.Join(c, " "), "MARKER", r.marker) {
			t.Fatalf("%v: the server read %d commands", c, len(cmds))
		}
		if seen, _, _, _ := r.srv.read(); strings.Contains(seen, r.secret) {
			t.Fatalf("%v: the password reached the server", c)
		}
	}
}

// A marker resolves only toward the host it is bound to: toward another
// it waits for the user's approval, and the server hears nothing of it.
func TestMarkerBoundToAnotherHost(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		serverTLS := noTLS
		if encrypted {
			serverTLS = tlsVerified
		}
		r := newRig(t, serverTLS)
		r.host.Store("other.test")
		try := func(login ...string) string {
			cl := r.dial(encrypted)
			defer cl.Close()
			return cl.do(login...)
		}
		for i, login := range [][]string{{"AUTH", r.marker}, {"HELLO", "3", "AUTH", "default", r.marker}} {
			got := try(login...)
			if !strings.HasPrefix(got, "-ERR redaction proxy: ") || !strings.Contains(got, "waits for approval on the redactproxy console") {
				t.Fatalf("tls %v, %s: %q", encrypted, login[0], got)
			}
			p := r.st.Pending()
			if len(p) != 1 || p[0].ID != r.id || p[0].Host != "other.test" || p[0].Position != "auth" || p[0].Type != marker.Password || p[0].Count != i+1 {
				t.Fatalf("tls %v, %s: pending %+v", encrypted, login[0], p)
			}
		}
		// A refused HELLO is followed by AUTH, and commands come in
		// pipelines: each one is answered, none reaches the server. What
		// went before the login did, and has its own answer.
		cl := r.dial(encrypted)
		if got := cl.do("CLIENT", "SETNAME", "worker"); got != "-NOAUTH Authentication required." {
			t.Fatalf("tls %v: the command before the login: %q", encrypted, got)
		}
		cl.send(cmd("HELLO", "3", "AUTH", "default", r.marker), cmd("SELECT", "1"))
		for i := range 2 {
			if got := cl.reply(); !strings.Contains(got, "waits for approval") {
				t.Fatalf("tls %v: reply %d of the refused pipeline: %q", encrypted, i, got)
			}
		}
		if got := cl.do("AUTH", r.marker); !strings.Contains(got, "waits for approval") {
			t.Fatalf("tls %v: AUTH after the refused HELLO: %q", encrypted, got)
		}
		cl.Close()
		if seen, cmds, _, _ := r.srv.read(); strings.Contains(seen, "AUTH") || strings.Contains(seen, "SELECT") || len(cmds) != 1 {
			t.Fatalf("tls %v: the server read %q", encrypted, cmds)
		}
		// A binding to the host in another position is none.
		r.st.Bind(r.id, store.Binding{Host: "other.test", Position: "body"})
		if got := try("AUTH", r.marker); !strings.Contains(got, "waits for approval") {
			t.Fatalf("tls %v: a binding in another position let the marker through: %q", encrypted, got)
		}
		if err := r.st.Decide(0, true); err != nil {
			t.Fatal(err)
		}
		if got := try("AUTH", r.marker); got != "+OK" {
			t.Fatalf("tls %v: after the approval: %q", encrypted, got)
		}
		// The approval is for that host; the bound one needed none.
		r.host.Store("db.test")
		if got := try("AUTH", r.marker); got != "+OK" || len(r.st.Pending()) != 0 {
			t.Fatalf("tls %v: the bound host: %q", encrypted, got)
		}
	}
}

// A password that stands beside its server's address in the user's file, and in no URL
// (store.Login), logs in there with no question.
func TestPasswordBesideItsHost(t *testing.T) {
	r := newRig(t, noTLS)
	r.host.Store("other.test")
	r.st.Bind(r.id, store.Binding{Host: "other.test", Position: store.Login, Ref: ".env"})
	if got := r.dial(false).do("AUTH", r.marker); got != "+OK" || len(r.st.Pending()) != 0 {
		t.Fatalf("%q, pending %+v\n%s", got, r.st.Pending(), r.logs)
	}
}

// A URL has a password with signs in escapes, redis://:Zq7%2FkP2m@db.test, and so has the
// marker's value. The program reads the marker and logs in with the password itself.
func TestPasswordOfAURL(t *testing.T) {
	r := newRig(t, noTLS)
	secret := "Zq7/" + testkit.Entropy(12, 78) + "@%4"
	mk, err := r.st.Register(url.PathEscape(secret), marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "url-password"})
	if err != nil {
		t.Fatal(err)
	}
	r.st.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "db.test", Position: "auth", Ref: ".env"})
	r.srv.set(func(k *conf) { k.pass = secret })
	cl := r.dial(false)
	if got := cl.do("AUTH", mk); got != "+OK" {
		t.Fatalf("%q\n%s", got, r.logs)
	}
	// An answer with the password as the server has it ends the connection.
	if got := cl.do("CONFIG", "GET", "requirepass"); got != "closed" || len(r.alarms()) != 1 {
		t.Errorf("the server's own password is read as %q, alarms %+v", got, r.alarms())
	}
	testkit.AssertNoLeak(t, r.logs.String(), "the proxy's log", secret)
}

// What a password may not be.
func TestPasswordRefused(t *testing.T) {
	r := newRig(t, noTLS)
	email, err := r.st.Register("ada.lovelace@corp.example", marker.Email, store.Origin{Source: store.SourceFile, Ref: "users.csv"})
	if err != nil {
		t.Fatal(err)
	}
	r.st.Bind(marker.FindAll(email)[0].ID, store.Binding{Host: "db.test", Position: "auth"})
	alias, ok := standin.For(r.st, marker.FindAll(email)[0].ID, marker.Email, "ada.lovelace@corp.example", nil)
	if !ok {
		t.Fatal("no stand-in for the address")
	}
	other, _ := store.Open(filepath.Join(t.TempDir(), "s.bin"), bytes.Repeat([]byte{7}, 32), "rp-other")
	foreign, _ := other.Register(testkit.Entropy(24, 92), marker.Password, store.Origin{})
	for _, c := range []struct{ name, password, want string }{
		{"a known value in clear", r.secret, "must not have, in clear"},
		{"a known value inside other text", "x" + r.secret + "y", "must not have, in clear"},
		{"a marker and more", r.marker + "x", "a marker and more"},
		{"text and a marker", "pw=" + r.marker, "a marker and more"},
		{"two markers", r.marker + r.marker, "a marker and more"},
		{"a marker nobody issued", "__redacted_password_0123456789abcdef0123456789abcdef__", "not issued"},
		{"another sandbox's marker", foreign, "not issued"},
		{"the marker under another type", strings.Replace(r.marker, "password", "token", 1), "not issued"},
		{"personal data", email, "personal data is never de-redacted"},
		{"personal data's stand-in", alias, "personal data is never de-redacted"},
	} {
		for _, login := range [][]string{{"AUTH", c.password}, {"AUTH", "default", c.password}, {"HELLO", "3", "AUTH", "default", c.password}} {
			cl := r.dial(false)
			if got := cl.do(login...); !strings.HasPrefix(got, "-ERR redaction proxy: ") || !strings.Contains(got, c.want) {
				t.Errorf("%s, %s: %q", c.name, login[0], got)
			}
			cl.Close()
		}
	}
	if seen, _, _, _ := r.srv.read(); seen != "" {
		t.Errorf("the server read %d bytes", len(seen))
	}
	if len(r.st.Pending()) != 0 {
		t.Errorf("approvals queued: %+v", r.st.Pending())
	}
	// One value refused for one reason is one event, counted.
	if a := r.alarms(); len(a) != 1 || a[0].Count != 6 || a[0].MarkerID != r.id || a[0].Type != "password" || a[0].Face != "redis" || a[0].Dest != "db.test" || a[0].Detail != "refused" {
		t.Errorf("alarms: %+v", a)
	}
}

// A password that is no marker and no value of the store's is the
// sandbox's own: it goes as the client sent it, and the server judges it.
func TestOwnPassword(t *testing.T) {
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.pass = "sandbox-own" })
	for _, c := range []struct{ password, want string }{{"sandbox-own", "+OK"}, {"wrong", "-WRONGPASS invalid username-password pair or user is disabled."}, {"", "-WRONGPASS invalid username-password pair or user is disabled."}} {
		cl := r.dial(false)
		if got := cl.do("AUTH", c.password); got != c.want {
			t.Fatalf("%q: %q", c.password, got)
		}
		cl.Close()
	}
	if len(r.st.Pending()) != 0 || len(r.bus.Recent(0)) != 0 {
		t.Fatalf("approvals %v, alarms %v", r.st.Pending(), r.bus.Recent(0))
	}
}

// What is no command the login reads ends the setup: it goes to the
// server as it came, byte for byte, with what follows it, and no marker
// in it is resolved.
func TestOversizedAndMalformed(t *testing.T) {
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.raw = true })
	auth := string(cmd("AUTH", r.marker))
	for _, c := range []struct{ name, sent string }{
		{"a password longer than a server takes before the login", string(cmd("AUTH", r.marker+strings.Repeat("x", maxArg)))},
		{"more arguments than a server takes before the login", string(cmd(slices.Repeat([]string{"AUTH"}, maxArgs+1)...)) + auth},
		{"a declared length beyond any", "*2\r\n$4\r\nAUTH\r\n$99999999999999999999\r\n" + r.marker + "\r\n"},
		{"a length with a leading zero", "*2\r\n$4\r\nAUTH\r\n$054\r\n" + r.marker + "\r\n"},
		{"a negative length", "*2\r\n$4\r\nAUTH\r\n$-1\r\n" + auth},
		{"an argument longer than it says", "*2\r\n$4\r\nAUTHX\r\n$54\r\n" + r.marker + "\r\n"},
		{"a line feed alone", "*2\r\n$4\r\nAUTH\n$54\r\n" + r.marker + "\r\n"},
		{"an argument that is no bulk string", "*2\r\n$4\r\nAUTH\r\n+" + r.marker + "\r\n"},
		{"an empty array, then a login", "*1\r\n$4\r\nPING\r\n*0\r\n" + auth},
		{"a command that is no setup, then a login", string(cmd("GET", "k")) + auth},
		{"a command cut short", "*2\r\n$4\r\nAUTH\r\n$54\r\n" + r.marker[:10]},
	} {
		before, _, _, _ := r.srv.read()
		cl := r.dial(false)
		cl.send([]byte(c.sent))
		if tc, ok := cl.Conn.(tee).Conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		echo, _ := io.ReadAll(cl)
		if string(echo) != c.sent {
			t.Errorf("%s: %d bytes came back of %d", c.name, len(echo), len(c.sent))
		}
		seen, _, _, _ := r.srv.read()
		if seen = strings.TrimPrefix(seen, before); seen != c.sent {
			t.Errorf("%s: the server read %d bytes of %d", c.name, len(seen), len(c.sent))
		}
	}
	if len(r.st.Pending()) != 0 || len(r.bus.Recent(0)) != 0 {
		t.Fatalf("approvals %v, alarms %v", r.st.Pending(), r.bus.Recent(0))
	}
}

// A client that came over TLS is served over TLS whose certificate
// verified, or not at all.
func TestRediss(t *testing.T) {
	for _, c := range []struct {
		name      string
		serverTLS int
		want      string
	}{
		{"a certificate that verifies", tlsVerified, "+OK"},
		{"a certificate of a CA the proxy does not know", tlsUnverified, "certificate does not verify"},
		{"a certificate for another name", tlsWrongName, "certificate does not verify"},
		{"a server that speaks no TLS", noTLS, "never served in clear"},
	} {
		r := newRig(t, c.serverTLS)
		if c.serverTLS == noTLS {
			r.srv.set(func(k *conf) { k.raw = true })
		}
		cl := r.dial(true)
		got := cl.do("AUTH", r.marker)
		if !strings.Contains(got, c.want) || (c.want != "+OK" && !strings.HasPrefix(got, "-ERR redaction proxy: ")) {
			t.Fatalf("%s: %q", c.name, got)
		}
		seen, _, _, usedTLS := r.srv.read()
		if (c.want == "+OK") != usedTLS || strings.Contains(seen, "AUTH") != (c.want == "+OK") || strings.Contains(seen, r.marker) {
			t.Fatalf("%s: TLS %v, the server read %d bytes", c.name, usedTLS, len(seen))
		}
		// The sandbox's own password is held to the same: TLS is the
		// client's choice, and is not taken from it.
		if c.want != "+OK" {
			if got := r.dial(true).do("AUTH", "sandbox-own"); !strings.HasPrefix(got, "-ERR redaction proxy: ") {
				t.Fatalf("%s, the sandbox's own password: %q", c.name, got)
			}
			if seen, _, _, _ := r.srv.read(); strings.Contains(seen, "AUTH") {
				t.Fatalf("%s: the server read a login in clear", c.name)
			}
		}
	}
	// The name the client asks for in TLS is the one it resolved.
	r := newRig(t, tlsVerified)
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := tls.Client(c, &tls.Config{ServerName: "other.test", InsecureSkipVerify: true}).Handshake(); err == nil {
		t.Fatal("TLS for another name than the one resolved was served")
	}
}

// HTTPS to a host that may also be a Redis server is inspected as before,
// whether or not the client agrees on a protocol in the handshake.
func TestHTTPSToTheSameHost(t *testing.T) {
	r := newRig(t, tlsVerified)
	r.srv.mu.Lock()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", r.srv.tls)
	r.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		fmt.Fprintf(w, "path=%s auth=%v", q.URL.Path, q.Header.Get("Authorization") == "Bearer "+r.secret)
	}))
	r.upstream.Store(ln.Addr().String())
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(r.ca.CertPEM())
	for _, c := range []struct {
		protos []string
		want   string
	}{{nil, "HTTP/1.1"}, {[]string{"http/1.1"}, "HTTP/1.1"}, {[]string{"h2", "http/1.1"}, "HTTP/2.0"}} {
		tr := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, err := net.Dial("tcp", r.addr)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, &tls.Config{ServerName: "db.test", RootCAs: roots, NextProtos: c.protos})
			return tc, tc.HandshakeContext(ctx)
		}}
		// Twice on one connection: the bytes looked at are not lost, and
		// the connection is kept.
		for i := range 2 {
			req, _ := http.NewRequest("GET", "https://db.test:6379/v1/items", nil)
			req.Header.Set("Authorization", "Bearer "+r.marker)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("%v, request %d: %v", c.protos, i, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || resp.Proto != c.want || string(body) != "path=/v1/items auth=true" {
				t.Fatalf("%v, request %d: %d %s %q", c.protos, i, resp.StatusCode, resp.Proto, body)
			}
		}
		tr.CloseIdleConnections()
	}
	if _, _, conns, _ := r.srv.read(); conns != 0 {
		t.Fatal("HTTPS reached the Redis server")
	}
}

// A plain word that only its key's name makes a password is in ordinary
// replies too, and those go on. As a whole reply, and quoted in the error of an
// old server, it is the password.
func TestPlainWordInAReply(t *testing.T) {
	word := testkit.Word(77)
	rig := func(old string) (*rig, *client) {
		rigSecret, rigWord = word, true
		defer func() { rigSecret, rigWord = "", false }()
		r := newRig(t, noTLS)
		r.srv.set(func(k *conf) { k.old = old })
		return r, r.dial(false)
	}
	r, cl := rig("")
	if got := cl.do("AUTH", r.marker); got != "+OK" {
		t.Fatalf("AUTH: %q", got)
	}
	for _, text := range []string{word + ":session:1", "a day of " + word, word + "s"} {
		if got := cl.do("ECHO", text); got != text || len(r.alarms()) != 0 {
			t.Fatalf("an ordinary reply: %q, alarms %v", got, r.alarms())
		}
	}
	cl.send(cmd("CONFIG", "GET", "requirepass"))
	if got, _ := io.ReadAll(cl); strings.Contains(string(got), word) || len(r.alarms()) != 1 {
		t.Fatalf("the password: %q, alarms %v", got, r.alarms())
	}
	r.secret = testkit.Entropy(24, 91) // the rig looks for it at the end, and the word was in ordinary replies
	r, cl = rig("quoting")
	cl.send(cmd("HELLO", "3", "AUTH", "default", r.marker))
	if got, _ := io.ReadAll(cl); strings.Contains(string(got), word) || len(r.alarms()) != 1 {
		t.Fatalf("an error: %q, alarms %v", got, r.alarms())
	}
}

// The password the proxy put in does not come back: a reply that holds it
// closes the connection before a byte of it reaches the client, wherever
// the server's writes are cut.
func TestPasswordInAReply(t *testing.T) {
	reply := "*2\r\n" + bulk("requirepass") + bulk(testkit.Entropy(24, 91))
	for split := 0; split < len(reply); split++ {
		r := newRig(t, noTLS)
		r.srv.set(func(k *conf) { k.split = split })
		cl := r.dial(false)
		if got := cl.do("AUTH", r.marker); got != "+OK" {
			t.Fatalf("AUTH: %q", got)
		}
		cl.send(cmd("CONFIG", "GET", "requirepass"))
		got, _ := io.ReadAll(cl)
		if !strings.HasPrefix(reply[:strings.Index(reply, r.secret)], string(got)) {
			t.Fatalf("cut at %d: the client got %q", split, got)
		}
		a := r.alarms()
		if len(a) != 1 || a[0].MarkerID != r.id || a[0].Type != "password" || a[0].Face != "redis" || a[0].Dest != "db.test" || a[0].Detail != "connection closed" {
			t.Fatalf("cut at %d: alarms %+v", split, a)
		}
	}
	// A password of the sandbox's own is its own to read.
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.pass = "sandbox-own" })
	cl := r.dial(false)
	cl.do("AUTH", "sandbox-own")
	if got := cl.do("CONFIG", "GET", "requirepass"); got != "[requirepass sandbox-own]" || len(r.bus.Recent(0)) != 0 {
		t.Fatalf("the sandbox's own password: %q, alarms %v", got, r.bus.Recent(0))
	}
}

// A server from before HELLO quotes the command's arguments in its
// error, the password among them: the connection closes on it.
func TestOldServerQuotesHello(t *testing.T) {
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.old = "quoting" })
	cl := r.dial(false)
	cl.send(cmd("HELLO", "3", "AUTH", "default", r.marker))
	got, _ := io.ReadAll(cl)
	if strings.Contains(string(got), r.secret[:4]) || len(r.alarms()) != 1 {
		t.Fatalf("the client got %q, alarms %+v", got, r.alarms())
	}
	// AUTH, which such a server knows, logs in.
	if got := r.dial(false).do("AUTH", r.marker); got != "+OK" {
		t.Fatalf("AUTH: %q", got)
	}
}

// conn is a connection that keeps what is written to it.
type conn struct {
	net.Conn
	w      bytes.Buffer
	closed bool
}

func (c *conn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *conn) Close() error                { c.closed = true; return nil }

// The watch on the server's bytes, at every cut: what holds no password
// passes whole and in order, though it holds beginnings of one; what
// holds one passes only up to it.
func TestWatchAtEveryCut(t *testing.T) {
	f := New(Config{Alarms: alarm.New(alarm.Config{Log: slog.New(slog.DiscardHandler)})})
	one, two := "abcabcabd-first", "bcabd-second"
	watch := func(stream string, cuts ...int) (string, bool) {
		cl, up := &conn{}, &conn{}
		s := &session{Conn: cl, up: up, f: f, host: "db.test"}
		s.watch(dblogin.Password{Value: one, Secret: true, ID: "1"}, one)
		s.watch(dblogin.Password{Value: two, Secret: true, ID: "2"}, two)
		s.watch(dblogin.Password{Value: one, Secret: true, ID: "1"}, one)
		at := 0
		for _, cut := range append(cuts, len(stream)) {
			if _, err := s.Write([]byte(stream[at:cut])); err != nil {
				if !cl.closed || !up.closed {
					t.Fatalf("%q: not closed", stream)
				}
				return cl.w.String(), true
			}
			at = cut
		}
		s.CloseWrite()
		return cl.w.String(), false
	}
	for _, stream := range []string{"+OK\r\n", "$9\r\nabcabcabc\r\n", "abcabcabd-firs", "xabcabcabcabd-firsbcabd-seconabcabcab", "bcabd-secon", "abcab"} {
		for i := 0; i <= len(stream); i++ {
			for j := i; j <= len(stream); j++ {
				if got, closed := watch(stream, i, j); closed || got != stream {
					t.Fatalf("%q cut at %d and %d: %q, closed %v", stream, i, j, got, closed)
				}
			}
		}
	}
	for _, c := range []struct{ before, secret string }{{"$15\r\n", one}, {"abcabc", one}, {"abcabcabd-firs", two}, {"", two}, {"abc", "abcabcabd-first"}} {
		stream := c.before + c.secret + "\r\n+OK\r\n"
		for i := 0; i <= len(stream); i++ {
			for j := i; j <= len(stream); j++ {
				if got, closed := watch(stream, i, j); !closed || !strings.HasPrefix(c.before, got) {
					t.Fatalf("%q cut at %d and %d: %q, closed %v", stream, i, j, got, closed)
				}
			}
		}
	}
	if n := len(f.cfg.Alarms.Recent(0)); n == 0 {
		t.Fatal("no alarm")
	}
}

// A host the policy allows but does not let go uninspected is refused,
// and the client is told why in its own protocol. Other raw traffic to an
// uninspected host is tunnelled as before.
func TestPolicy(t *testing.T) {
	r := newRig(t, noTLS)
	r.host.Store("closed.test")
	cl := r.dial(false)
	cl.send(cmd("HELLO", "3", "AUTH", "default", r.marker), cmd("PING"))
	for range 2 {
		if got := cl.reply(); !strings.HasPrefix(got, "-ERR redaction proxy: ") || !strings.Contains(got, "allow HOST:PORT") {
			t.Fatalf("%q", got)
		}
	}
	if _, _, conns, _ := r.srv.read(); conns != 0 || len(r.st.Pending()) != 0 {
		t.Fatalf("the server was reached %d times; approvals %+v", conns, r.st.Pending())
	}
	// Over TLS such a host is HTTPS' as before: what is inside is read as
	// HTTP, and the client gets HTTP's answer.
	cl = r.dial(true)
	cl.send(cmd("AUTH", r.marker))
	if line, _ := cl.br.ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 400") {
		t.Fatalf("TLS to a host that is not uninspected: %q", line)
	}
	if _, _, conns, _ := r.srv.read(); conns != 0 || len(r.st.Pending()) != 0 {
		t.Fatalf("the server was reached %d times; approvals %+v", conns, r.st.Pending())
	}
	// Bytes that are not Redis', and bytes that nearly are.
	r.host.Store("db.test")
	r.srv.set(func(k *conf) { k.raw, k.alone = true, true })
	for _, hello := range []string{"EHLO raw\r\n", "PING\r\n", "AUTH " + r.marker + "\r\n", "*0\r\n$4\r\nPING\r\n", "*1\r\n+PING\r\n", "*01\r\n$4\r\nPING\r\n", "* 1\r\n$4\r\nPING\r\n", "*1\n$4\nPING\n"} {
		c := r.dial(false)
		c.Write([]byte(hello))
		echo := make([]byte, len(hello))
		if _, err := io.ReadFull(c, echo); err != nil || string(echo) != hello {
			t.Fatalf("raw traffic %q: %q %v", hello, echo, err)
		}
		c.Close()
	}
}

// A server that the user opened is open for Redis, in TLS too, and for nothing else:
// what is no Redis command gets no answer, not HTTP's either.
func TestOpenDatabase(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		serverTLS := noTLS
		if encrypted {
			serverTLS = tlsVerified
		}
		r := newRig(t, serverTLS)
		r.host.Store("named.test")
		r.st.Bind(r.id, store.Binding{Host: "named.test", Position: store.Login, Ref: ".env"})
		cl := r.dial(encrypted)
		cl.send(cmd("AUTH", r.marker))
		if got := cl.reply(); got != "+OK" {
			t.Errorf("TLS %v: AUTH: %q", encrypted, got)
		}
		_, _, before, _ := r.srv.read()
		for _, hello := range []string{"GET / HTTP/1.1\r\nHost: named.test\r\n\r\n", "EHLO raw\r\n", "PING\r\n"} {
			c := r.dial(encrypted)
			c.Write([]byte(hello))
			if got, _ := io.ReadAll(c.Conn); len(got) != 0 {
				t.Errorf("TLS %v: %q: %q", encrypted, hello, got)
			}
		}
		if _, _, conns, _ := r.srv.read(); conns != before {
			t.Errorf("TLS %v: %d connections to the server without a command of Redis'", encrypted, conns-before)
		}
	}
}

// --- the parser ----------------------------------------------------------------

func TestCommand(t *testing.T) {
	whole := cmd("HELLO", "3", "AUTH", "default", "", "SETNAME", "a\r\nb")
	args, n, err := command(append(bytes.Clone(whole), "*1\r\n"...))
	if err != nil || n != len(whole) || len(args) != 7 || string(args[4]) != "" || string(args[6]) != "a\r\nb" {
		t.Fatalf("%q %d %v", args, n, err)
	}
	// Every beginning of a command asks for more, and is no error.
	for i := range len(whole) {
		if args, n, err := command(whole[:i]); args != nil || n != 0 || err != nil {
			t.Fatalf("cut at %d: %q %d %v", i, args, n, err)
		}
	}
	for _, bad := range []string{"PING\r\n", "*0\r\n", "*-1\r\n", "*11\r\n", "*1\r\n$16385\r\n", "*1\r\n$-1\r\n", "*01\r\n", "*1\r\n$04\r\n", "*+1\r\n", "* 1\r\n",
		"*1\n", "*1\r\r", "*1\r\n:1\r\n", "*1\r\n$1\r\nab", "*1\r\n$1\r\na\rx", "*x", "$1\r\na\r\n", "*1\r\n$\r\n", "*\r\n"} {
		if _, n, err := command([]byte(bad)); err != errSyntax || n != 0 {
			t.Errorf("%q: %d %v", bad, n, err)
		}
	}
	if args, n, err := command(cmd(slices.Repeat([]string{strings.Repeat("x", maxArg)}, maxArgs)...)); err != nil || n == 0 || len(args) != maxArgs {
		t.Fatalf("the largest command: %d %v", n, err)
	}
}

func TestPasswordArg(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want int
	}{
		{"AUTH p", 1}, {"auth u p", 2}, {"AUTH", -1}, {"AUTH u p x", -1}, {"AUTHX p", -1},
		{"HELLO 3 AUTH u p", 4}, {"HELLO 2 auth u p setname n", 4}, {"HELLO 3 SETNAME n AUTH u p", 6}, {"HELLO 3 SETNAME AUTH AUTH u p", 6},
		{"HELLO", -1}, {"HELLO 3", -1}, {"HELLO 3 SETNAME n", -1}, {"HELLO 3 AUTH u", -1}, {"HELLO 3 AUTH u p x", -1}, {"HELLO 3 AUTH u p SETNAME", -1},
		{"HELLO 3 AUTH u p AUTH u p", -1}, {"HELLO 4 AUTH u p", -1}, {"HELLO 03 AUTH u p", -1}, {"HELLO AUTH u p", -1}, {"HELLO 3 SETNAME AUTH u p", -1},
		{"PING", -1}, {"ECHO AUTH u p", -1},
	} {
		var args [][]byte
		for _, a := range strings.Fields(c.cmd) {
			args = append(args, []byte(a))
		}
		if got := passwordArg(args); got != c.want {
			t.Errorf("%s: %d", c.cmd, got)
		}
	}
}

// Whatever the bytes: the parser does not panic, takes no more than there
// is, and what it reads as a command is that command written the one way
// there is to write it, so that a server reads the same.
func FuzzCommand(f *testing.F) {
	for _, seed := range []string{"*2\r\n$4\r\nAUTH\r\n$3\r\nabc\r\n", "*1\r\n$4\r\nPING\r\n*1\r\n", "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$0\r\n\r\n", "*10\r\n$1", "*1\r\n$16384\r\n", "PING\r\n", "*0\r\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		args, n, err := command(b)
		switch {
		case err != nil:
			if err != errSyntax || n != 0 || args != nil {
				t.Fatalf("%q: %q %d %v", b, args, n, err)
			}
			// What is no command stays none, whatever follows.
			if _, _, err := command(append(bytes.Clone(b), "\r\n$1\r\na\r\n"...)); err != errSyntax {
				t.Fatalf("%q: a command once more is added", b)
			}
		case n == 0:
			if args != nil {
				t.Fatalf("%q: arguments of a command that is not whole", b)
			}
		default:
			if n > len(b) || len(args) == 0 || len(args) > maxArgs || !bytes.Equal(encode(args), b[:n]) {
				t.Fatalf("%q: %q %d", b, args, n)
			}
			for i := range n {
				if _, m, err := command(b[:i]); m != 0 || err != nil {
					t.Fatalf("%q cut at %d: %d %v", b, i, m, err)
				}
			}
			passwordArg(args)
		}
	})
}

// A password that is a word of detect's list logs in by its marker like
// any other. The server's replies are not watched for it: ordinary replies
// hold such a word, and it is hidden nowhere else either, so the
// connection stays open, also when the server gives the password back.
func TestListedWordAsPassword(t *testing.T) {
	listedWord(t, func() {
		r := newRig(t, noTLS)
		cl := r.dial(false)
		if got := cl.do("AUTH", r.marker); got != "+OK" {
			t.Fatalf("AUTH: %q\n%s", got, r.logs)
		}
		if _, cmds, _, _ := r.srv.read(); len(cmds) != 1 || cmds[0] != "AUTH changeme" {
			t.Fatalf("the server got %q", cmds)
		}
		if got := cl.do("CONFIG", "GET", "requirepass"); got != "[requirepass changeme]" {
			t.Fatalf("a reply that holds the word: %q", got)
		}
		if got := cl.do("PING"); got != "+PONG" || len(r.alarms()) != 0 {
			t.Fatalf("after it: %q, alarms %v", got, r.alarms())
		}
		// In clear it is the sandbox's own password.
		cl = r.dial(false)
		if got := cl.do("AUTH", "changeme"); got != "+OK" || len(r.bus.Recent(0)) != 0 {
			t.Fatalf("the word in clear: %q, alarms %v", got, r.bus.Recent(0))
		}
		// Toward another host the marker waits for approval.
		r.host.Store("other.test")
		cl = r.dial(false)
		if got := cl.do("AUTH", r.marker); !strings.Contains(got, "waits for approval") {
			t.Fatalf("toward another host: %q", got)
		}
		// The rig's last check is that no client got the password: this
		// one a client may read, as the replies above did.
		r.secret = testkit.Entropy(24, 91)
	})
}

// On the user's own computer the password is for the server at its port.
func TestUsersComputer(t *testing.T) {
	for bound, want := range map[string]string{"localhost:6379": "+OK", "localhost:6380": "waits for approval", "localhost": "waits for approval"} {
		r := newRig(t, noTLS)
		r.host.Store("localhost")
		r.st.Bind(r.id, store.Binding{Host: bound, Position: store.Login, Ref: ".env"})
		if got := r.dial(false).do("AUTH", r.marker); !strings.Contains(got, want) {
			t.Errorf("bound to %s: %q, want %q", bound, got, want)
		}
	}
}

// What listens at a port that is open for Redis, by the user's command or by their policy, can
// be something else, that answers a line it doesn't know and goes on. It gets none of the
// sandbox's, and no password.
func TestOtherServiceAtTheDatabasesPort(t *testing.T) {
	for _, answer := range []string{"ERROR\r\n", "-1\r\n", "500 what?\r\n", "+OK\r\n", "PONG\r\n", "$4\r\nPONG\r\n", "HTTP/1.1 400 Bad Request\r\n"} {
		for _, host := range []string{"localhost", "db.test"} {
			r := newRig(t, noTLS)
			r.host.Store(host)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			r.upstream.Store(ln.Addr().String())
			got := make(chan string, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				b := make([]byte, 512)
				n, _ := c.Read(b)
				c.Write([]byte(answer))
				rest, _ := io.ReadAll(c)
				got <- string(b[:n]) + string(rest)
			}()
			cl := r.dial(false)
			cl.Write([]byte("*1\r\n$4\r\nany line of the sandbox's choice\r\nset x 0 0 1\r\n"))
			if back := cl.reply(); back != "closed" {
				t.Errorf("%q: the sandbox got %q", answer, back)
			}
			if said := <-got; said != "*1\r\n$4\r\nPING\r\n" {
				t.Errorf("%q: the service got %q", answer, said)
			}
		}
	}
}

// A server that speaks only TLS, and a program that says redis:// for it: the password doesn't
// go there in clear.
func TestNoPasswordInClearToATLSServer(t *testing.T) {
	r := newRig(t, tlsVerified)
	cl := r.dial(false)
	cl.send(cmd("AUTH", r.marker))
	if got := cl.reply(); !strings.Contains(got, "needs rediss://") {
		t.Errorf("the client is told %q", got)
	}
	if seen, _, _, _ := r.srv.read(); seen != "" {
		t.Errorf("the server read %q", seen)
	}
}
