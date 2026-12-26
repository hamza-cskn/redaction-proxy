package postgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/ca"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// --- a fake PostgreSQL server ------------------------------------------------

// server is as much of a PostgreSQL server as a login needs. After the
// login it says it is ready and echoes what it gets.
type server struct {
	t  *testing.T
	ln net.Listener

	mu   sync.Mutex
	conf              // read by a connection when it begins
	seen bytes.Buffer // every byte the server read, after TLS
	stats
}

// conf is how the server behaves.
type conf struct {
	tls        *tls.Config // nil: it answers a request for TLS with N
	method     string      // trust, cleartext, md5, scram, gss, oauth, twice, silent, raw
	user, pass string
	iterations int
	plusOnly   bool   // SCRAM-SHA-256-PLUS and nothing else
	badSig     bool   // a server that does not know the password
	foreign    bool   // a nonce that does not extend the client's
	skipFinal  bool   // AuthenticationOk without the server's signature
	stuff      []byte // sent in clear right after the S
	negotiate  bool   // NegotiateProtocolVersion before the authentication request
	sslAnswer  byte   // instead of S or N
}

// stats is what reached the server.
type stats struct {
	startups [][]byte
	cancels  [][]byte
	conns    int
	usedTLS  bool
}

func newServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, ln: ln, conf: conf{method: "scram", user: "app", iterations: 4096}}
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

// recorder keeps what the server reads.
type recorder struct {
	net.Conn
	s *server
}

func (r recorder) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.s.mu.Lock()
	r.s.seen.Write(b[:n])
	r.s.mu.Unlock()
	return n, err
}

// set changes how the server behaves, from the next connection on.
func (s *server) set(f func(*conf)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.conf)
}

// read is what the server read so far, and what reached it.
func (s *server) read() (string, stats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen.String(), stats{slices.Clone(s.startups), slices.Clone(s.cancels), s.conns, s.usedTLS}
}

func (k conf) handle(s *server, raw net.Conn) {
	defer raw.Close()
	var c net.Conn = recorder{raw, s}
	if k.method == "raw" {
		io.Copy(c, c)
		return
	}
	code, pkt, err := readStartup(c)
	if err != nil {
		return
	}
	if code == sslRequest {
		switch {
		case k.sslAnswer != 0:
			raw.Write([]byte{k.sslAnswer})
			return
		case k.tls == nil:
			raw.Write([]byte{'N'})
		default:
			raw.Write(append([]byte{'S'}, k.stuff...))
			tc := tls.Server(raw, k.tls)
			if tc.Handshake() != nil {
				return
			}
			s.mu.Lock()
			s.usedTLS = true
			s.mu.Unlock()
			c = recorder{tc, s}
		}
		if code, pkt, err = readStartup(c); err != nil {
			return
		}
	}
	s.mu.Lock()
	if code == cancelRequest {
		s.cancels = append(s.cancels, pkt)
	} else {
		s.startups = append(s.startups, pkt)
	}
	s.mu.Unlock()
	if code == cancelRequest {
		return
	}
	if k.negotiate {
		c.Write(message('v', be32(0), be32(1), []byte("_pq_.future\x00")))
	}
	fail := func() {
		c.Write(message('E', []byte("SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed for user\x00\x00")))
	}
	password := func() (string, bool) {
		typ, body, err := readMessage(c, maxServer)
		if err != nil || typ != 'p' || len(body) == 0 {
			return "", false
		}
		return string(body[:len(body)-1]), true
	}
	switch k.method {
	case "trust":
	case "silent":
		io.Copy(io.Discard, c)
		return
	case "cleartext", "twice":
		c.Write(message('R', be32(authCleartext)))
		if got, ok := password(); !ok || got != k.pass {
			fail()
			return
		}
		if k.method == "twice" {
			c.Write(message('R', be32(authCleartext)))
			password()
			return
		}
	case "md5":
		salt := []byte{1, 2, 3, 4}
		c.Write(message('R', be32(authMD5), salt))
		inner := md5.Sum([]byte(k.pass + k.user))
		outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt...))
		if got, ok := password(); !ok || got != "md5"+hex.EncodeToString(outer[:]) {
			fail()
			return
		}
	case "gss":
		c.Write(message('R', be32(authGSS)))
		return
	case "oauth":
		c.Write(message('R', be32(authSASL), []byte("OAUTHBEARER\x00\x00")))
		return
	case "scram":
		if !k.scram(s, c, fail) {
			return
		}
	}
	// AuthenticationOk and what follows it in one write: bytes right
	// behind the login's last message.
	c.Write(append(message('R', be32(authOk)), message('Z', []byte{'I'})...))
	io.Copy(c, c)
}

func (k conf) scram(s *server, c net.Conn, fail func()) bool {
	mechs := "SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"
	if k.plusOnly {
		mechs = "SCRAM-SHA-256-PLUS\x00\x00"
	}
	c.Write(message('R', be32(authSASL), []byte(mechs)))
	typ, body, err := readMessage(c, maxServer)
	if err != nil || typ != 'p' {
		return false
	}
	mech, rest, _ := bytes.Cut(body, []byte{0})
	if string(mech) != "SCRAM-SHA-256" || len(rest) < 4 || int(binary.BigEndian.Uint32(rest)) != len(rest)-4 {
		s.t.Errorf("SASLInitialResponse: %q", body)
		return false
	}
	bare, ok := strings.CutPrefix(string(rest[4:]), "n,,")
	if !ok || !strings.HasPrefix(bare, "n=,r=") {
		s.t.Errorf("client-first-message: %q", rest[4:])
		return false
	}
	nonce := strings.TrimPrefix(bare, "n=,r=") + "SERVERNONCE"
	if k.foreign {
		nonce = "SERVERNONCEONLY"
	}
	salt := []byte("0123456789abcdef")
	first := fmt.Sprintf("r=%s,s=%s,i=%d", nonce, base64.StdEncoding.EncodeToString(salt), k.iterations)
	c.Write(message('R', be32(authSASLContinue), []byte(first)))
	typ, body, err = readMessage(c, maxServer)
	if err != nil || typ != 'p' {
		return false
	}
	withoutProof, p, ok := strings.Cut(string(body), ",p=")
	proof, err := base64.StdEncoding.DecodeString(p)
	if !ok || err != nil || withoutProof != "c=biws,r="+nonce || len(proof) != sha256.Size {
		fail()
		return false
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	salted, _ := pbkdf2.Key(sha256.New, k.pass, salt, k.iterations, sha256.Size)
	stored := sha256.Sum256(mac(salted, "Client Key"))
	auth := bare + "," + first + "," + withoutProof
	for i, b := range mac(stored[:], auth) {
		proof[i] ^= b
	}
	if sha256.Sum256(proof) != stored {
		fail()
		return false
	}
	sig := mac(mac(salted, "Server Key"), auth)
	if k.badSig {
		sig[0] ^= 1
	}
	if !k.skipFinal {
		c.Write(message('R', be32(authSASLFinal), []byte("v="+base64.StdEncoding.EncodeToString(sig))))
	}
	return true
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

// rig is a gateway with the face behind it, as the proxy runs them, in
// front of a fake server that every allowed name leads to.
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
	// client is everything a client got from the proxy, after TLS.
	clientMu sync.Mutex
	client   bytes.Buffer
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
var rigSecret string

// rigLogin is how long the proxies of the rigs wait for a login: longer than one takes on
// a busy machine. The test of the wait makes it short.
var rigLogin = time.Minute

// listedWord has the rigs made in f use a word of detect's list as the
// server's password: one that is matched nowhere but where it was found.
func listedWord(t *testing.T, f func()) {
	t.Helper()
	rigSecret = "changeme"
	defer func() { rigSecret = "" }()
	f()
}

func newRig(t *testing.T, mode gateway.Mode, serverTLS int) *rig {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	r := &rig{t: t, srv: newServer(t), logs: &syncBuffer{}, secret: testkit.Entropy(24, 77)}
	if rigSecret != "" {
		r.secret = rigSecret
	}
	var err error
	if r.st, err = store.Open(filepath.Join(dir, "store.bin"), key, "rp-test"); err != nil {
		t.Fatal(err)
	}
	if r.marker, err = r.st.Register(r.secret, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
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
	policy, err := gateway.ParsePolicy(gateway.PolicyConfig{Mode: mode,
		Allow: []string{"db.test:5432", "other.test:5432", "closed.test:5432"}, Uninspected: []string{"db.test", "other.test"}})
	if err != nil {
		t.Fatal(err)
	}
	var gw *gateway.Gateway
	face := New(Config{CA: r.ca, Engine: detect.New(r.st, detect.Config{}), Store: r.st, UpstreamRoots: roots, Alarms: r.bus, Log: log,
		LoginTimeout: rigLogin,
		Dial:         func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialDestination(ctx, d) }})
	book := database.NewBook(database.Config{Open: []string{"localhost:5432", "named.test:5432"}, Dial: func(ctx context.Context, port uint16) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", r.upstream.Load().(string))
	}})
	gw = gateway.New(gateway.Config{Policy: policy, Names: names{r}, Store: r.st, Strict: true, Log: log, Postgres: face.Serve, Databases: book,
		OrigDst: func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("198.18.0.7:5432"), nil },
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
		// a client got.
		r.clientMu.Lock()
		got := r.client.String()
		r.clientMu.Unlock()
		testkit.AssertNoLeak(t, r.logs.String(), "the proxy's log", r.secret)
		testkit.AssertNoLeak(t, got, "what the client got", r.secret)
		for _, e := range r.bus.Recent(0) {
			testkit.AssertNoLeak(t, fmt.Sprintf("%+v", e), "an alarm", r.secret)
		}
		for _, a := range r.st.Pending() {
			testkit.AssertNoLeak(t, fmt.Sprintf("%+v", a), "an approval", r.secret)
		}
	})
	return r
}

// tee keeps what a client reads.
type tee struct {
	net.Conn
	r *rig
}

func (c tee) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.r.clientMu.Lock()
	c.r.client.Write(b[:n])
	c.r.clientMu.Unlock()
	return n, err
}

// opts is how a client connects.
type opts struct {
	tls      bool
	gss      bool   // ask for GSSAPI encryption first
	password string // what it answers a password request with
	split    bool   // every byte in a write of its own
	startup  []byte // instead of the usual one
}

// result is how a login ended, as the client saw it.
type result struct {
	ok       bool   // AuthenticationOk, then ReadyForQuery, then an echo
	asked    bool   // the proxy asked for the password
	err      string // the M field of an ErrorResponse
	code     string // its C field
	versions []byte // the body of a NegotiateProtocolVersion
	conn     net.Conn
}

func (r *rig) dial() net.Conn {
	r.t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// encrypt asks for TLS and verifies the proxy as the server it asked for.
func (r *rig) encrypt(c net.Conn) net.Conn {
	r.t.Helper()
	c.Write(binary.BigEndian.AppendUint32(be32(8), sslRequest))
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'S' {
		r.t.Fatalf("answer to the TLS request: %q %v", b, err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(r.ca.CertPEM())
	tc := tls.Client(c, &tls.Config{ServerName: r.host.Load().(string), RootCAs: roots, NextProtos: []string{"postgresql"}})
	if err := tc.Handshake(); err != nil {
		r.t.Fatalf("TLS with the proxy: %v", err)
	}
	return tc
}

func (r *rig) connect(o opts) result {
	r.t.Helper()
	c := r.dial()
	write := func(b []byte) {
		if !o.split {
			c.Write(b)
			return
		}
		for i := range b {
			c.Write(b[i : i+1])
			time.Sleep(200 * time.Microsecond)
		}
	}
	if o.gss {
		write(binary.BigEndian.AppendUint32(be32(8), gssEncRequest))
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'N' {
			r.t.Fatalf("answer to the GSSAPI request: %q %v", b, err)
		}
	}
	if o.tls {
		c = r.encrypt(c)
	}
	c = tee{c, r}
	if o.startup == nil {
		o.startup = startupPacket(196608, "user", "app", "database", "appdb", "application_name", "rig")
	}
	write(o.startup)
	res := result{conn: c}
	for {
		typ, body, err := readMessage(c, maxServer)
		if err != nil {
			return res
		}
		switch {
		case typ == 'R' && binary.BigEndian.Uint32(body) == authCleartext:
			res.asked = true
			write(message('p', []byte(o.password), []byte{0}))
		case typ == 'R' && binary.BigEndian.Uint32(body) == authOk:
			if typ, body, err := readMessage(c, maxServer); err != nil || typ != 'Z' || string(body) != "I" {
				r.t.Fatalf("after AuthenticationOk: %c %q %v", typ, body, err)
			}
			q := message('Q', []byte("select 1\x00"))
			write(q)
			echo := make([]byte, len(q))
			if _, err := io.ReadFull(c, echo); err != nil || !bytes.Equal(echo, q) {
				r.t.Fatalf("the echo: %q %v", echo, err)
			}
			res.ok = true
			return res
		case typ == 'E':
			for _, f := range bytes.Split(body, []byte{0}) {
				if len(f) > 0 && f[0] == 'M' {
					res.err = string(f[1:])
				}
				if len(f) > 0 && f[0] == 'C' {
					res.code = string(f[1:])
				}
			}
			return res
		case typ == 'v':
			res.versions = body
		default:
			r.t.Fatalf("message %c %q", typ, body)
		}
	}
}

func (r *rig) pending() []store.Approval { return r.st.Pending() }

// --- the tests -----------------------------------------------------------------

// The login the face is for: a marker bound to the host, SCRAM-SHA-256,
// whatever the server's TLS and however the client connects.
func TestLoginScram(t *testing.T) {
	for _, serverTLS := range []int{noTLS, tlsUnverified, tlsWrongName, tlsVerified} {
		for _, o := range []opts{{}, {tls: true}, {tls: true, gss: true}, {split: true}, {tls: true, split: true}} {
			r := newRig(t, gateway.ModeDefault, serverTLS)
			o.password = r.marker
			res := r.connect(o)
			if !res.ok || !res.asked {
				t.Fatalf("server TLS %d, client %+v: %+v\n%s", serverTLS, o, res, r.logs)
			}
			seen, at := r.srv.read()
			if at.usedTLS != (serverTLS != noTLS) {
				t.Errorf("server TLS %d: used %v", serverTLS, at.usedTLS)
			}
			// The startup packet went on as the client wrote it.
			if len(at.startups) != 1 || !bytes.Equal(at.startups[0], startupPacket(196608, "user", "app", "database", "appdb", "application_name", "rig")) {
				t.Errorf("startup packets at the server: %q", at.startups)
			}
			// SCRAM shows the server no password, and never the marker.
			testkit.AssertNoLeak(t, seen, "what the server read", r.secret, r.marker)
			if !strings.Contains(r.logs.String(), "marker de-redacted") || !strings.Contains(r.logs.String(), r.id) {
				t.Errorf("the login is not logged:\n%s", r.logs)
			}
			if strings.Contains(r.logs.String(), "db.test") {
				t.Errorf("a host name in the log:\n%s", r.logs)
			}
		}
	}
}

// A server that asks for nothing is asked nothing, and neither is the client.
func TestTrustServerAsksNoPassword(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.srv.set(func(k *conf) { k.method = "trust" })
	if res := r.connect(opts{password: "never sent"}); !res.ok || res.asked {
		t.Fatalf("%+v", res)
	}
}

// The password in clear or as an MD5 hash goes only over TLS whose
// certificate verified: nobody in the middle can ask for it.
func TestCleartextAndMD5NeedVerifiedTLS(t *testing.T) {
	for _, method := range []string{"cleartext", "md5"} {
		for _, serverTLS := range []int{noTLS, tlsUnverified, tlsWrongName, tlsVerified} {
			r := newRig(t, gateway.ModeDefault, serverTLS)
			r.srv.set(func(k *conf) { k.method = method })
			res := r.connect(opts{tls: true, password: r.marker})
			if res.ok != (serverTLS == tlsVerified) {
				t.Fatalf("%s, server TLS %d: %+v", method, serverTLS, res)
			}
			if !res.ok && (!strings.Contains(res.err, "only over TLS with a certificate that verifies") || res.code != "28000") {
				t.Errorf("%s, server TLS %d: the client is told %q", method, serverTLS, res.err)
			}
			seen, _ := r.srv.read()
			if strings.Contains(seen, r.marker) {
				t.Errorf("%s: the marker reached the server", method)
			}
			if got := strings.Contains(seen, r.secret); got != (method == "cleartext" && serverTLS == tlsVerified) {
				t.Errorf("%s, server TLS %d: the password in what the server read: %v", method, serverTLS, got)
			}
			if !res.ok && strings.Contains(seen, "\x00p\x00") {
				t.Errorf("%s, server TLS %d: the server was answered", method, serverTLS)
			}
		}
	}
}

// To the database on the user's own computer no network lies between, and hardly one has TLS
// there: every method goes. A program that asks for TLS gets it from the proxy, or does
// without, as its settings say.
func TestUsersComputerNeedsNoTLS(t *testing.T) {
	for _, method := range []string{"scram", "cleartext", "md5", "trust"} {
		for _, serverTLS := range []int{noTLS, tlsUnverified} {
			for _, clientTLS := range []bool{false, true} {
				r := newRig(t, gateway.ModeDefault, serverTLS)
				r.host.Store("host.docker.internal")
				r.st.Bind(r.id, store.Binding{Host: "localhost:5432", Position: store.Login, Ref: ".env"})
				r.srv.set(func(k *conf) { k.method = method })
				if res := r.connect(opts{tls: clientTLS, password: r.marker}); !res.ok || len(r.pending()) != 0 {
					t.Errorf("%s, server TLS %d, client TLS %v: %+v, pending %+v", method, serverTLS, clientTLS, res, r.pending())
				}
			}
		}
	}
	// It is this server only that the password belongs to there, and only this one's.
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.host.Store("localhost")
	if res := r.connect(opts{password: r.marker}); res.ok || len(r.pending()) != 1 || r.pending()[0].Host != "localhost:5432" {
		t.Errorf("another server's password: %+v, pending %+v", res, r.pending())
	}
}

// A server that the user opened needs no policy. The rules for what goes to it are
// those of any other: a network lies between.
func TestOpenDatabase(t *testing.T) {
	for _, method := range []string{"scram", "cleartext", "md5"} {
		for _, serverTLS := range []int{noTLS, tlsUnverified, tlsVerified} {
			r := newRig(t, gateway.ModeDefault, serverTLS)
			r.host.Store("named.test")
			r.st.Bind(r.id, store.Binding{Host: "named.test", Position: store.Login, Ref: ".env"})
			r.srv.set(func(k *conf) { k.method = method })
			if res := r.connect(opts{tls: true, password: r.marker}); res.ok != (method == "scram" || serverTLS == tlsVerified) {
				t.Errorf("%s, server TLS %d: %+v", method, serverTLS, res)
			}
		}
	}
}

// A password that is no marker and no value of the store's is the
// sandbox's own: it goes as the client would have sent it.
func TestOwnPassword(t *testing.T) {
	for _, method := range []string{"cleartext", "md5", "scram"} {
		r := newRig(t, gateway.ModeDefault, noTLS)
		r.srv.set(func(k *conf) { k.method, k.pass, k.iterations = method, "postgres", 1000 })
		if res := r.connect(opts{password: "postgres"}); !res.ok {
			t.Fatalf("%s: %+v", method, res)
		}
		if res := r.connect(opts{password: "wrong"}); res.ok || !strings.Contains(res.err, "password authentication failed") || res.code != "28P01" {
			t.Fatalf("%s, a wrong password: the server's own error should reach the client: %+v", method, res)
		}
		if len(r.pending()) != 0 || len(r.bus.Recent(0)) != 0 {
			t.Fatalf("%s: approvals %v, alarms %v", method, r.pending(), r.bus.Recent(0))
		}
	}
}

// A marker resolves only toward the host it is bound to, whatever the
// policy's mode: toward another host it waits for the user's approval.
func TestMarkerBoundToAnotherHost(t *testing.T) {
	for _, mode := range []gateway.Mode{gateway.ModeDefault, gateway.ModeParanoid} {
		r := newRig(t, mode, tlsVerified)
		r.host.Store("other.test")
		res := r.connect(opts{tls: true, password: r.marker})
		if res.ok || !strings.Contains(res.err, "waits for approval on the redactproxy console") {
			t.Fatalf("%s: %+v", mode, res)
		}
		if seen, _ := r.srv.read(); strings.Contains(seen, "SCRAM-SHA-256\x00") {
			t.Fatalf("%s: the server was answered", mode)
		}
		p := r.pending()
		if len(p) != 1 || p[0].ID != r.id || p[0].Host != "other.test" || p[0].Position != "auth" || p[0].Type != marker.Password {
			t.Fatalf("%s: pending %+v", mode, p)
		}
		r.connect(opts{tls: true, password: r.marker})
		if p := r.pending(); len(p) != 1 || p[0].Count != 2 {
			t.Fatalf("%s: a second try: pending %+v", mode, p)
		}
		// The user says no: the client hears whose word it is, and nobody is
		// asked again.
		if _, err := r.st.DecideNumber(0, false); err != nil {
			t.Fatal(err)
		}
		if res := r.connect(opts{tls: true, password: r.marker}); res.ok || !strings.Contains(res.err, "the user said no to it on the redactproxy console") || len(r.pending()) != 0 {
			t.Fatalf("%s: after a no: %+v, pending %+v", mode, res, r.pending())
		}
		// A binding to the host in another position is none.
		r.st.Bind(r.id, store.Binding{Host: "other.test", Position: "body"})
		if res := r.connect(opts{tls: true, password: r.marker}); res.ok {
			t.Fatalf("%s: a binding in another position let the marker through", mode)
		}
		if _, err := r.st.DecideNumber(0, true); err != nil {
			t.Fatal(err)
		}
		if res := r.connect(opts{tls: true, password: r.marker}); !res.ok {
			t.Fatalf("%s: after the approval: %+v", mode, res)
		}
		// The approval is for that host; the bound one needed none.
		r.host.Store("db.test")
		if res := r.connect(opts{tls: true, password: r.marker}); !res.ok || len(r.pending()) != 0 {
			t.Fatalf("%s: the bound host: %+v", mode, res)
		}
	}
}

// A password that stands beside its server's address in the user's file, and in no URL
// (store.Login), logs in there with no question.
func TestPasswordBesideItsHost(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, tlsVerified)
	r.host.Store("other.test")
	r.st.Bind(r.id, store.Binding{Host: "other.test", Position: store.Login, Ref: ".env"})
	if res := r.connect(opts{tls: true, password: r.marker}); !res.ok || !res.asked || len(r.pending()) != 0 {
		t.Fatalf("%+v, pending %+v\n%s", res, r.pending(), r.logs)
	}
}

// A URL has a password with signs in escapes, postgres://app:Zq7%2FkP2m@db.test, and so has
// the marker's value. The program reads the marker and logs in with the password itself.
func TestPasswordOfAURL(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, tlsVerified)
	secret := "Zq7/" + testkit.Entropy(12, 78) + "@%4"
	mk, err := r.st.Register(url.PathEscape(secret), marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "url-password"})
	if err != nil {
		t.Fatal(err)
	}
	r.st.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "db.test", Position: "auth", Ref: ".env"})
	r.srv.set(func(k *conf) { k.pass = secret })
	if res := r.connect(opts{tls: true, password: mk}); !res.ok || !res.asked {
		t.Fatalf("%+v\n%s", res, r.logs)
	}
	testkit.AssertNoLeak(t, r.logs.String(), "the proxy's log", secret)
}

// What a password may not be.
func TestPasswordRefused(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, tlsVerified)
	r.srv.set(func(k *conf) { k.method = "cleartext" })
	email, err := r.st.Register("ada.lovelace@corp.example", marker.Email, store.Origin{Source: store.SourceFile, Ref: "users.csv"})
	if err != nil {
		t.Fatal(err)
	}
	emailID := marker.FindAll(email)[0].ID
	r.st.Bind(emailID, store.Binding{Host: "db.test", Position: "auth"})
	alias, ok := standin.For(r.st, emailID, marker.Email, "ada.lovelace@corp.example", nil)
	if !ok {
		t.Fatal("no stand-in for the address")
	}
	other, _ := store.Open(filepath.Join(t.TempDir(), "s.bin"), bytes.Repeat([]byte{7}, 32), "rp-other")
	foreign, _ := other.Register(testkit.Entropy(24, 78), marker.Password, store.Origin{})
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
		before, _ := r.srv.read()
		res := r.connect(opts{tls: true, password: c.password})
		if res.ok || !strings.Contains(res.err, c.want) {
			t.Errorf("%s: %+v", c.name, res)
		}
		seen, _ := r.srv.read()
		if seen = strings.TrimPrefix(seen, before); strings.Contains(seen, "\x00p\x00") || strings.Contains(seen, r.secret) {
			t.Errorf("%s: the server was answered", c.name)
		}
	}
	if len(r.pending()) != 0 {
		t.Errorf("approvals queued: %+v", r.pending())
	}
	var alarms []alarm.Event
	for _, e := range r.bus.Recent(0) {
		if e.Severity == alarm.Alarm {
			alarms = append(alarms, e)
		}
	}
	// One value refused for one reason is one event, counted.
	if len(alarms) != 1 || alarms[0].Count != 2 || alarms[0].MarkerID != r.id || alarms[0].Face != "postgres" || alarms[0].Dest != "db.test" || alarms[0].Detail != "refused" {
		t.Errorf("alarms: %+v", alarms)
	}
}

// What a server may not ask or do.
func TestServerRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*conf)
		tls  int
		want string
	}{
		{"GSSAPI", func(s *conf) { s.method = "gss" }, tlsVerified, "does not do"},
		{"OAuth", func(s *conf) { s.method = "oauth" }, tlsVerified, "no SASL mechanism the proxy does"},
		{"channel binding only", func(s *conf) { s.plusOnly = true }, tlsVerified, "no SASL mechanism the proxy does"},
		{"a signature of a server that does not know the password", func(s *conf) { s.badSig = true }, tlsVerified, "SCRAM signature is wrong"},
		{"AuthenticationOk in place of the signature", func(s *conf) { s.skipFinal = true }, tlsVerified, "left the SCRAM exchange"},
		{"a nonce of its own", func(s *conf) { s.foreign = true }, tlsVerified, "nonce does not extend"},
		{"too many iterations", func(s *conf) { s.iterations = maxIterations + 1 }, tlsVerified, "out of bounds"},
		{"few iterations, no TLS", func(s *conf) { s.iterations = 4095 }, noTLS, "fewer than 4096"},
		{"few iterations, unverified TLS", func(s *conf) { s.iterations = 4095 }, tlsUnverified, "fewer than 4096"},
		{"the password twice", func(s *conf) { s.method = "twice" }, tlsVerified, "a second time"},
		{"neither S nor N", func(s *conf) { s.sslAnswer = 'E' }, noTLS, "neither yes nor no"},
	} {
		r := newRig(t, gateway.ModeDefault, c.tls)
		r.srv.set(c.set)
		res := r.connect(opts{tls: true, password: r.marker})
		if res.ok || !strings.Contains(res.err, c.want) {
			t.Errorf("%s: %+v\n%s", c.name, res, r.logs)
		}
		// The client was not let in: nothing came after the error.
		if n, _ := res.conn.Read(make([]byte, 1)); n != 0 {
			t.Errorf("%s: bytes after the error", c.name)
		}
	}
	// Few iterations are a server's to choose once its certificate verified.
	r := newRig(t, gateway.ModeDefault, tlsVerified)
	r.srv.set(func(k *conf) { k.iterations = 1000 })
	if res := r.connect(opts{password: r.marker}); !res.ok {
		t.Fatalf("few iterations over verified TLS: %+v", res)
	}
}

// Bytes in clear ahead of a TLS handshake are never read as if they came
// after it, on either side (CVE-2021-23214, CVE-2021-23222).
func TestNoPlaintextAcrossTLS(t *testing.T) {
	// The client's: a startup packet stuffed behind its request for TLS.
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.srv.set(func(k *conf) { k.method = "trust" })
	c := r.dial()
	c.Write(append(binary.BigEndian.AppendUint32(be32(8), sslRequest), startupPacket(196608, "user", "app")...))
	got, _ := io.ReadAll(tee{c, r})
	if len(got) == 0 || got[0] != 'S' || bytes.Contains(got, message('R', be32(authOk))) {
		t.Fatalf("the client got %q", got)
	}
	if _, at := r.srv.read(); at.conns != 0 {
		t.Fatal("the stuffed startup packet reached the server")
	}
	// The server's: an AuthenticationOk stuffed behind its S, by someone
	// in the middle who then lets the handshake through.
	for _, stuff := range [][]byte{message('R', be32(authOk)), {0}} {
		r = newRig(t, gateway.ModeDefault, tlsVerified)
		r.srv.set(func(k *conf) { k.stuff = stuff })
		res := r.connect(opts{tls: true, password: r.marker})
		if res.ok || res.asked || !strings.Contains(res.err, "TLS handshake with the server failed") {
			t.Fatalf("stuffed %q: %+v", stuff, res)
		}
	}
}

// The server's answer to the protocol version goes to the client, and a
// startup packet of a later minor version goes on unchanged.
func TestNegotiateProtocolVersion(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.srv.set(func(k *conf) { k.negotiate = true })
	startup := startupPacket(196610, "user", "app", "_pq_.future", "1")
	res := r.connect(opts{tls: true, password: r.marker, startup: startup})
	if !res.ok || !bytes.Equal(res.versions, append(append(be32(0), be32(1)...), "_pq_.future\x00"...)) {
		t.Fatalf("%+v", res)
	}
	if _, at := r.srv.read(); len(at.startups) != 1 || !bytes.Equal(at.startups[0], startup) {
		t.Fatalf("startup packets at the server: %q", at.startups)
	}
}

// A cancel request is a connection of its own and goes to the server as
// it came, in TLS where the server has it; nothing is answered.
func TestCancelRequestForwarded(t *testing.T) {
	for _, serverTLS := range []int{noTLS, tlsUnverified} {
		for _, clientTLS := range []bool{false, true} {
			r := newRig(t, gateway.ModeDefault, serverTLS)
			// Protocol 3.0's key of four bytes, then 3.2's longer one.
			for _, key := range []string{"\x01\x02\x03\x04", strings.Repeat("k", 32)} {
				pkt := append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(be32(12+len(key)), cancelRequest), 4242), key...)
				c := r.dial()
				if clientTLS {
					c = r.encrypt(c)
				}
				c.Write(pkt)
				if got, _ := io.ReadAll(c); len(got) != 0 {
					t.Fatalf("a cancel request was answered: %q", got)
				}
				if _, at := r.srv.read(); len(at.cancels) == 0 || !bytes.Equal(at.cancels[len(at.cancels)-1], pkt) {
					t.Fatalf("server TLS %d: cancel requests at the server: %q", serverTLS, at.cancels)
				}
			}
			if _, at := r.srv.read(); at.usedTLS != (serverTLS != noTLS) || len(at.startups) != 0 {
				t.Fatalf("server TLS %d: used %v", serverTLS, at.usedTLS)
			}
		}
	}
}

// A host the policy allows but does not let go uninspected is refused as
// before, and the client is told why in its own protocol. Other raw
// traffic to an uninspected host is tunnelled as before.
func TestPolicy(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.host.Store("closed.test")
	for _, o := range []opts{{}, {tls: true}} {
		o.password = r.marker
		if res := r.connect(o); res.ok || res.asked || !strings.Contains(res.err, "allow HOST:PORT") {
			t.Fatalf("%+v: %+v", o, res)
		}
	}
	if _, at := r.srv.read(); at.conns != 0 || len(r.pending()) != 0 {
		t.Fatalf("the server was reached %d times; approvals %+v", at.conns, r.pending())
	}
	// Bytes that are not Postgres', and bytes that nearly are.
	r.host.Store("db.test")
	r.srv.set(func(k *conf) { k.method = "raw" })
	for _, hello := range [][]byte{[]byte("EHLO raw\r\n"), {0, 0, 0, 8, 0, 2, 0, 0}, binary.BigEndian.AppendUint32(be32(maxStartup+1), 196608)} {
		c := r.dial()
		c.Write(hello)
		echo := make([]byte, len(hello))
		if _, err := io.ReadFull(c, echo); err != nil || !bytes.Equal(echo, hello) {
			t.Fatalf("raw traffic %q: %q %v", hello, echo, err)
		}
		c.Close()
	}
}

// A client that speaks another protocol version, or wants what the proxy
// refuses, is told so.
func TestClientRefused(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.srv.set(func(k *conf) { k.method = "cleartext" })
	// TLS twice: the second request comes encrypted.
	c := r.encrypt(r.dial())
	c.Write(binary.BigEndian.AppendUint32(be32(8), sslRequest))
	if typ, body, err := readMessage(c, maxServer); err != nil || typ != 'E' || !bytes.Contains(body, []byte("protocol version 3 only")) {
		t.Fatalf("a second TLS request: %c %q %v", typ, body, err)
	}
	// A startup packet that names no user.
	if res := r.connect(opts{startup: startupPacket(196608, "database", "db")}); res.ok || !strings.Contains(res.err, "names no user") {
		t.Fatalf("no user: %+v", res)
	}
	// A password message longer than a password, and one that is none.
	for _, msg := range [][]byte{append([]byte{'p'}, be32(4+maxPassword+1)...), message('Q', []byte("select 1\x00")), message('p', []byte("a\x00b\x00"))} {
		c := tee{r.dial(), r}
		c.Write(startupPacket(196608, "user", "app"))
		if typ, body, err := readMessage(c, maxServer); err != nil || typ != 'R' || binary.BigEndian.Uint32(body) != authCleartext {
			t.Fatalf("no password request: %c %q %v", typ, body, err)
		}
		c.Write(msg)
		if typ, body, err := readMessage(c, maxServer); err != nil || typ != 'E' || !bytes.Contains(body, []byte("password")) {
			t.Fatalf("after %q: %c %q %v", msg[:5], typ, body, err)
		}
	}
	if seen, _ := r.srv.read(); strings.Contains(seen, "\x00p\x00") {
		t.Fatal("the server was answered")
	}
}

// The deadline is the login's: a server or a client that says nothing is
// dropped, a session that is logged in may idle.
func TestLoginDeadlineOnly(t *testing.T) {
	defer func(d time.Duration) { rigLogin = d }(rigLogin)
	rigLogin = 2 * time.Second
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.srv.set(func(k *conf) { k.method = "silent" })
	start := time.Now()
	if res := r.connect(opts{password: r.marker}); res.ok || time.Since(start) < time.Second || time.Since(start) > 8*time.Second {
		t.Fatalf("a silent server: %+v after %v", res, time.Since(start))
	}
	r.srv.set(func(k *conf) { k.method = "scram" })
	c := r.dial() // a client that never sends its password
	c.Write(startupPacket(196608, "user", "app"))
	start = time.Now()
	if io.Copy(io.Discard, c); time.Since(start) < time.Second || time.Since(start) > 8*time.Second {
		t.Fatalf("a silent client was dropped after %v", time.Since(start))
	}
	res := r.connect(opts{password: r.marker})
	if !res.ok {
		t.Fatalf("%+v", res)
	}
	time.Sleep(2500 * time.Millisecond) // longer than the rig's login timeout
	q := message('Q', []byte("select 2\x00"))
	res.conn.Write(q)
	echo := make([]byte, len(q))
	if _, err := io.ReadFull(res.conn, echo); err != nil || !bytes.Equal(echo, q) {
		t.Fatalf("after idling: %q %v", echo, err)
	}
}

// A server message longer than any before the login is refused.
func TestServerMessageBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		readStartup(c)
		c.Write([]byte{'N'})
		readStartup(c)
		c.Write(append([]byte{'R'}, be32(4+maxServer+1)...))
		io.Copy(io.Discard, c)
	}()
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.upstream.Store(ln.Addr().String())
	if res := r.connect(opts{password: r.marker}); res.ok || !strings.Contains(res.err, "too long") {
		t.Fatalf("%+v", res)
	}
}

// A password that is a word of detect's list (the application's .env says
// postgres://app:changeme@db.test) logs in by its marker like any other,
// and only toward the host it is bound to. In clear it is the sandbox's
// own password: the word is matched nowhere, so nothing is refused.
func TestListedWordAsPassword(t *testing.T) {
	listedWord(t, func() {
		r := newRig(t, gateway.ModeDefault, tlsVerified)
		if res := r.connect(opts{tls: true, password: r.marker}); !res.ok || !res.asked || len(r.pending()) != 0 {
			t.Fatalf("the marker: %+v\n%s", res, r.logs)
		}
		if seen, _ := r.srv.read(); strings.Contains(seen, r.marker) {
			t.Fatalf("the marker reached the server")
		}
		if res := r.connect(opts{tls: true, password: "changeme"}); !res.ok || len(r.bus.Recent(0)) != 0 {
			t.Fatalf("the word in clear: %+v, alarms %v", res, r.bus.Recent(0))
		}
		r.host.Store("other.test")
		if res := r.connect(opts{tls: true, password: r.marker}); res.ok || !strings.Contains(res.err, "waits for approval") {
			t.Fatalf("toward another host: %+v", res)
		}
	})
}
