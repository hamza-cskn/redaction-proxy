package mysql

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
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
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// --- a fake MySQL server -------------------------------------------------------

// Capabilities that are nothing to the login, and must come through it as
// they went in: compression, the end of EOF packets, query attributes, and
// connection attributes.
const (
	capLongPassword = 1 << 0 // a MySQL server sets it, a MariaDB server does not
	capCompress     = 1 << 5
	capConnectAttrs = 1 << 20
	capDeprecateEOF = 1 << 24
	capQueryAttrs   = 1 << 27
)

// server is as much of a MySQL server as a login needs. After the login
// it echoes what it gets.
type server struct {
	t   *testing.T
	ln  net.Listener
	rsa *rsa.PrivateKey

	mu   sync.Mutex
	conf              // read by a connection when it begins
	seen bytes.Buffer // every byte the server read, after TLS
	stats
}

// conf is how the server behaves.
type conf struct {
	tls     *tls.Config // nil: it has no TLS
	plugin  string      // the plugin its greeting names
	account string      // the plugin the account has; "": the greeting's
	pass    string
	cached  bool   // caching_sha2_password has the password in its cache
	mariadb bool   // a MariaDB server's greeting
	script  string // what it does after the client's first answer, in place of a login
	stuff   []byte // sent in clear after a request for TLS
	split   bool   // every byte in a write of its own
}

// stats is what reached the server.
type stats struct {
	conns   int
	logins  []seenLogin
	answers [][]byte // what it was answered after the first answer
	usedTLS bool
}

type seenLogin struct {
	caps   uint32
	plugin string
	head   []byte // the first 32 bytes
	packet []byte
}

func newServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, ln: ln, rsa: key, conf: conf{plugin: cachingSHA2, cached: true}}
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
	return s.seen.String(), stats{s.conns, slices.Clone(s.logins), slices.Clone(s.answers), s.usedTLS}
}

// greetingPacket is a server's greeting.
func greetingPacket(caps uint32, nonce []byte, plugin string, mariadb bool) []byte {
	b := append([]byte{10}, "8.4.3-rig\x00"...)
	b = append(b, 7, 0, 0, 0)
	b = append(b, nonce[:8]...)
	b = append(b, 0, byte(caps), byte(caps>>8), 0xff, 2, 0, byte(caps>>16), byte(caps>>24), 21)
	reserved := make([]byte, 10)
	if mariadb {
		reserved[6] = 0x1d // MariaDB's own capabilities
	}
	b = append(b, reserved...)
	b = append(b, nonce[8:]...)
	b = append(b, 0)
	return append(append(b, plugin...), 0)
}

func switchPacket(plugin string, nonce []byte) []byte {
	return append(append(append([]byte{authSwitch}, plugin...), 0), append(bytes.Clone(nonce), 0)...)
}

var okBody = []byte{okPacket, 0, 0, 2, 0, 0, 0}

func (k conf) handle(s *server, raw net.Conn) {
	defer raw.Close()
	var c net.Conn = recorder{raw, s}
	seq := byte(0)
	send := func(parts ...[]byte) {
		b := packet(seq, parts...)
		seq++
		if !k.split {
			c.Write(b)
			return
		}
		for i := range b {
			c.Write(b[i : i+1])
			time.Sleep(100 * time.Microsecond)
		}
	}
	recv := func() []byte {
		got, p, err := readPacket(c, 1<<20)
		if err != nil {
			return nil
		}
		if got != seq {
			s.t.Errorf("the server got sequence number %d, and expects %d", got, seq)
		}
		seq++
		return p
	}
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	for i := range nonce {
		nonce[i] = nonce[i]%94 + 33
	}
	caps := uint32(capLongPassword | capProtocol41 | capSecureConnection | capPluginAuth | capLenencAuth | capConnectWithDB |
		capMultiFactor | capCompress | capConnectAttrs | capDeprecateEOF | capQueryAttrs)
	if k.tls != nil {
		caps |= capSSL
	}
	if k.mariadb {
		caps &^= capLongPassword
	}
	switch k.script {
	case "smtp":
		io.WriteString(c, "220 ready\r\n")
		io.Copy(c, c)
		return
	case "long greeting":
		c.Write([]byte{0x00, 0x02, 0, 0, 10})
		c.Write(make([]byte, 0x200))
		io.Copy(io.Discard, c)
		return
	case "old greeting":
		caps &^= capPluginAuth
	}
	send(greetingPacket(caps, nonce, k.plugin, k.mariadb))
	p := recv()
	if p == nil {
		return
	}
	encrypted := false
	if len(p) >= 4 && binary.LittleEndian.Uint32(p)&capSSL != 0 {
		if k.tls == nil || len(p) != responseHead {
			s.t.Errorf("a request for TLS the server cannot take: %d bytes", len(p))
			return
		}
		if k.stuff != nil {
			raw.Write(k.stuff)
		}
		tc := tls.Server(raw, k.tls)
		if err := tc.Handshake(); err != nil {
			return
		}
		c, encrypted = recorder{tc, s}, true
		if p = recv(); p == nil {
			return
		}
	}
	r, ok := parseResponse(p)
	if !ok {
		s.t.Errorf("the server cannot read the client's answer: %q", p)
		return
	}
	s.mu.Lock()
	s.logins = append(s.logins, seenLogin{r.caps, r.plugin, bytes.Clone(p[:responseHead]), bytes.Clone(p)})
	s.usedTLS = encrypted
	s.mu.Unlock()
	answer := func() []byte {
		p := recv()
		if p != nil {
			s.mu.Lock()
			s.answers = append(s.answers, p)
			s.mu.Unlock()
		}
		return p
	}
	fresh := func() []byte {
		n := make([]byte, nonceLen)
		rand.Read(n)
		return n
	}
	if name, ok := strings.CutPrefix(k.script, "switch to "); ok {
		send(switchPacket(name, fresh()))
		answer()
		return
	}
	switch k.script {
	case "switch twice":
		send(switchPacket(nativePassword, fresh()))
		answer()
		send(switchPacket(cachingSHA2, fresh()))
		answer()
		return
	case "switch after data":
		send([]byte{moreData, fastAuthDone})
		send(switchPacket(nativePassword, fresh()))
		answer()
		return
	case "the password twice":
		send([]byte{moreData, fullAuth})
		answer()
		send([]byte{moreData, fullAuth})
		answer()
		return
	case "the old switch":
		send([]byte{authSwitch})
		answer()
		return
	case "a short nonce":
		send(append([]byte{authSwitch}, "mysql_native_password\x00short\x00"...))
		answer()
		return
	case "a long packet":
		c.Write([]byte{0x01, 0x00, 0x01, seq, moreData})
		c.Write(make([]byte, 1<<16))
		answer()
		return
	case "out of order":
		seq += 3
		send(switchPacket(nativePassword, fresh()))
		answer()
		return
	case "something else":
		send([]byte{0x02, 'x'})
		answer()
		return
	case "silent":
		io.Copy(io.Discard, c)
		return
	}

	// The login: the account's plugin is asked for if the client answered
	// another's.
	plugin, auth := r.plugin, r.auth
	account := k.account
	if account == "" {
		account = k.plugin
	}
	if plugin != account {
		nonce = fresh()
		send(switchPacket(account, nonce))
		plugin = account
		if auth = answer(); auth == nil {
			return
		}
	}
	good := false
	switch plugin {
	case nativePassword:
		good = bytes.Equal(auth, scramble(plugin, k.pass, nonce)) || k.pass == "" && len(auth) == 0
	case cachingSHA2:
		switch {
		case k.pass == "" && len(auth) == 0:
			good = true
		case k.cached:
			if good = bytes.Equal(auth, scramble(plugin, k.pass, nonce)); good {
				send([]byte{moreData, fastAuthDone})
			}
		default:
			send([]byte{moreData, fullAuth})
			pw := answer()
			if !encrypted && len(pw) == 1 && pw[0] == 2 { // the client asks for the RSA key
				der, _ := x509.MarshalPKIXPublicKey(&s.rsa.PublicKey)
				send([]byte{moreData}, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
				if pw = answer(); pw == nil {
					return
				}
				if pw, _ = rsa.DecryptOAEP(sha1.New(), nil, s.rsa, pw, nil); pw != nil {
					for i := range pw {
						pw[i] ^= nonce[i%len(nonce)]
					}
				}
			} else if !encrypted {
				pw = nil // in clear outside TLS: a server takes it for a ciphertext
			}
			good = string(pw) == k.pass+"\x00"
		}
	case clearPassword:
		good = string(auth) == k.pass+"\x00"
	}
	if !good {
		send([]byte{errPacket, 0x15, 0x04}, []byte("#28000Access denied for user 'app'@'10.0.0.1' (using password: YES)"))
		return
	}
	send(okBody)
	io.Copy(c, c)
}

// --- the rig -------------------------------------------------------------------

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
	port     atomic.Int32 // and the port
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
	tlsUnverified // a certificate of a CA the proxy does not know, as a MySQL server makes itself
	tlsVerified
)

// rigSecret, when set, is the server's password in place of a random one.
var rigSecret string

// How long the proxies of the rigs wait for a login, and for a client that may speak
// first. No test's client waits as long: one that has to, on MySQL's port, fails. A test
// that waits for the end of one makes it short.
var rigLogin, rigSniff = time.Minute, time.Minute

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
	r.port.Store(3306)
	if r.ca, err = ca.LoadOrCreate(filepath.Join(dir, "ca.bin"), key); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	var tc *tls.Config
	switch serverTLS {
	case tlsUnverified:
		_, tc = serverCA(t, "db.test", "other.test")
	case tlsVerified:
		roots, tc = serverCA(t, "db.test", "other.test")
	}
	r.srv.set(func(k *conf) { k.pass, k.tls = r.secret, tc })
	log := slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r.bus = alarm.New(alarm.Config{Log: log})
	policy, err := gateway.ParsePolicy(gateway.PolicyConfig{
		Allow: []string{"db.test:*", "other.test:*", "closed.test:*"}, Uninspected: []string{"db.test", "other.test"}})
	if err != nil {
		t.Fatal(err)
	}
	face := New(Config{CA: r.ca, Engine: detect.New(r.st, detect.Config{}), Store: r.st, UpstreamRoots: roots, Alarms: r.bus, Log: log,
		LoginTimeout: rigLogin})
	gw := gateway.New(gateway.Config{Policy: policy, Names: names{r}, Store: r.st, Strict: true, Log: log, MySQL: face.Serve,
		SniffTimeout: rigSniff,
		OrigDst: func(net.Conn) (netip.AddrPort, error) {
			return netip.AddrPortFrom(netip.MustParseAddr("198.18.0.7"), uint16(r.port.Load())), nil
		},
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
	password string
	plugin   string // the plugin it answers the greeting with; "": the one the greeting names
	answer   []byte // instead of the scramble of password
	caps     uint32 // more capabilities
	old      bool   // a client without pluggable authentication
	split    bool   // every byte in a write of its own
	smuggle  bool   // the answer in clear right behind the request for TLS
	first    []byte // instead of the answer to the greeting
}

// result is how a login ended, as the client saw it.
type result struct {
	ok       bool // the server's OK, then an echo
	fast     bool // told that caching_sha2_password had the password cached
	full     bool // asked for the password itself
	switched string
	err      string // an error's message
	code     uint16
	state    string
	greeting greeting
	caps     uint32 // the capabilities the client stated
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

const clientCaps = capLongPassword | capProtocol41 | capSecureConnection | capPluginAuth | capLenencAuth | capConnectWithDB |
	capMultiFactor | capCompress | capConnectAttrs | capDeprecateEOF | capQueryAttrs

// responsePacket is a client's answer to the greeting.
func responsePacket(caps uint32, auth []byte, plugin string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = append(b, 0, 0, 0, 1, 0xff)
	b = append(b, make([]byte, 19)...)
	b = append(b, 4, 0, 0, 0) // where a MariaDB client has more capabilities
	b = append(b, "app\x00"...)
	switch {
	case caps&capLenencAuth != 0 && len(auth) >= 0xfb:
		b = append(b, 0xfc, byte(len(auth)), byte(len(auth)>>8))
	case caps&(capLenencAuth|capSecureConnection) != 0:
		b = append(b, byte(len(auth)))
	}
	b = append(b, auth...)
	if caps&(capLenencAuth|capSecureConnection) == 0 {
		b = append(b, 0)
	}
	b = append(b, "appdb\x00"...)
	if caps&capPluginAuth != 0 {
		b = append(append(b, plugin...), 0)
	}
	if caps&capConnectAttrs != 0 {
		b = append(b, 17, 12)
		b = append(b, "_client_name"...)
		b = append(b, 3)
		b = append(b, "rig"...)
	}
	return b
}

func clientAnswer(plugin, password string, nonce []byte) []byte {
	switch {
	case plugin == clearPassword:
		return append([]byte(password), 0)
	case password == "":
		return nil
	}
	return scramble(plugin, password, nonce)
}

// connect logs in as a client does, and checks that every packet the
// proxy sends follows the last in its sequence number.
func (r *rig) connect(o opts) result {
	r.t.Helper()
	var c net.Conn = r.dial()
	write := func(b []byte) {
		if !o.split {
			c.Write(b)
			return
		}
		for i := range b {
			c.Write(b[i : i+1])
			time.Sleep(100 * time.Microsecond)
		}
	}
	res := result{conn: c}
	seq := byte(0)
	recv := func() []byte {
		got, p, err := readPacket(c, 1<<20)
		if err != nil || len(p) == 0 {
			return nil
		}
		if got != seq {
			r.t.Errorf("the client got sequence number %d, and expects %d", got, seq)
		}
		seq = got + 1
		return p
	}
	send := func(parts ...[]byte) {
		write(packet(seq, parts...))
		seq++
	}
	isErr := func(p []byte) bool {
		if len(p) < 3 || p[0] != errPacket {
			return false
		}
		res.code = binary.LittleEndian.Uint16(p[1:])
		res.err = string(p[3:])
		if len(p) >= 9 && p[3] == '#' {
			res.state, res.err = string(p[4:9]), string(p[9:])
		}
		return true
	}
	g := recv()
	if g == nil || isErr(g) {
		return res
	}
	var ok bool
	if res.greeting, ok = parseGreeting(g); !ok {
		r.t.Fatalf("the greeting the client got: %q", g)
	}
	nonce := res.greeting.nonce
	if o.plugin == "" {
		o.plugin = res.greeting.plugin
	}
	res.caps = clientCaps | o.caps
	if o.old {
		res.caps &^= capPluginAuth | capLenencAuth | capConnectAttrs
	}
	if o.answer == nil {
		o.answer = clientAnswer(o.plugin, o.password, nonce)
	}
	if o.tls {
		res.caps |= capSSL
		head := responsePacket(res.caps, nil, "")[:responseHead]
		if o.smuggle {
			write(append(packet(1, head), packet(2, responsePacket(res.caps, o.answer, o.plugin))...))
			io.Copy(io.Discard, c)
			return res
		}
		send(head)
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(r.ca.CertPEM())
		tc := tls.Client(c, &tls.Config{ServerName: r.host.Load().(string), RootCAs: roots})
		if err := tc.Handshake(); err != nil {
			r.t.Fatalf("TLS with the proxy: %v", err)
		}
		c = tc
	}
	c = tee{c, r}
	res.conn = c
	if o.first != nil {
		send(o.first)
	} else {
		send(responsePacket(res.caps, o.answer, o.plugin))
	}
	plugin := o.plugin
	for {
		p := recv()
		switch {
		case p == nil || isErr(p):
			return res
		case p[0] == okPacket:
			if !bytes.Equal(p, okBody) {
				r.t.Errorf("the OK the client got: %q", p)
			}
			q := packet(0, []byte("\x03select 1"))
			write(q)
			echo := make([]byte, len(q))
			if _, err := io.ReadFull(c, echo); err != nil || !bytes.Equal(echo, q) {
				r.t.Fatalf("the echo: %q %v", echo, err)
			}
			res.ok = true
			return res
		case p[0] == authSwitch:
			plugin, nonce = switchRequest(p)
			res.switched = plugin
			send(clientAnswer(plugin, o.password, nonce))
		case len(p) == 2 && p[0] == moreData && p[1] == fastAuthDone && plugin == cachingSHA2:
			res.fast = true
		case len(p) == 2 && p[0] == moreData && p[1] == fullAuth && plugin == cachingSHA2:
			res.full = true
			if o.tls {
				send([]byte(o.password), []byte{0})
				break
			}
			send([]byte{2})
			key := recv()
			if len(key) == 0 || key[0] != moreData {
				r.t.Fatalf("the server's RSA key: %q", key)
			}
			block, _ := pem.Decode(key[1:])
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				r.t.Fatal(err)
			}
			plain := append([]byte(o.password), 0)
			for i := range plain {
				plain[i] ^= nonce[i%len(nonce)]
			}
			enc, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub.(*rsa.PublicKey), plain, nil)
			if err != nil {
				r.t.Fatal(err)
			}
			send(enc)
		default:
			r.t.Fatalf("a packet the client does not expect: %q", p)
		}
	}
}

func (r *rig) pending() []store.Approval { return r.st.Pending() }

// --- the tests -----------------------------------------------------------------

// The scrambles, against answers made outside this code: the two that
// go-sql-driver/mysql tests its own with, and Python's hashlib over the
// formulas of the protocol's "Authentication Methods".
func TestScrambleVectors(t *testing.T) {
	nonce := "0123456789abcdefghij"
	for _, c := range []struct{ plugin, password, nonce, want string }{
		{nativePassword, "secret", "\x46\x72\x5c\x5e\x01\x26\x0b\x74\x3f\x72\x17\x65\x7e\x67\x1a\x5f\x51\x11\x18\x15", "35b18c9ffbbd7f356dfcac32d3c0f0a41a30cf2d"},
		{cachingSHA2, "secret", "\x5a\x69\x4a\x7e\x1e\x30\x25\x38\x03\x17\x73\x7f\x45\x16\x29\x54\x20\x7b\x2b\x76",
			"662005238fa18cf1abe8388b2b0e6bc4f9aa933cdccc78b2d60fb8961a3d39eb"},
		{nativePassword, "secret", nonce, "f5cac3f3b3df2133feb57db682c71e6ed433a988"},
		{nativePassword, "__redacted_password_0123456789abcdef0123456789abcdef__", nonce, "862705cad3d6de214cc0ab013700b26e8c7a1037"},
		{cachingSHA2, "secret", nonce, "7e4adda2f2d5ef09b4147518becb0cee2939376203650a8c2bb2815959364bd0"},
		{cachingSHA2, "__redacted_password_0123456789abcdef0123456789abcdef__", nonce, "c218c120aa2434b93b9b276e3ef15e43b2c021e815848fec8427d5797ccc210a"},
	} {
		if got := fmt.Sprintf("%x", scramble(c.plugin, c.password, []byte(c.nonce))); got != c.want {
			t.Errorf("%s of %q: %s", c.plugin, c.password, got)
		}
	}
	if scramble("sha256_password", "secret", []byte(nonce)) != nil {
		t.Error("a scramble for a plugin that has none")
	}
}

// The login the face is for: a marker bound to the host, with either
// plugin, whatever the server's TLS and however the client connects.
func TestLoginMarker(t *testing.T) {
	for _, plugin := range []string{nativePassword, cachingSHA2} {
		for _, serverTLS := range []int{noTLS, tlsUnverified, tlsVerified} {
			for _, o := range []opts{{}, {tls: true}, {split: true}, {tls: true, split: true}, {old: true}} {
				if o.tls && serverTLS == noTLS || o.old && plugin != nativePassword {
					continue
				}
				r := newRig(t, serverTLS)
				r.srv.set(func(k *conf) { k.plugin, k.split = plugin, o.split })
				o.password = r.marker
				res := r.connect(o)
				if !res.ok || res.fast != (plugin == cachingSHA2) || res.full || res.switched != "" {
					t.Fatalf("%s, server TLS %d, client %+v: %+v\n%s", plugin, serverTLS, o, res, r.logs)
				}
				seen, at := r.srv.read()
				// The proxy speaks TLS to a server that has it, whatever
				// the client did.
				if at.usedTLS != (serverTLS != noTLS) {
					t.Errorf("server TLS %d: used %v", serverTLS, at.usedTLS)
				}
				// The client's answer went on as it was, but for the
				// scramble: the same capabilities on both sides, less the
				// one the login cannot carry, and TLS as each side has it.
				want := res.caps &^ (capMultiFactor | capSSL)
				if serverTLS != noTLS {
					want |= capSSL
				}
				if len(at.logins) != 1 || at.logins[0].caps != want || at.logins[0].plugin != plugin ||
					!bytes.Equal(at.logins[0].packet[4:responseHead], responsePacket(res.caps, nil, "")[4:responseHead]) ||
					!bytes.HasSuffix(at.logins[0].packet, []byte("appdb\x00"+plugin+"\x00\x11\x0c_client_name\x03rig")) && !o.old {
					t.Errorf("the answer at the server: %+v", at.logins)
				}
				if res.greeting.caps&capMultiFactor != 0 || res.greeting.caps&capSSL != 0 != (serverTLS != noTLS) ||
					res.greeting.caps&(capCompress|capDeprecateEOF|capQueryAttrs) != capCompress|capDeprecateEOF|capQueryAttrs {
					t.Errorf("the capabilities the client was greeted with: %x", res.greeting.caps)
				}
				// A scramble shows the server no password, and never the marker.
				testkit.AssertNoLeak(t, seen, "what the server read", r.secret)
				if strings.Contains(seen, r.marker) {
					t.Errorf("the marker reached the server")
				}
				logs := r.logs.String()
				if !strings.Contains(logs, "marker de-redacted") || !strings.Contains(logs, r.id) || !strings.Contains(logs, "method="+plugin) ||
					!strings.Contains(logs, fmt.Sprintf("tls_verified=%v", serverTLS == tlsVerified)) {
					t.Errorf("the login is not logged:\n%s", logs)
				}
				if strings.Contains(logs, "db.test") {
					t.Errorf("a host name in the log:\n%s", logs)
				}
			}
		}
	}
}

// A MariaDB server's greeting has capabilities of its own where MySQL's
// has none, and so has its client's answer: both go on as they are.
func TestMariaDBGreeting(t *testing.T) {
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.plugin, k.mariadb = nativePassword, true })
	c := r.dial()
	_, g, err := readPacket(c, maxGreeting)
	if err != nil || !bytes.Contains(g, append(make([]byte, 6), 0x1d, 0, 0, 0)) {
		t.Fatalf("the greeting: %q %v", g, err)
	}
	if res := r.connect(opts{password: r.marker}); !res.ok || res.greeting.caps&capLongPassword != 0 {
		t.Fatalf("%+v", res)
	}
	_, at := r.srv.read()
	if len(at.logins) != 1 || !bytes.Equal(at.logins[0].head[28:], []byte{4, 0, 0, 0}) {
		t.Fatalf("the answer at the server: %+v", at.logins)
	}
}

// The account's plugin is not the one the client answered: the server
// asks for the other, and the proxy answers that too. The client is not
// asked again.
func TestAuthSwitch(t *testing.T) {
	for _, c := range []struct {
		greeted, account string
		cached           bool
	}{
		{cachingSHA2, nativePassword, true},
		{nativePassword, cachingSHA2, true},
		{nativePassword, cachingSHA2, false},
	} {
		for _, clientTLS := range []bool{false, true} {
			r := newRig(t, tlsUnverified)
			r.srv.set(func(k *conf) { k.plugin, k.account, k.cached = c.greeted, c.account, c.cached })
			res := r.connect(opts{tls: clientTLS, password: r.marker})
			// The client is told what a client of its own plugin expects.
			if !res.ok || res.switched != "" || res.full || res.fast != (c.greeted == cachingSHA2) {
				t.Fatalf("%+v, client TLS %v: %+v\n%s", c, clientTLS, res, r.logs)
			}
			seen, at := r.srv.read()
			want := 1
			if !c.cached {
				want = 2 // the scramble, then the password itself
			}
			if len(at.answers) != want {
				t.Errorf("%+v: the server was answered %d times", c, len(at.answers))
			}
			if strings.Contains(seen, r.secret) != !c.cached || strings.Contains(seen, r.marker) {
				t.Errorf("%+v: the password or the marker in what the server read", c)
			}
			if logs := r.logs.String(); !strings.Contains(logs, "method="+c.greeted) || !strings.Contains(logs, "method="+c.account) {
				t.Errorf("%+v: both answers are to be logged:\n%s", c, logs)
			}
		}
	}
}

// caching_sha2_password asks for the password itself when it has not
// cached it. The proxy sends it inside TLS, verified or not, and never
// without: not in clear, and not under the server's RSA key.
func TestFullAuthentication(t *testing.T) {
	for _, serverTLS := range []int{noTLS, tlsUnverified, tlsVerified} {
		for _, clientTLS := range []bool{false, true} {
			if clientTLS && serverTLS == noTLS {
				continue
			}
			r := newRig(t, serverTLS)
			r.srv.set(func(k *conf) { k.cached = false })
			res := r.connect(opts{tls: clientTLS, password: r.marker})
			seen, at := r.srv.read()
			if serverTLS == noTLS {
				if res.ok || res.code != 1045 || res.state != "28000" || !strings.Contains(res.err, "only inside TLS") || !strings.Contains(res.err, "never under the server's RSA key") {
					t.Fatalf("no TLS: %+v", res)
				}
				if len(at.answers) != 0 || strings.Contains(seen, r.secret) {
					t.Fatalf("no TLS: the server was answered: %q", at.answers)
				}
				continue
			}
			// The client is told its scramble did, and never asked for more.
			if !res.ok || !res.fast || res.full {
				t.Fatalf("server TLS %d, client TLS %v: %+v\n%s", serverTLS, clientTLS, res, r.logs)
			}
			if len(at.answers) != 1 || string(at.answers[0]) != r.secret+"\x00" || !at.usedTLS {
				t.Fatalf("server TLS %d: the server was answered %q", serverTLS, at.answers)
			}
			if logs := r.logs.String(); !strings.Contains(logs, "the password in clear inside TLS") || !strings.Contains(logs, fmt.Sprintf("tls_verified=%v", serverTLS == tlsVerified)) {
				t.Errorf("server TLS %d: the log:\n%s", serverTLS, logs)
			}
		}
	}
	// The one place that says where the password itself may go.
	if !clearTextAllowed(true, false) || clearTextAllowed(false, false) || clearTextAllowed(false, true) {
		t.Error("clear text is allowed inside TLS, and only there")
	}
}

// A password that is no marker and no value of the store's is the
// sandbox's own: the client's packets go on as they are, and the rest of
// the login is between the client and the server.
func TestOwnPassword(t *testing.T) {
	for _, c := range []struct {
		name            string
		plugin, account string
		cached          bool
		serverTLS       int
		clientTLS       bool
		pass            string
		fast, full      bool
		switched        string
	}{
		{name: "native", plugin: nativePassword, pass: "hunter2"},
		{name: "native over TLS", plugin: nativePassword, serverTLS: tlsUnverified, clientTLS: true, pass: "hunter2"},
		{name: "native in clear to a server with TLS", plugin: nativePassword, serverTLS: tlsUnverified, pass: "hunter2"},
		{name: "cached", plugin: cachingSHA2, cached: true, pass: "hunter2", fast: true},
		{name: "cached over TLS", plugin: cachingSHA2, cached: true, serverTLS: tlsVerified, clientTLS: true, pass: "hunter2", fast: true},
		{name: "the password itself inside TLS", plugin: cachingSHA2, serverTLS: tlsUnverified, clientTLS: true, pass: "hunter2", full: true},
		{name: "the password under the server's RSA key", plugin: cachingSHA2, pass: "hunter2", full: true},
		{name: "the same, to a server with TLS", plugin: cachingSHA2, serverTLS: tlsUnverified, pass: "hunter2", full: true},
		{name: "no password", plugin: cachingSHA2, pass: ""},
		{name: "no password, native", plugin: nativePassword, pass: ""},
		{name: "another plugin asked for", plugin: cachingSHA2, account: nativePassword, pass: "hunter2", switched: nativePassword},
		{name: "another plugin asked for, the other way", plugin: nativePassword, account: cachingSHA2, pass: "hunter2", switched: cachingSHA2, full: true},
		{name: "a plugin the proxy does not do", plugin: nativePassword, account: clearPassword, serverTLS: tlsUnverified, clientTLS: true, pass: "hunter2", switched: clearPassword},
	} {
		r := newRig(t, c.serverTLS)
		r.srv.set(func(k *conf) { k.plugin, k.account, k.cached, k.pass = c.plugin, c.account, c.cached, c.pass })
		res := r.connect(opts{tls: c.clientTLS, password: c.pass})
		if !res.ok || res.fast != c.fast || res.full != c.full || res.switched != c.switched {
			t.Fatalf("%s: %+v\n%s", c.name, res, r.logs)
		}
		_, at := r.srv.read()
		// The server is spoken to as the client spoke: its answer
		// unchanged but for the capability the login cannot carry.
		want := responsePacket(res.caps&^capMultiFactor, clientAnswer(c.plugin, c.pass, res.greeting.nonce), c.plugin)
		if len(at.logins) != 1 || !bytes.Equal(at.logins[0].packet, want) || at.usedTLS != c.clientTLS {
			t.Fatalf("%s: the answer at the server: %+v, TLS %v", c.name, at.logins, at.usedTLS)
		}
		if res := r.connect(opts{tls: c.clientTLS, password: "wrong"}); res.ok || !strings.Contains(res.err, "Access denied for user") || res.code != 1045 || res.state != "28000" {
			t.Fatalf("%s, a wrong password: the server's own error should reach the client: %+v", c.name, res)
		}
		if len(r.pending()) != 0 || len(r.bus.Recent(0)) != 0 || strings.Contains(r.logs.String(), "de-redacted") {
			t.Fatalf("%s: approvals %v, alarms %v\n%s", c.name, r.pending(), r.bus.Recent(0), r.logs)
		}
	}
}

// A marker resolves only toward the host it is bound to: toward another
// host it waits for the user's approval, and the server is sent nothing.
func TestMarkerBoundToAnotherHost(t *testing.T) {
	for _, plugin := range []string{nativePassword, cachingSHA2} {
		r := newRig(t, tlsVerified)
		r.srv.set(func(k *conf) { k.plugin = plugin })
		r.host.Store("other.test")
		res := r.connect(opts{tls: true, password: r.marker})
		if res.ok || res.code != 1045 || res.state != "28000" || !strings.Contains(res.err, "waits for approval on the redactproxy console") {
			t.Fatalf("%s: %+v", plugin, res)
		}
		if seen, at := r.srv.read(); seen != "" || len(at.logins) != 0 || at.conns != 1 {
			t.Fatalf("%s: the server was sent %q", plugin, seen)
		}
		p := r.pending()
		if len(p) != 1 || p[0].ID != r.id || p[0].Host != "other.test" || p[0].Position != "auth" || p[0].Type != marker.Password {
			t.Fatalf("%s: pending %+v", plugin, p)
		}
		r.connect(opts{password: r.marker})
		if p := r.pending(); len(p) != 1 || p[0].Count != 2 {
			t.Fatalf("%s: a second try: pending %+v", plugin, p)
		}
		// A binding to the host in another position is none.
		r.st.Bind(r.id, store.Binding{Host: "other.test", Position: "body"})
		if res := r.connect(opts{tls: true, password: r.marker}); res.ok {
			t.Fatalf("%s: a binding in another position let the marker through", plugin)
		}
		if seen, _ := r.srv.read(); seen != "" {
			t.Fatalf("%s: the server was sent %q", plugin, seen)
		}
		if err := r.st.Decide(0, true); err != nil {
			t.Fatal(err)
		}
		if res := r.connect(opts{tls: true, password: r.marker}); !res.ok {
			t.Fatalf("%s: after the approval: %+v", plugin, res)
		}
		// The approval is for that host; the bound one needed none.
		r.host.Store("db.test")
		if res := r.connect(opts{tls: true, password: r.marker}); !res.ok || len(r.pending()) != 0 {
			t.Fatalf("%s: the bound host: %+v", plugin, res)
		}
	}
}

// A password that stands beside its server's address in the user's file, and in no URL
// (store.Login), logs in there with no question.
func TestPasswordBesideItsHost(t *testing.T) {
	r := newRig(t, tlsVerified)
	r.host.Store("other.test")
	r.st.Bind(r.id, store.Binding{Host: "other.test", Position: store.Login, Ref: ".env"})
	if res := r.connect(opts{tls: true, password: r.marker}); !res.ok || len(r.pending()) != 0 {
		t.Fatalf("%+v, pending %+v\n%s", res, r.pending(), r.logs)
	}
}

// A URL has a password with signs in escapes, postgres://app:Zq7%2FkP2m@db.test, and so has
// the marker's value. The program reads the marker and logs in with the password itself.
func TestPasswordOfAURL(t *testing.T) {
	r := newRig(t, tlsVerified)
	secret := "Zq7/" + testkit.Entropy(12, 78) + "@%4"
	mk, err := r.st.Register(url.PathEscape(secret), marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "url-password"})
	if err != nil {
		t.Fatal(err)
	}
	r.st.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "db.test", Position: "auth", Ref: ".env"})
	r.srv.set(func(k *conf) { k.pass = secret })
	if res := r.connect(opts{tls: true, password: mk}); !res.ok {
		t.Fatalf("%+v\n%s", res, r.logs)
	}
	testkit.AssertNoLeak(t, r.logs.String(), "the proxy's log", secret)
}

// What a password may not be: the client's answer is the scramble of it.
func TestPasswordRefused(t *testing.T) {
	r := newRig(t, tlsVerified)
	email, err := r.st.Register("ada.lovelace@corp.example", marker.Email, store.Origin{Source: store.SourceFile, Ref: "users.csv"})
	if err != nil {
		t.Fatal(err)
	}
	r.st.Bind(marker.FindAll(email)[0].ID, store.Binding{Host: "db.test", Position: "auth"})
	alias, ok := standin.For(r.st, marker.FindAll(email)[0].ID, marker.Email, "ada.lovelace@corp.example", nil)
	if !ok {
		t.Fatal("no stand-in for the address")
	}
	// A marker of this store that this container was not issued.
	other, err := store.Open(filepath.Join(t.TempDir(), "s.bin"), bytes.Repeat([]byte{7}, 32), "rp-other")
	if err != nil {
		t.Fatal(err)
	}
	unknown, _ := other.Register(testkit.Entropy(24, 78), marker.Password, store.Origin{})
	for _, plugin := range []string{nativePassword, cachingSHA2, clearPassword} {
		for _, c := range []struct {
			name, password, want string
			code                 uint16
		}{
			{"a known value", r.secret, "must not have, in clear", 1045},
			{"personal data", email, "personal data is never de-redacted", 1045},
			{"personal data's stand-in", alias, "personal data is never de-redacted", 1045},
		} {
			if plugin == clearPassword && c.password != r.secret {
				continue // a marker in clear is refused for the method, below
			}
			res := r.connect(opts{tls: true, plugin: plugin, password: c.password})
			if res.ok || !strings.Contains(res.err, c.want) || res.code != c.code {
				t.Errorf("%s, %s: %+v", plugin, c.name, res)
			}
		}
		// A marker nobody issued is no entry of the store's: it is a
		// password like any other, and the server's to refuse.
		res := r.connect(opts{tls: true, plugin: plugin, password: unknown})
		if plugin != clearPassword && (res.ok || !strings.Contains(res.err, "Access denied for user")) {
			t.Errorf("%s, a marker the store does not know: %+v", plugin, res)
		}
	}
	if seen, at := r.srv.read(); strings.Contains(seen, r.secret) || len(at.logins) != 2 {
		t.Errorf("the server was sent more than the two unknown markers' logins: %d", len(at.logins))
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
	if len(alarms) != 1 || alarms[0].Count != 3 || alarms[0].MarkerID != r.id || alarms[0].Face != "mysql" || alarms[0].Dest != "db.test" || alarms[0].Detail != "refused" {
		t.Errorf("alarms: %+v", alarms)
	}
}

// A marker another container was issued is in the store, and not this
// sandbox's to use.
func TestMarkerOfAnotherContainer(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{9}, 32)
	other, err := store.Open(filepath.Join(dir, "store.bin"), key, "rp-other")
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := other.Register(testkit.Entropy(24, 79), marker.Password, store.Origin{})
	other.Flush()
	st, err := store.Open(filepath.Join(dir, "store.bin"), key, "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	f := New(Config{Store: st, Engine: detect.New(st, detect.Config{}), Alarms: alarm.New(alarm.Config{})})
	nonce := []byte("0123456789abcdefghij")
	l := &login{f: f, host: "db.test"}
	if _, err := l.judge(cachingSHA2, nonce, scramble(cachingSHA2, foreign, nonce)); err == nil || !strings.Contains(err.Error(), "not issued") {
		t.Fatalf("another container's marker: %v", err)
	}
}

// A value that has a stand-in is in the sandbox as that, not as a marker:
// a password that is the stand-in is the marker's.
func TestStandinAsPassword(t *testing.T) {
	r := newRig(t, noTLS)
	mk, err := r.st.Register("db-admin.corp.example", marker.Hostname, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	id := marker.FindAll(mk)[0].ID
	alias, ok := standin.For(r.st, id, marker.Hostname, "db-admin.corp.example", nil)
	if !ok {
		t.Fatal("no stand-in")
	}
	r.st.Bind(id, store.Binding{Host: "db.test", Position: "auth"})
	r.srv.set(func(k *conf) { k.pass = "db-admin.corp.example" })
	for _, password := range []string{alias, mk} {
		if res := r.connect(opts{password: password}); !res.ok {
			t.Fatalf("%q: %+v\n%s", password, res, r.logs)
		}
	}
}

// What a server may not ask or do, of a login with a marker: it is
// answered once, and once more if it asks for the other plugin right
// away, and never with the password where it could be read.
func TestServerRefused(t *testing.T) {
	for _, c := range []struct {
		script  string
		plugin  string // the greeting's
		tls     int
		want    string
		code    uint16
		answers int // after the first
	}{
		{"switch to mysql_clear_password", cachingSHA2, tlsVerified, `"mysql_clear_password", which the proxy does not do`, 1251, 0},
		{"switch to sha256_password", cachingSHA2, tlsVerified, `"sha256_password", which the proxy does not do`, 1251, 0},
		{"switch to client_ed25519", nativePassword, noTLS, `"client_ed25519", which the proxy does not do`, 1251, 0},
		{"switch to parsec", nativePassword, noTLS, `"parsec", which the proxy does not do`, 1251, 0},
		{"switch to authentication_kerberos_client", cachingSHA2, noTLS, "which the proxy does not do", 1251, 0},
		{"switch to dialog", nativePassword, tlsVerified, `"dialog", which the proxy does not do`, 1251, 0},
		{"switch to bad\x01name", nativePassword, noTLS, `"bad?name", which the proxy does not do`, 1251, 0},
		{"the old switch", nativePassword, noTLS, `"mysql_old_password"`, 1251, 0},
		{"switch twice", cachingSHA2, tlsVerified, "more than a login takes", 1043, 1},
		{"switch after data", cachingSHA2, tlsVerified, "more than a login takes", 1043, 0},
		{"the password twice", cachingSHA2, tlsVerified, "more than a login takes", 1043, 1},
		{"the password twice", nativePassword, tlsVerified, "more than a login takes", 1043, 0}, // and once is too much for this plugin
		{"a short nonce", cachingSHA2, noTLS, "malformed", 1043, 0},
		{"a long packet", cachingSHA2, noTLS, "too long", 1043, 0},
		{"out of order", cachingSHA2, noTLS, "out of order", 1043, 0},
		{"something else", cachingSHA2, noTLS, "more than a login takes", 1043, 0},
	} {
		r := newRig(t, c.tls)
		r.srv.set(func(k *conf) { k.script, k.plugin = c.script, c.plugin })
		res := r.connect(opts{password: r.marker})
		if res.ok || !strings.Contains(res.err, c.want) || res.code != c.code {
			t.Errorf("%s: %+v", c.script, res)
		}
		time.Sleep(20 * time.Millisecond) // the server reads what it was sent
		seen, at := r.srv.read()
		if len(at.answers) != c.answers {
			t.Errorf("%s: the server was answered %d times after the first: %q", c.script, len(at.answers), at.answers)
		}
		if strings.Contains(seen, r.secret) != (c.script == "the password twice" && c.answers == 1) {
			t.Errorf("%s: the password in what the server read", c.script)
		}
	}
}

// A server that is no MySQL server the proxy logs in after, or none at
// all: the first is refused before the client has a greeting, the second
// passes as raw traffic does.
func TestOtherServers(t *testing.T) {
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.script = "old greeting" })
	if res := r.connect(opts{password: r.marker}); res.ok || res.code != 1043 || res.state != "" || !strings.Contains(res.err, "protocol 4.1 with pluggable authentication") {
		t.Fatalf("a server without pluggable authentication: %+v", res)
	}
	r.srv.set(func(k *conf) { k.script = "smtp" })
	c := r.dial()
	b := make([]byte, 11)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "220 ready\r\n" {
		t.Fatalf("another protocol's greeting: %q %v", b, err)
	}
	io.WriteString(c, "EHLO x\r\n")
	if _, err := io.ReadFull(c, b[:8]); err != nil || string(b[:8]) != "EHLO x\r\n" {
		t.Fatalf("another protocol: %q %v", b, err)
	}
	// Longer than a greeting: raw as well.
	r.srv.set(func(k *conf) { k.script = "long greeting" })
	c = r.dial()
	if _, err := io.ReadFull(c, b[:5]); err != nil || !bytes.Equal(b[:5], []byte{0x00, 0x02, 0, 0, 10}) {
		t.Fatalf("a long first packet: %q %v", b[:5], err)
	}
}

// Nothing a client sends in clear behind its request for TLS is read as
// if it came inside, and nothing a server sends before its handshake.
func TestNoPlaintextAcrossTLS(t *testing.T) {
	r := newRig(t, tlsVerified)
	res := r.connect(opts{tls: true, smuggle: true, password: r.marker})
	if _, at := r.srv.read(); res.ok || len(at.logins) != 0 {
		t.Fatalf("a login behind the request for TLS was taken: %+v", at.logins)
	}
	r.srv.set(func(k *conf) { k.stuff = packet(2, []byte{moreData, fullAuth}) })
	res = r.connect(opts{password: r.marker})
	if res.ok || !strings.Contains(res.err, "the TLS handshake with the server failed") {
		t.Fatalf("a server that speaks in clear before its handshake: %+v", res)
	}
	if seen, at := r.srv.read(); len(at.logins) != 0 || strings.Contains(seen, r.secret) {
		t.Fatal("the server was answered")
	}
}

// What a client may not send.
func TestClientRefused(t *testing.T) {
	r := newRig(t, tlsVerified)
	long := make([]byte, maxResponse+1)
	binary.LittleEndian.PutUint32(long, clientCaps)
	noTLS := newRig(t, noTLS)
	for _, c := range []struct {
		name  string
		r     *rig
		o     opts
		want  string
		code  uint16
		state string
	}{
		{"an answer too long", r, opts{first: long}, "too long", 1043, "08S01"},
		{"an answer too short", r, opts{first: []byte{1, 2, 3}}, "malformed", 1043, "08S01"},
		{"an answer without a user", r, opts{first: responsePacket(clientCaps, nil, "")[:responseHead]}, "malformed", 1043, "08S01"},
		{"an answer that ends in its scramble", r, opts{first: responsePacket(clientCaps, make([]byte, 32), cachingSHA2)[:responseHead+4+10]}, "malformed", 1043, "08S01"},
		{"an answer older than protocol 4.1", r, opts{first: responsePacket(clientCaps&^capProtocol41, nil, nativePassword)}, "older than protocol 4.1", 1043, "08S01"},
		{"a request for TLS and more", r, opts{first: responsePacket(clientCaps|capSSL, nil, nativePassword)}, "no request for it", 1043, "08S01"},
		{"a request for TLS of a server that has none", noTLS, opts{first: responsePacket(clientCaps|capSSL, nil, "")[:responseHead]}, "no request for it", 1043, "08S01"},
		{"a marker in clear", r, opts{tls: true, plugin: clearPassword, password: r.marker}, `"mysql_clear_password", which the proxy does not do`, 1251, "08004"},
		{"a marker in clear and more", r, opts{tls: true, plugin: clearPassword, password: "x" + r.marker}, `"mysql_clear_password", which the proxy does not do`, 1251, "08004"},
		{"a marker in clear, by the other plugin", r, opts{tls: true, plugin: sha256Password, answer: []byte(r.marker + "\x00")}, `"sha256_password", which the proxy does not do`, 1251, "08004"},
	} {
		res := c.r.connect(c.o)
		if res.ok || !strings.Contains(res.err, c.want) || res.code != c.code || res.state != c.state {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
	for _, x := range []*rig{r, noTLS} {
		if seen, at := x.srv.read(); seen != "" || len(at.logins) != 0 {
			t.Errorf("the server was sent %q", seen)
		}
	}
	// A client whose packets are out of order.
	c := r.dial()
	readPacket(c, maxGreeting)
	c.Write(packet(3, responsePacket(clientCaps, nil, nativePassword)))
	if _, p, err := readPacket(c, 1024); err != nil || !strings.Contains(string(p), "out of order") {
		t.Errorf("out of order: %q %v", p, err)
	}
}

// What the proxy cannot read goes on as it is: a scramble that is nobody's,
// an answer by a plugin it does not know. The server refuses those.
func TestUnreadAnswers(t *testing.T) {
	r := newRig(t, noTLS)
	for _, o := range []opts{
		{answer: bytes.Repeat([]byte{7}, 32)},
		{answer: bytes.Repeat([]byte{7}, 20)},
		{plugin: nativePassword, answer: bytes.Repeat([]byte{7}, 21)},
		{plugin: "client_ed25519", answer: bytes.Repeat([]byte{7}, 64)},
		{plugin: sha256Password, answer: []byte{1}}, // a request for the RSA key, in clear
		{plugin: "", answer: scramble(nativePassword, "x", make([]byte, 20))},
	} {
		res := r.connect(o)
		if res.ok || !strings.Contains(res.err, "Access denied for user") && res.switched == "" {
			t.Errorf("%+v: %+v", o, res)
		}
	}
	if _, at := r.srv.read(); len(at.logins) != 6 || len(r.pending()) != 0 || len(r.bus.Recent(0)) != 0 {
		t.Errorf("%d logins at the server, approvals %v, alarms %v", len(at.logins), r.pending(), r.bus.Recent(0))
	}
}

// Toward a host that is allowed but not under "uninspected", a connection
// to MySQL's port is refused in MySQL's words, with no server reached.
func TestPolicy(t *testing.T) {
	defer func(d time.Duration) { rigSniff = d }(rigSniff)
	rigSniff = time.Second // a connection that is refused waits for the client
	r := newRig(t, noTLS)
	r.host.Store("closed.test")
	res := r.connect(opts{password: r.marker})
	if res.ok || res.code != 1130 || res.state != "" || !strings.Contains(res.err, "redaction proxy: this database is not open to the sandbox") {
		t.Fatalf("%+v", res)
	}
	if _, at := r.srv.read(); at.conns != 0 {
		t.Fatalf("the server was reached %d times", at.conns)
	}
}

// A MySQL server on another port is known by its greeting, once the
// client has been waited for.
func TestAnotherPort(t *testing.T) {
	defer func(d time.Duration) { rigSniff = d }(rigSniff)
	rigSniff = time.Second
	r := newRig(t, noTLS)
	r.port.Store(3307)
	start := time.Now()
	if res := r.connect(opts{password: r.marker}); !res.ok || time.Since(start) < time.Second {
		t.Fatalf("%+v after %v", res, time.Since(start))
	}
}

// The deadline is the login's: a server or a client that says nothing is
// dropped, a session that is logged in may idle.
func TestLoginDeadlineOnly(t *testing.T) {
	defer func(d time.Duration) { rigLogin = d }(rigLogin)
	rigLogin = 2 * time.Second
	r := newRig(t, noTLS)
	r.srv.set(func(k *conf) { k.script = "silent" })
	start := time.Now()
	if res := r.connect(opts{password: r.marker}); res.ok || time.Since(start) < time.Second || time.Since(start) > 8*time.Second {
		t.Fatalf("a silent server: %+v after %v", res, time.Since(start))
	}
	r.srv.set(func(k *conf) { k.script = "" })
	c := r.dial() // a client that never answers the greeting
	start = time.Now()
	if io.Copy(io.Discard, c); time.Since(start) < time.Second || time.Since(start) > 8*time.Second {
		t.Fatalf("a silent client was dropped after %v", time.Since(start))
	}
	for _, password := range []string{r.marker, "wrong, and so the sandbox's own"} {
		res := r.connect(opts{password: password})
		if res.ok != (password == r.marker) {
			t.Fatalf("%+v", res)
		}
		if !res.ok {
			continue
		}
		time.Sleep(2500 * time.Millisecond) // longer than the rig's login timeout
		q := packet(0, []byte("\x03select 2"))
		res.conn.Write(q)
		echo := make([]byte, len(q))
		if _, err := io.ReadFull(res.conn, echo); err != nil || !bytes.Equal(echo, q) {
			t.Fatalf("after idling: %q %v", echo, err)
		}
	}
}

// Thousands of entries: every login tries each.
func BenchmarkFind(b *testing.B) {
	st, err := store.Open(filepath.Join(b.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32), "rp-test")
	if err != nil {
		b.Fatal(err)
	}
	var last string
	for i := range 5000 {
		if last, err = st.Register(testkit.Entropy(32, uint64(i+1)), marker.Password, store.Origin{}); err != nil {
			b.Fatal(err)
		}
	}
	f := New(Config{Store: st})
	nonce := []byte("0123456789abcdefghij")
	for _, plugin := range []string{nativePassword, cachingSHA2} {
		answer := scramble(plugin, last, nonce)
		b.Run(plugin, func(b *testing.B) {
			for b.Loop() {
				if f.find(plugin, nonce, answer) != last {
					b.Fatal("not found")
				}
			}
		})
	}
}

// A password that is a word of detect's list logs in by its marker like
// any other, and only toward the host it is bound to. In clear it is the
// sandbox's own password: the word is matched nowhere, so nothing is
// refused.
func TestListedWordAsPassword(t *testing.T) {
	listedWord(t, func() {
		for _, plugin := range []string{nativePassword, cachingSHA2} {
			r := newRig(t, tlsVerified)
			r.srv.set(func(k *conf) { k.plugin = plugin })
			if res := r.connect(opts{tls: true, password: r.marker}); !res.ok || len(r.pending()) != 0 {
				t.Fatalf("%s, the marker: %+v\n%s", plugin, res, r.logs)
			}
			if seen, _ := r.srv.read(); strings.Contains(seen, r.marker) {
				t.Fatalf("%s: the marker reached the server", plugin)
			}
			if res := r.connect(opts{tls: true, password: "changeme"}); !res.ok || len(r.bus.Recent(0)) != 0 {
				t.Fatalf("%s, the word in clear: %+v, alarms %v", plugin, res, r.bus.Recent(0))
			}
			r.host.Store("other.test")
			if res := r.connect(opts{tls: true, password: r.marker}); res.ok || !strings.Contains(res.err, "waits for approval") {
				t.Fatalf("%s, toward another host: %+v", plugin, res)
			}
		}
	})
}
