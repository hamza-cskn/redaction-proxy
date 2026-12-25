// Package redis logs an application in the sandbox in to a Redis (or
// Valkey) server. The application sends a marker as its password, in AUTH
// or in HELLO; the proxy puts the real one in its place, which never
// enters the sandbox, and passes everything else through unchanged:
// commands and their replies are not read, so what the server returns
// reaches the sandbox in clear.
//
// Redis has no login that keeps the password from the server's side of
// the wire, and most internal servers have no TLS. So, unlike the
// Postgres login, a password of the store's goes in clear text too,
// toward a host it is bound to or approved for (the user's decision). A
// client that came over TLS (rediss://) is served over TLS whose
// certificate verified, and never in clear.
package redis

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"regexp"
	"slices"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/dblogin"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
	"redactproxy/internal/store"
)

// Config configures the face.
type Config struct {
	Engine *detect.Engine
	Store  *store.Store
	// Dial connects to a destination's real address; the gateway's
	// DialDestination in the proxy.
	Dial          func(ctx context.Context, d gateway.Destination) (net.Conn, error)
	UpstreamRoots *x509.CertPool // nil: the system roots
	Alarms        *alarm.Bus
	Log           *slog.Logger
	Audit         *audit.Log    // records each password put back for its marker
	DialTimeout   time.Duration // to connect to the server, TLS included; default 15s
	// Linger is how long a refused client is still answered, so that it
	// reads the reason before the connection closes; default 5s.
	Linger time.Duration
}

// Face logs connections in. It is safe for concurrent use.
type Face struct {
	cfg       Config
	passwords dblogin.Passwords
}

// New returns the face.
func New(cfg Config) *Face {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.Linger <= 0 {
		cfg.Linger = 5 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Face{cfg: cfg, passwords: dblogin.Passwords{Face: "redis", Engine: cfg.Engine, Store: cfg.Store, Alarms: cfg.Alarms, Log: cfg.Log, Audit: cfg.Audit}}
}

// Serve handles one Redis connection in clear to d, a destination the
// policy allows, and closes it. With refused set, the connection may not
// go on: the client is told why, in its own protocol.
func (f *Face) Serve(c net.Conn, d gateway.Destination, refused string) {
	f.serve(c, d, false, refused)
}

// ServeTLS handles one Redis connection to d whose TLS from the client
// the proxy has ended: c carries what was inside. The server is spoken to
// over TLS, and its certificate verified.
func (f *Face) ServeTLS(c net.Conn, d gateway.Destination) { f.serve(c, d, true, "") }

func (f *Face) serve(c net.Conn, d gateway.Destination, encrypted bool, refused string) {
	defer c.Close()
	s := &session{Conn: c, f: f, host: netutil.NormHost(d.Host), port: d.Port, encrypted: encrypted}
	if refused == "" {
		refused = s.connect(d)
	}
	if refused != "" {
		f.cfg.Log.Warn("redis connection refused", "reason", refused, "host_sha256", netutil.Hashed(d.Host), "port", d.Port)
		s.refuse(refused)
		return
	}
	defer s.up.Close()
	// The session reads as what goes to the server and is written what
	// goes to the client.
	netutil.Join(s, s.up)
}

// connect reaches the server, over TLS if the client came over TLS. It
// returns why not, as the client is told.
func (s *session) connect(d gateway.Destination) string {
	ctx, cancel := context.WithTimeout(context.Background(), s.f.cfg.DialTimeout)
	defer cancel()
	up, err := s.f.cfg.Dial(ctx, d)
	if err != nil {
		return "the proxy could not connect to the server"
	}
	if s.encrypted {
		// The roots and the name egress verifies an HTTPS server with.
		tc := tls.Client(up, &tls.Config{ServerName: d.Host, RootCAs: s.f.cfg.UpstreamRoots})
		if err := tc.HandshakeContext(ctx); err != nil {
			up.Close()
			var cert *tls.CertificateVerificationError
			if errors.As(err, &cert) {
				return "the server's certificate does not verify: a client that comes over TLS is served only over TLS that does. Give the launcher the server's CA (-upstream-ca-file)"
			}
			return "the TLS handshake with the server failed: a client that comes over TLS (rediss://) is never served in clear"
		}
		up = tc
	}
	if !answers(ctx, up) {
		up.Close()
		return "no Redis server answers there (one that speaks only TLS needs rediss://)"
	}
	s.up = up
	return ""
}

// pongRE is what a Redis says to a PING, to one that hasn't logged in too: -NOAUTH ….
var pongRE = regexp.MustCompile(`^(?:\+PONG|-[A-Z]+ [^\r\n]*)\r\n$`)

// answers reports whether a Redis is at the other end of up. A port that is open for one can
// have something else by now, and what the sandbox sends goes on as it is.
func answers(ctx context.Context, up net.Conn) bool {
	stop := context.AfterFunc(ctx, func() { up.SetDeadline(time.Unix(1, 0)) })
	_, err := up.Write([]byte("*1\r\n$4\r\nPING\r\n"))
	var said []byte
	for b := make([]byte, 512); err == nil && len(said) < len(b) && !bytes.HasSuffix(said, []byte("\n")); {
		var n int
		n, err = up.Read(b)
		said = append(said, b[:n]...)
	}
	return stop() && pongRE.Match(said)
}

// session is one connection, as netutil.Join copies it: read, it gives
// what goes to the server (the client's bytes, with the password put in);
// written, it takes what goes to the client (the server's bytes, watched
// for that password).
type session struct {
	net.Conn  // the client
	up        net.Conn
	f         *Face
	host      string
	port      uint16
	encrypted bool // the client came over TLS, and so the server is spoken to

	// Toward the server. Commands are read whole while they set the
	// connection up; from the first one that does not, bytes are copied.
	in  []byte // read from the client, not yet taken
	out []byte // taken, not yet given to the server
	raw bool

	mu      sync.Mutex // guards the writes to the client and what follows
	secrets []secret   // the passwords put in on this connection
	held    []byte     // the server's last bytes, kept back: they begin a password
}

type secret struct {
	value []byte
	id    string
	typ   string
}

// Read gives the next bytes for the server.
func (s *session) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.raw {
			return s.Conn.Read(p)
		}
		if err := s.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// next takes the client's next command, reading until it is whole. A
// setup command goes to the server at once, since a client may wait for
// its reply before it sends another; one that logs in goes with the
// password the client's stands for. Anything else ends the setup: from
// there on nothing is read, and so no marker resolved, a later AUTH's
// included.
func (s *session) next() error {
	args, n, err := command(s.in)
	switch {
	case err != nil || (n > 0 && !isSetup(args[0])):
		s.out, s.in, s.raw = s.in, nil, true
	case n == 0:
		var buf [4096]byte
		m, err := s.Conn.Read(buf[:])
		if s.in = append(s.in, buf[:m]...); m == 0 && err != nil {
			// What is left is no whole command: it is the server's to
			// judge, and the error the next read's to return.
			s.out, s.in, s.raw = s.in, nil, true
		}
	default:
		cmd := s.in[:n]
		if i := passwordArg(args); i >= 0 {
			pw, err := s.f.passwords.Resolve(string(args[i]), s.host, s.port)
			if err != nil {
				s.f.cfg.Log.Warn("redis login refused", "reason", err.Error(), "host_sha256", netutil.Hashed(s.host))
				s.refuse(err.Error())
				return err
			}
			if pw.Secret {
				// A value that is matched nowhere but where it was found
				// (a plain word, a short number) is one only as a whole
				// reply, or as an argument that an error quotes: ordinary
				// replies hold the word (myapp:session). One of detect's
				// list, such as "redis", is everybody's, and hidden
				// nowhere else either.
				if e, ok := s.f.cfg.Store.Lookup(pw.ID); ok && detect.Matched(e) {
					s.watch(pw, pw.Value)
				} else if ok && !detect.CommonWord(pw.Value) {
					s.watch(pw, string(encode([][]byte{[]byte(pw.Value)})[len("*1\r\n"):]), "'"+pw.Value+"'", "`"+pw.Value+"`")
				}
				s.f.cfg.Log.Info("redis login: marker de-redacted", "marker_id", pw.ID, "method", string(bytes.ToLower(args[0])), "tls_verified", s.encrypted,
					"host_sha256", netutil.Hashed(s.host))
				args[i] = []byte(pw.Value)
				cmd = encode(args)
			}
		}
		s.out = bytes.Clone(cmd)
		s.in = s.in[n:]
	}
	return nil
}

// refuse answers the command at the front of what the client sent, and
// each one after it for a short while, with the reason, then lets go of
// the server. None of them reaches the server. More than one is answered
// because clients pipeline, and because one that is refused HELLO tries
// AUTH: closing at once would leave it with a broken connection for an
// error, not the reason. Replies to commands that went to the server
// before may still be on their way: they are not waited for.
func (s *session) refuse(reason string) {
	reply := []byte("-ERR redaction proxy: " + reason + "\r\n")
	s.Conn.SetReadDeadline(time.Now().Add(s.f.cfg.Linger))
	var buf [4096]byte
	for {
		_, n, err := command(s.in)
		if err != nil {
			break
		}
		if n == 0 {
			m, err := s.Conn.Read(buf[:])
			if s.in = append(s.in, buf[:m]...); m == 0 && err != nil {
				break
			}
			continue
		}
		s.in = s.in[n:]
		s.mu.Lock()
		_, err = s.Conn.Write(reply)
		s.mu.Unlock()
		if err != nil {
			break
		}
	}
	if s.up != nil {
		s.up.Close()
	}
}

// watch has the server's replies on this connection watched for a
// password from now on, in these forms: before the password goes to the server.
func (s *session) watch(pw dblogin.Password, forms ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.secrets, func(k secret) bool { return k.id == pw.ID }) {
		return
	}
	for _, f := range forms {
		s.secrets = append(s.secrets, secret{[]byte(f), pw.ID, string(pw.Type)})
	}
}

var errCameBack = errors.New("redis: a password the proxy put in came back from the server")

// Write passes the server's bytes to the client. Once a password was put
// in on this connection, they must not hold it: the server gives it back
// in clear to who asks (CONFIG GET requirepass), and an old one quotes it
// in an error. If it appears, the connection is closed before a byte of
// it reaches the sandbox. Only bytes that may begin the password are
// kept back for the next write, so a reply is not delayed: it ends in a
// line break, which begins no form of a password.
func (s *session) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.secrets) == 0 {
		return s.Conn.Write(p)
	}
	data := p
	if len(s.held) > 0 {
		data = append(s.held, p...)
	}
	keep := 0
	for _, k := range s.secrets {
		if bytes.Contains(data, k.value) {
			s.f.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Alarm, Face: "redis", Kind: "a password the proxy put in came back in the server's reply",
				MarkerID: k.id, Type: k.typ, Dest: s.host, Detail: "connection closed"})
			s.held = nil
			s.Conn.Close()
			s.up.Close()
			return 0, errCameBack
		}
		for n := min(len(k.value)-1, len(data)); n > keep; n-- {
			if bytes.HasSuffix(data, k.value[:n]) {
				keep = n
			}
		}
	}
	send := data[:len(data)-keep]
	s.held = bytes.Clone(data[len(send):])
	if len(send) > 0 {
		if _, err := s.Conn.Write(send); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// CloseWrite ends the client's side once the server is done: what was
// kept back is less than a password, and goes out first.
func (s *session) CloseWrite() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.held) > 0 {
		s.Conn.Write(s.held)
		s.held = nil
	}
	netutil.CloseWrite(s.Conn)
	return nil
}
