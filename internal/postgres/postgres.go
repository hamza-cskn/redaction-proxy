// Package postgres logs an application in the sandbox in to a PostgreSQL
// server. The application sends a marker as its password; the proxy does
// the login with the real one, which never enters the sandbox, and then
// passes every byte through unchanged: queries and their results are not
// read, so the rows the server returns reach the sandbox in clear.
//
// The proxy stands between the two: toward the sandbox it is the server
// (TLS with a leaf of its own CA, a request for the password in clear),
// toward the server it is the client (TLS where the server has it,
// SCRAM-SHA-256). A password of the store's is never sent where someone
// in the middle could read it: in clear or as an MD5 hash it goes only
// over TLS whose certificate verified.
package postgres

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/ca"
	"redactproxy/internal/database"
	"redactproxy/internal/dblogin"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
	"redactproxy/internal/store"
)

// Config configures the face.
type Config struct {
	CA     *ca.CA
	Engine *detect.Engine
	Store  *store.Store
	// Dial connects to a destination's real address; the gateway's
	// DialDestination in the proxy.
	Dial          func(ctx context.Context, d gateway.Destination) (net.Conn, error)
	UpstreamRoots *x509.CertPool // nil: the system roots
	Alarms        *alarm.Bus
	Log           *slog.Logger
	Audit         *audit.Log    // records each password put back for its marker
	LoginTimeout  time.Duration // for everything before the login is done; default 30s
}

// Face logs connections in. It is safe for concurrent use.
type Face struct{ cfg Config }

// New returns the face.
func New(cfg Config) *Face {
	if cfg.LoginTimeout <= 0 {
		cfg.LoginTimeout = 30 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Face{cfg: cfg}
}

// refusal is why a login is refused, as the client is told: an SQLSTATE
// code and a fixed phrase that names a rule, never a value.
type refusal struct{ code, msg string }

func (r refusal) Error() string { return r.msg }

// errForwarded: the server refused, and the client has its answer.
var errForwarded = errors.New("postgres: the server's error went to the client")

// resolve decides what the password a client sent stands for: the rule
// the database logins share, refused under Postgres' code for a login that
// is not let in.
func (f *Face) resolve(sent, host string, port uint16) (dblogin.Password, error) {
	pw, err := dblogin.Passwords{Face: "postgres", Engine: f.cfg.Engine, Store: f.cfg.Store, Alarms: f.cfg.Alarms, Log: f.cfg.Log, Audit: f.cfg.Audit}.Resolve(sent, host, port)
	var r dblogin.Refusal
	if errors.As(err, &r) {
		return pw, refusal{"28000", string(r)}
	}
	return pw, err
}

// Serve handles one Postgres connection to d, a destination the policy
// allows, and closes it. With refused set, the connection may not go on:
// the client is told why, in its own protocol.
func (f *Face) Serve(c net.Conn, d gateway.Destination, refused string) {
	defer c.Close()
	deadline := time.Now().Add(f.cfg.LoginTimeout)
	c.SetDeadline(deadline)
	client, code, pkt, err := f.accept(c, d)
	if err == nil && refused != "" {
		err = refusal{"28000", refused}
	}
	var up, rawUp net.Conn
	verified := false
	if err == nil {
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		rawUp, err = f.cfg.Dial(ctx, d)
		cancel()
		if err != nil {
			err = refusal{"08006", "the proxy could not connect to the server"}
		} else {
			defer rawUp.Close()
			rawUp.SetDeadline(deadline)
			up, verified, err = f.upstreamTLS(rawUp, d.Host)
		}
	}
	if err == nil && code == cancelRequest {
		// A cancel request is a connection of its own: the server acts on
		// it and closes, with no answer.
		if _, err = up.Write(pkt); err == nil {
			io.Copy(io.Discard, up)
		}
		return
	}
	if err == nil {
		// To the user's own computer no network lies between: nobody else reads the
		// password there, or answers in the server's place.
		err = (&login{f: f, client: client, up: up, host: netutil.NormHost(d.Host), port: d.Port, verified: verified || d.Database.Host == database.Local}).run(pkt)
	}
	if err != nil {
		var r refusal
		switch {
		case errors.As(err, &r):
			f.cfg.Log.Warn("postgres connection refused", "reason", r.msg, "host_sha256", netutil.Hashed(d.Host), "port", d.Port)
			if code != cancelRequest {
				client.Write(errorResponse(r.code, r.msg))
			}
		case err != errForwarded:
			// A network error's text may name an address: not logged.
			f.cfg.Log.Warn("postgres connection ended before the login was done", "host_sha256", netutil.Hashed(d.Host), "port", d.Port)
		}
		return
	}
	c.SetDeadline(time.Time{})
	rawUp.SetDeadline(time.Time{})
	// Nothing was read ahead of the login's last message on either side,
	// so no byte is lost.
	netutil.Join(client, up)
}

// accept reads the client's packets up to its startup packet or cancel
// request, which it returns with its code. A request for TLS is granted,
// with a leaf of the proxy's CA; one for GSSAPI encryption is not. The
// connection it returns is the one to go on with.
func (f *Face) accept(c net.Conn, d gateway.Destination) (net.Conn, uint32, []byte, error) {
	encrypted := false
	for range 3 { // at most: GSSAPI encryption refused, TLS, the startup packet
		code, pkt, err := readStartup(c)
		switch {
		case errors.Is(err, errFrame):
			return c, 0, nil, refusal{"08P01", "the client's first packet is too long"}
		case err != nil:
			return c, 0, nil, err
		case code == gssEncRequest && len(pkt) == 8 && !encrypted:
			if _, err := c.Write([]byte{'N'}); err != nil {
				return c, 0, nil, err
			}
		case code == sslRequest && len(pkt) == 8 && !encrypted:
			if _, err := c.Write([]byte{'S'}); err != nil {
				return c, 0, nil, err
			}
			// The packet was read to its last byte and no further: whatever
			// the client sent after it in clear is the handshake's to
			// refuse, not a message read later as if it came encrypted
			// (the buffer-stuffing of CVE-2021-23214).
			tc := tls.Server(c, f.serverTLS(d))
			if err := tc.Handshake(); err != nil {
				return c, 0, nil, err
			}
			c, encrypted = tc, true
		case code == cancelRequest && len(pkt) >= 16 && len(pkt) <= 12+256:
			return c, code, pkt, nil
		case code>>16 == 3:
			return c, code, pkt, nil
		default:
			return c, 0, nil, refusal{"0A000", "the proxy speaks protocol version 3 only, and encrypts with TLS only"}
		}
	}
	return c, 0, nil, refusal{"08P01", "the client asks for encryption again and again"}
}

// serverTLS is the proxy as the server the client asked for: a leaf of
// its CA for the name the client resolved, as for HTTPS, and no other.
func (f *Face) serverTLS(d gateway.Destination) *tls.Config {
	want := d.Asked
	if want == "" {
		want = d.Host
	}
	want = netutil.NormHost(want)
	return &tls.Config{
		NextProtos: []string{"postgresql"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName != "" && netutil.NormHost(h.ServerName) != want {
				return nil, errors.New("postgres: server name differs from the name the client resolved")
			}
			return f.cfg.CA.Leaf(want)
		},
	}
}

// upstreamTLS offers the server TLS and uses it if the server does. It
// reports whether the server's certificate verified, against the roots
// and for the name egress verifies with: a server whose certificate does
// not is still spoken to in TLS, but is not sent a password that someone
// in the middle could use.
func (f *Face) upstreamTLS(raw net.Conn, host string) (net.Conn, bool, error) {
	if _, err := raw.Write(binary.BigEndian.AppendUint32(be32(8), sslRequest)); err != nil {
		return nil, false, err
	}
	// One byte and no more: bytes a man in the middle sends after it in
	// clear reach the handshake, which fails on them, and are never read
	// as the server's (CVE-2021-23222).
	var answer [1]byte
	if _, err := io.ReadFull(raw, answer[:]); err != nil {
		return nil, false, err
	}
	switch answer[0] {
	case 'N':
		return raw, false, nil
	case 'S':
	default:
		return nil, false, refusal{"08P01", "the server answered the request for TLS with neither yes nor no"}
	}
	verified := false
	tc := tls.Client(raw, &tls.Config{
		ServerName: host,
		NextProtos: []string{"postgresql"},
		// Verified below, so that a certificate that fails is known as
		// one, and the connection still encrypted.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			opts := x509.VerifyOptions{Roots: f.cfg.UpstreamRoots, DNSName: host, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			verified = err == nil
			return nil
		},
	})
	if err := tc.Handshake(); err != nil {
		return nil, false, refusal{"08006", "the TLS handshake with the server failed"}
	}
	return tc, verified, nil
}

// login is one login: the server's side of it toward the client, the
// client's toward the server.
type login struct {
	f          *Face
	client, up net.Conn
	host       string
	port       uint16
	verified   bool // up is TLS and the server's certificate verified, or it is this computer's
	user       string
	answered   bool // the server was given the password's proof once
}

// run sends the client's startup packet on unchanged and answers what the
// server asks, until the server lets the client in. The server speaks
// first: the client is asked for its password only if the server wants
// one.
func (l *login) run(startup []byte) error {
	var ok bool
	if l.user, ok = startupUser(startup); !ok {
		return refusal{"08P01", "the startup packet is malformed or names no user"}
	}
	if _, err := l.up.Write(startup); err != nil {
		return err
	}
	for {
		code, body, err := l.auth()
		if err != nil {
			return err
		}
		if code == authOk {
			_, err := l.client.Write(message('R', be32(authOk)))
			return err
		}
		if l.answered {
			return refusal{"08P01", "the server asks for the password a second time"}
		}
		l.answered = true
		switch code {
		case authCleartext, authMD5:
			if code == authMD5 && len(body) != 4 {
				return refusal{"08P01", "the server's authentication request is malformed"}
			}
			pw, err := l.password()
			if err != nil {
				return err
			}
			if pw.Secret && !l.verified {
				return refusal{"28000", "the server asks for the password in clear or as an MD5 hash: the proxy sends it so only over TLS with a certificate that verifies. Use scram-sha-256 on the server, or give the launcher the server's CA"}
			}
			answer := pw.Value
			if code == authMD5 {
				inner := md5.Sum([]byte(pw.Value + l.user))
				outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), body...))
				answer = "md5" + hex.EncodeToString(outer[:])
			}
			l.log(pw, map[uint32]string{authCleartext: "cleartext", authMD5: "md5"}[code])
			if _, err := l.up.Write(message('p', []byte(answer), []byte{0})); err != nil {
				return err
			}
		case authSASL:
			mechs := strings.Split(strings.TrimRight(string(body), "\x00"), "\x00")
			if !slices.Contains(mechs, "SCRAM-SHA-256") {
				return refusal{"0A000", "the server offers no SASL mechanism the proxy does (it does SCRAM-SHA-256, not OAuth)"}
			}
			if err := l.scram(); err != nil {
				return err
			}
		default:
			return refusal{"0A000", "the server asks for an authentication method the proxy does not do (GSSAPI, SSPI, Kerberos): it does scram-sha-256, and password and md5 over verified TLS"}
		}
	}
}

// auth reads the server's next authentication request and returns its
// code and what follows it. The server's notices and its answer to the
// client's protocol version go on to the client; so does its error, which
// ends the login.
func (l *login) auth() (uint32, []byte, error) {
	for {
		typ, body, err := readMessage(l.up, maxServer)
		switch {
		case errors.Is(err, errFrame):
			return 0, nil, refusal{"08P01", "the server's message is too long"}
		case err != nil:
			return 0, nil, err
		case typ == 'R' && len(body) >= 4:
			return binary.BigEndian.Uint32(body), body[4:], nil
		case typ == 'E', typ == 'N', typ == 'v': // ErrorResponse, NoticeResponse, NegotiateProtocolVersion
			if _, err := l.client.Write(message(typ, body)); err != nil {
				return 0, nil, err
			}
			if typ == 'E' {
				return 0, nil, errForwarded
			}
		default:
			return 0, nil, refusal{"08P01", "the server sent something else than an authentication request"}
		}
	}
}

// password asks the client for its password, in clear, and resolves it.
func (l *login) password() (dblogin.Password, error) {
	if _, err := l.client.Write(message('R', be32(authCleartext))); err != nil {
		return dblogin.Password{}, err
	}
	typ, body, err := readMessage(l.client, maxPassword)
	switch {
	case errors.Is(err, errFrame):
		return dblogin.Password{}, refusal{"08P01", "the password message is too long"}
	case err != nil:
		return dblogin.Password{}, err
	case typ != 'p' || len(body) == 0 || strings.IndexByte(string(body), 0) != len(body)-1:
		return dblogin.Password{}, refusal{"08P01", "the client sent something else than a password"}
	}
	return l.f.resolve(string(body[:len(body)-1]), l.host, l.port)
}

// scram logs in with SCRAM-SHA-256, and takes the server for the one that
// holds the password only once its signature is checked.
func (l *login) scram() error {
	pw, err := l.password()
	if err != nil {
		return err
	}
	s, err := newScram()
	if err != nil {
		return err
	}
	first := s.first()
	if _, err := l.up.Write(message('p', []byte("SCRAM-SHA-256\x00"), be32(len(first)), []byte(first))); err != nil {
		return err
	}
	expect := func(want uint32) ([]byte, error) {
		code, body, err := l.auth()
		if err == nil && code != want {
			err = refusal{"08P01", "the server left the SCRAM exchange"}
		}
		return body, err
	}
	serverFirst, err := expect(authSASLContinue)
	if err != nil {
		return err
	}
	final, err := s.final(string(serverFirst), pw.Value, !pw.Secret || l.verified)
	if err != nil {
		return scramRefusal(err)
	}
	l.log(pw, "scram-sha-256")
	if _, err := l.up.Write(message('p', []byte(final))); err != nil {
		return err
	}
	serverFinal, err := expect(authSASLFinal)
	if err != nil {
		return err
	}
	return scramRefusal(s.verify(string(serverFinal)))
}

// scramRefusal tells the client which rule of the exchange the server broke.
func scramRefusal(err error) error {
	for _, e := range []error{errScramMessage, errScramNonce, errScramIterations, errScramWeak, errScramSignature} {
		if err == e {
			return refusal{"28000", e.Error()}
		}
	}
	return err
}

// log records a login's decision: the marker's ID and the method, never a
// value.
func (l *login) log(pw dblogin.Password, method string) {
	if pw.Secret {
		l.f.cfg.Log.Info("postgres login: marker de-redacted", "marker_id", pw.ID, "method", method, "tls_verified", l.verified, "host_sha256", netutil.Hashed(l.host))
	}
}
