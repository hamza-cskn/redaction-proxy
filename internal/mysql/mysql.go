// Package mysql logs an application in the sandbox in to a MySQL or
// MariaDB server. The application's password is a marker; the proxy does
// the login with the real one, which never enters the sandbox, and then
// passes every byte through unchanged: queries and their results are not
// read, so the rows the server returns reach the sandbox in clear.
//
// A MySQL client never sends its password: the server speaks first, with a
// nonce, and the client answers with a scramble of the password and the
// nonce. So the proxy passes the server's nonce on, and tells from the
// client's answer which password the client has: the store's entry whose
// marker, scrambled the same way, gives that answer. Only then does it
// answer the server, with the scramble of the real value, toward a host
// the value is bound to. An answer that is no marker's is the sandbox's
// own password, and goes on as it is.
package mysql

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/ca"
	"redactproxy/internal/dblogin"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Config configures the face.
type Config struct {
	CA            *ca.CA
	Engine        *detect.Engine
	Store         *store.Store
	UpstreamRoots *x509.CertPool // nil: the system roots
	Alarms        *alarm.Bus
	Log           *slog.Logger
	Audit         *audit.Log    // records each password put back for its marker
	LoginTimeout  time.Duration // for everything before the login is done; default 30s
}

// Face logs connections in. It is safe for concurrent use.
type Face struct {
	cfg       Config
	passwords dblogin.Passwords
}

// New returns the face.
func New(cfg Config) *Face {
	if cfg.LoginTimeout <= 0 {
		cfg.LoginTimeout = 30 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Face{cfg: cfg, passwords: dblogin.Passwords{Face: "mysql", Engine: cfg.Engine, Store: cfg.Store, Alarms: cfg.Alarms, Log: cfg.Log, Audit: cfg.Audit}}
}

// clearTextAllowed reports whether a password of the store's may go to
// the server in clear text. A caching_sha2_password server asks for that
// when it has not cached the password, which is after every restart. It
// goes inside TLS only, and never under the server's RSA key, which
// nothing vouches for without TLS. The certificate need not verify: a
// MySQL 8 server makes itself a self-signed one by default, so asking for
// more would refuse the default server (the user's decision). To ask for
// more, return encrypted && verified.
func clearTextAllowed(encrypted, verified bool) bool { return encrypted }

// refusal is why a login is refused, as the client is told: an error
// code, an SQLSTATE and a fixed phrase that names a rule, never a value.
type refusal struct {
	code  uint16
	state string
	msg   string
}

func (r refusal) Error() string { return r.msg }

// denied refuses a login (ER_ACCESS_DENIED_ERROR), malformed a handshake
// that is not one (ER_HANDSHAKE_ERROR), unsupported a method the proxy
// does not do (ER_NOT_SUPPORTED_AUTH_MODE).
func denied(msg string) error    { return refusal{1045, "28000", msg} }
func malformed(msg string) error { return refusal{1043, "08S01", msg} }
func unsupported(plugin string) error {
	return refusal{1251, "08004", "the login asks for the authentication method " + printable(plugin) +
		", which the proxy does not do for a password it holds: it does mysql_native_password and caching_sha2_password"}
}

// printable is a plugin's name as an error may quote it.
func printable(s string) string {
	b := []byte(s[:min(len(s), 64)])
	for i, c := range b {
		if c < '!' || c > '~' {
			b[i] = '?'
		}
	}
	return `"` + string(b) + `"`
}

// errForwarded: the server refused, and the client has its answer.
var errForwarded = errors.New("mysql: the server's error went to the client")

// Serve handles one connection to d on which the server greeted as a
// MySQL server: c is the client, which has sent nothing, up the server,
// its greeting still to read. It closes both. With refused set, the
// connection may not go on, and there is no up: the client is told why,
// in its own protocol.
func (f *Face) Serve(c, up net.Conn, d gateway.Destination, refused string) {
	defer c.Close()
	deadline := time.Now().Add(f.cfg.LoginTimeout)
	c.SetDeadline(deadline)
	if refused != "" {
		// What a server says to a host it does not let connect
		// (ER_HOST_NOT_PRIVILEGED), in place of its greeting.
		c.Write(errorPacket(0, 1130, "", refused))
		return
	}
	defer up.Close()
	up.SetDeadline(deadline)
	l := &login{f: f, client: c, up: up, d: d, host: netutil.NormHost(d.Host)}
	if err := l.run(); err != nil {
		var r refusal
		switch {
		case errors.As(err, &r):
			f.cfg.Log.Warn("mysql connection refused", "reason", r.msg, "host_sha256", netutil.Hashed(d.Host), "port", d.Port)
			if l.greeted {
				l.toClient(errorPacket(l.cseq+1, r.code, r.state, r.msg))
			} else {
				l.toClient(errorPacket(0, r.code, "", r.msg))
			}
		case err != errForwarded:
			// A network error's text may name an address: not logged.
			f.cfg.Log.Warn("mysql connection ended before the login was done", "host_sha256", netutil.Hashed(d.Host), "port", d.Port)
		}
		return
	}
	c.SetDeadline(time.Time{})
	up.SetDeadline(time.Time{})
	// Nothing was read ahead of a packet's last byte on either side, so
	// no byte is lost.
	netutil.Join(l.client, l.up)
}

// login is one login: the server's side of it toward the client, the
// client's toward the server.
type login struct {
	f          *Face
	client, up net.Conn
	d          gateway.Destination
	host       string
	greeted    bool // the client has the server's greeting
	cseq       byte // the sequence number of the client side's last packet
	clientTLS  bool // client is TLS
	encrypted  bool // up is TLS
	verified   bool // and the server's certificate verified
}

func (l *login) toClient(b []byte) error { _, err := l.client.Write(b); return err }
func (l *login) toServer(b []byte) error { _, err := l.up.Write(b); return err }

// run passes the server's greeting on, decides from the client's answer
// whose password it is, and logs in. When it returns nil, the bytes of
// both sides are to be copied from where they stand.
func (l *login) run() error {
	seq, g, err := readPacket(l.up, maxGreeting)
	if err != nil {
		return err
	}
	gr, ok := parseGreeting(g)
	if !ok || seq != 0 {
		return malformed("the server's greeting is not one the proxy logs in after: it speaks protocol 4.1 with pluggable authentication (MySQL and MariaDB 5.5 and later)")
	}
	// The greeting goes on with the server's own nonce, so the scramble of
	// a password the sandbox has itself stays valid as it is. So do the
	// capabilities, TLS among them: both sides of the proxy then speak the
	// same protocol once the login is done, when bytes are only copied.
	// Left out is what this login cannot carry: further factors.
	const dropped = capMultiFactor
	gr.putCaps(g, gr.caps&^dropped)
	if err := l.toClient(packet(0, g)); err != nil {
		return err
	}
	l.greeted = true

	p, err := l.fromClient(1)
	if err != nil {
		return err
	}
	// A client that wants TLS says so in a packet of capabilities alone,
	// and begins the handshake. The packet was read to its last byte and
	// no further: what the client sent after it in clear is the
	// handshake's to refuse, not a packet read later as if it came
	// encrypted.
	var tlsRequest []byte
	if len(p) >= 4 && caps(p)&capSSL != 0 {
		if len(p) != responseHead || gr.caps&capSSL == 0 {
			return malformed("the client asks for TLS in a packet that is no request for it, or of a server that has none")
		}
		tlsRequest = p
		tc := tls.Server(l.client, l.serverTLS())
		if err := tc.Handshake(); err != nil {
			return err
		}
		l.client, l.clientTLS = tc, true
		if p, err = l.fromClient(2); err != nil {
			return err
		}
	}
	r, ok := parseResponse(p)
	if !ok {
		return malformed("the client's answer to the greeting is malformed, or older than protocol 4.1")
	}

	pw, err := l.judge(r.plugin, gr.nonce, r.auth)
	if err != nil {
		return err
	}
	if !pw.Secret {
		// The sandbox's own password: the client's packets go on as they
		// are, over TLS if the client's came over TLS, so that what the
		// two say to each other next (a password in clear inside TLS, or
		// under the server's RSA key outside) means the same on both
		// sides. The rest of the login is theirs.
		if tlsRequest != nil {
			putCaps(tlsRequest, caps(tlsRequest)&^dropped)
			if err := l.upstreamTLS(tlsRequest); err != nil {
				return err
			}
		}
		putCaps(p, r.caps&^dropped)
		return l.toServer(packet(l.cseq, p))
	}

	// A marker: the proxy is the client from here on. It speaks TLS if
	// the server has it, whatever the client did.
	stated, useq := r.caps&^(dropped|capSSL), byte(1)
	if gr.caps&capSSL != 0 {
		stated |= capSSL
		head := bytes.Clone(p[:responseHead])
		putCaps(head, stated)
		if err := l.upstreamTLS(head); err != nil {
			return err
		}
		useq = 2
	}
	putCaps(p, stated)
	// The client's answer was the marker's scramble for this plugin: the
	// real value's has its length, and takes its place.
	if err := l.answer(pw, r.plugin, gr.nonce, func(s []byte) error {
		copy(r.auth, s)
		return l.toServer(packet(useq, p))
	}); err != nil {
		return err
	}
	return l.authenticate(pw, r.plugin, useq)
}

// fromClient reads the client's next packet, which is to have the
// sequence number want.
func (l *login) fromClient(want byte) ([]byte, error) {
	seq, p, err := readPacket(l.client, maxResponse)
	l.cseq = seq
	if errors.Is(err, errFrame) {
		return nil, malformed("the client's answer to the greeting is too long")
	} else if err != nil {
		return nil, err
	}
	if seq != want {
		return nil, malformed("the client's packets are out of order")
	}
	return p, nil
}

// caps reads the capabilities at the front of a client's answer, putCaps
// writes them.
func caps(p []byte) uint32          { return binary.LittleEndian.Uint32(p) }
func putCaps(p []byte, caps uint32) { binary.LittleEndian.PutUint32(p, caps) }

// judge decides whose password the client's answer to nonce is. Secret is
// set for a marker that may resolve toward this host; the zero Password is
// the sandbox's own; an error is a refusal.
func (l *login) judge(plugin string, nonce, answer []byte) (dblogin.Password, error) {
	var sent string
	switch {
	case plugin == nativePassword, plugin == cachingSHA2:
		// A scramble: the text it is of, if the store knows it.
		if sent = l.f.find(plugin, nonce, answer); sent == "" {
			return dblogin.Password{}, nil
		}
	case plugin == clearPassword, plugin == sha256Password && l.clientTLS:
		// These send the password itself. A marker would resolve only if
		// the proxy sent the real value the same way, which it does not.
		sent = string(bytes.TrimSuffix(answer, []byte{0}))
		if len(standin.FindAll(l.f.cfg.Store, sent)) > 0 {
			return dblogin.Password{}, unsupported(plugin)
		}
	default:
		// Nothing the proxy can read: it goes on as it is, and logs in
		// only if it is the server's password.
		return dblogin.Password{}, nil
	}
	pw, err := l.f.passwords.Resolve(sent, l.host, l.d.Port)
	var r dblogin.Refusal
	if errors.As(err, &r) {
		return pw, denied(string(r))
	}
	if !pw.Secret {
		pw = dblogin.Password{}
	}
	return pw, err
}

// find returns the text the client's answer is the scramble of, if it is
// a marker of the store's or a stand-in of one, or else a value of the
// store's: the sandbox must not have that one. What to do with either is
// for the rule the database logins share to say. Every entry is tried,
// which is three hashes each, and compared in constant time.
func (f *Face) find(plugin string, nonce, answer []byte) string {
	if len(nonce) != nonceLen || len(answer) != len(scramble(plugin, "", nonce)) {
		return ""
	}
	var mark, value string
	is := func(s string) bool { return subtle.ConstantTimeCompare(scramble(plugin, s, nonce), answer) == 1 }
	for _, e := range f.cfg.Store.Entries() {
		if m := e.Marker(); is(m) {
			mark = m
		}
		if a, ok := f.cfg.Store.Alias(e.ID); ok && is(a) {
			mark = a
		}
		if is(e.Value) {
			value = e.Value
		}
	}
	if mark != "" {
		return mark
	}
	return value
}

// serverTLS is the proxy as the server the client asked for: a leaf of
// its CA for the name the client resolved, as for HTTPS, and no other.
func (l *login) serverTLS() *tls.Config {
	want := l.d.Asked
	if want == "" {
		want = l.d.Host
	}
	want = netutil.NormHost(want)
	return &tls.Config{
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName != "" && netutil.NormHost(h.ServerName) != want {
				return nil, errors.New("mysql: server name differs from the name the client resolved")
			}
			return l.f.cfg.CA.Leaf(want)
		},
	}
}

// upstreamTLS asks the server for TLS with request, the head of a
// client's answer, and does the handshake. It records whether the
// server's certificate verified, against the roots and for the name
// egress verifies with: a server whose certificate does not is still
// spoken to in TLS.
func (l *login) upstreamTLS(request []byte) error {
	if err := l.toServer(packet(1, request)); err != nil {
		return err
	}
	// The server says nothing to the request: the handshake is next, and
	// bytes someone in the middle sends in clear fail it.
	tc := tls.Client(l.up, &tls.Config{
		ServerName: l.d.Host,
		// Verified below, so that a certificate that fails is known as
		// one, and the connection still encrypted.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			opts := x509.VerifyOptions{Roots: l.f.cfg.UpstreamRoots, DNSName: l.d.Host, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			l.verified = err == nil
			return nil
		},
	})
	if err := tc.Handshake(); err != nil {
		return malformed("the TLS handshake with the server failed")
	}
	l.up, l.encrypted = tc, true
	return nil
}

// answer sends the server the scramble of a password of the store's, and
// records that it did: the marker's ID and the method, never a value.
func (l *login) answer(pw dblogin.Password, plugin string, nonce []byte, send func([]byte) error) error {
	l.log(pw, plugin)
	return send(scramble(plugin, pw.Value, nonce))
}

func (l *login) log(pw dblogin.Password, method string) {
	l.f.cfg.Log.Info("mysql login: marker de-redacted", "marker_id", pw.ID, "method", method, "tls_verified", l.verified, "host_sha256", netutil.Hashed(l.host))
}

// authenticate is the rest of a marker's login, after the first answer
// went to the server in packet useq: the proxy answers the server, and
// the client waits. The client is told the end only: the server's OK or
// its error.
//
// A server gets no more than one login takes: the first answer; at most
// one request to answer another plugin, right after it, and only one of
// the two the proxy does; and for caching_sha2_password, once, the word
// that the password was cached or the request for the password itself.
// Anything else ends the login. So a server that the marker is bound to,
// or someone in its place, gets at most two scrambles, each of which lets
// it try guesses at the password offline and no more, and the password
// itself only where clearTextAllowed says.
func (l *login) authenticate(pw dblogin.Password, first string, useq byte) error {
	plugin := first
	switched, more := false, false
	for {
		seq, m, err := readPacket(l.up, maxServer)
		if errors.Is(err, errFrame) {
			return malformed("the server's packet is too long")
		} else if err != nil {
			return err
		}
		if seq != useq+1 || len(m) == 0 {
			return malformed("the server's packets are out of order")
		}
		useq = seq
		switch {
		case m[0] == okPacket:
			// A caching_sha2_password client waits to be told how its
			// scramble did before it takes the OK.
			if first == cachingSHA2 {
				l.cseq++
				if err := l.toClient(packet(l.cseq, []byte{moreData, fastAuthDone})); err != nil {
					return err
				}
			}
			return l.toClient(packet(l.cseq+1, m))
		case m[0] == errPacket:
			if err := l.toClient(packet(l.cseq+1, m)); err != nil {
				return err
			}
			return errForwarded
		case m[0] == authSwitch && !switched && !more:
			switched = true
			if len(m) == 1 {
				return unsupported("mysql_old_password")
			}
			var nonce []byte
			if plugin, nonce = switchRequest(m); plugin != nativePassword && plugin != cachingSHA2 {
				return unsupported(plugin)
			}
			if len(nonce) != nonceLen {
				return malformed("the server's request to change the authentication method is malformed")
			}
			useq++
			if err := l.answer(pw, plugin, nonce, func(s []byte) error { return l.toServer(packet(useq, s)) }); err != nil {
				return err
			}
		case m[0] == moreData && plugin == cachingSHA2 && !more && len(m) == 2 && m[1] == fastAuthDone:
			more = true
		case m[0] == moreData && plugin == cachingSHA2 && !more && len(m) == 2 && m[1] == fullAuth:
			more = true
			if !clearTextAllowed(l.encrypted, l.verified) {
				return denied("the server asks for the password itself (caching_sha2_password has not cached it, as after a restart): the proxy sends it only inside TLS, which this server does not have, and never under the server's RSA key. Give the server TLS, or log in once from outside the sandbox so that the server caches the password")
			}
			l.log(pw, cachingSHA2+", the password in clear inside TLS")
			useq++
			if err := l.toServer(packet(useq, []byte(pw.Value), []byte{0})); err != nil {
				return err
			}
		default:
			return malformed("the server asks for more than a login takes: a second change of the authentication method, or more data than the method has")
		}
	}
}
