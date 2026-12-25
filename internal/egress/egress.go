// Package egress inspects HTTP and TLS connections the gateway allowed
// (design §3.3): it terminates TLS with the proxy's CA, checks every request
// before it leaves, and redacts every response before it reaches the
// sandbox (R5).
package egress

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
	"redactproxy/internal/store"
	"redactproxy/internal/unpack"
)

// Config configures the inspector.
type Config struct {
	Policy *gateway.Policy
	CA     *ca.CA
	Engine *detect.Engine
	Store  *store.Store
	// Dial connects to a destination's real address; the gateway's
	// DialDestination in the proxy.
	Dial func(ctx context.Context, d gateway.Destination) (net.Conn, error)
	// DialVerified is Dial for a connection that dialTLS verifies: the
	// gateway's DialVerified. Nil: Dial.
	DialVerified func(ctx context.Context, d gateway.Destination) (net.Conn, error)
	// DialPublic connects to a host that a registry sends a request on to
	// (sendon.go); the gateway's DialPublic. Nil: every redirect goes to the
	// client.
	DialPublic func(ctx context.Context, d gateway.Destination) (net.Conn, error)
	// Public reports whether d is a host of the public internet, by the addresses
	// that its name has. Nil: none is known to be.
	Public func(ctx context.Context, d gateway.Destination) bool
	// HeldBack tells the console that a file from d, which can't be redacted, was
	// held back. Nil: only the log and the client are told.
	HeldBack func(d gateway.Destination)
	// NotADownload tells the console that a request to d, a host of GitHub's
	// that is open for downloads without a login only, was none (github.go);
	// the gateway's in the proxy.
	NotADownload func(d gateway.Destination)
	// Unreached tells the console that d was not reached, and returns why
	// in plain words, "" if it can't tell; the gateway's in the proxy.
	Unreached     func(d gateway.Destination, err error) string
	UpstreamRoots *x509.CertPool // nil: the system roots
	BodyLimit     int64          // largest request body accepted; default 64 MiB
	BufferLimit   int            // text responses up to this size are redacted whole; default 8 MiB
	ArchiveLimit  int64          // archives up to this size are decompressed and scanned; default 64 MiB
	InflateLimit  int64          // bytes one archive may decompress to; default 1 GiB
	// Unpack decodes git packs and archives; in the proxy, in a separate
	// process (D-48). Nil decodes in this process.
	Unpack func(ctx context.Context, kind string, input []byte, fn func(unpack.Chunk) error) error
	Log    *slog.Logger
	// Strict: the sandbox holds markers only (brief §4). Markers resolve
	// only where their value is bound (destination and field); any known
	// value in clear in a request raises an alarm; header names are
	// scanned; binary and archive responses from hosts the policy doesn't
	// let go uninspected are refused, as they can't be redacted.
	Strict bool
	Alarms *alarm.Bus
	// Audit records each marker put back for its value.
	Audit *audit.Log
	// KubeAPI reports whether a host is a Kubernetes API server, whose
	// watches go on event by event; nil names none, so every watch is read
	// whole like any response.
	KubeAPI func(host string) bool
	// Redis handles a connection to a host the policy lets go uninspected
	// whose TLS, ended here, held a Redis client's command and no HTTP
	// (rediss://). It owns the connection and must close it. Nil: what is
	// inside TLS is read as HTTP, whatever it is.
	Redis func(c net.Conn, d gateway.Destination)
}

// Egress inspects connections. It is safe for concurrent use.
type Egress struct {
	cfg     Config
	answers sync.Map        // host → the *detect.Engine for what it answers (handler.engine)
	hops    *http.Transport // to where registries send on; nil: nowhere
	sentOn  sync.Map        // what saySentOn has said
	github  sync.Map        // what sayDownload has said
}

// New returns an inspector.
func New(cfg Config) *Egress {
	if cfg.BodyLimit <= 0 {
		cfg.BodyLimit = 64 << 20
	}
	if cfg.BufferLimit <= 0 {
		cfg.BufferLimit = 8 << 20
	}
	if cfg.ArchiveLimit <= 0 {
		cfg.ArchiveLimit = 64 << 20
	}
	if cfg.InflateLimit <= 0 {
		cfg.InflateLimit = 1 << 30
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.DialVerified == nil {
		cfg.DialVerified = cfg.Dial
	}
	e := &Egress{cfg: cfg}
	if cfg.DialPublic != nil {
		e.hops = e.hopTransport()
	}
	return e
}

func (e *Egress) unpack(ctx context.Context, kind string, input []byte, fn func(unpack.Chunk) error) error {
	if e.cfg.Unpack != nil {
		return e.cfg.Unpack(ctx, kind, input, fn)
	}
	return unpack.Each(kind, input, unpack.Limits{Inflate: e.cfg.InflateLimit}, fn)
}

func (e *Egress) rules() *rules {
	r := newRules(e.cfg.Policy, e.approved)
	if e.cfg.Strict {
		r.mode = gateway.ModeParanoid
		r.bindings = func(id, host string, pos Position) bool { return e.cfg.Store.Bound(id, host, pos.String()) }
	}
	return r
}

// approved reports the user's approvals, kept in the store (§8).
func (e *Egress) approved(id, host string, pos Position) bool {
	return e.cfg.Store.Approved(id, host, pos.String())
}

// flush writes what the store has learned.
func (e *Egress) flush() {
	if e.cfg.Store == nil {
		return
	}
	if err := e.cfg.Store.Flush(); err != nil {
		e.cfg.Log.Error("marker store flush failed", "err", err)
	}
}

func hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// Inspect handles one connection; it is a gateway.Inspector.
func (e *Egress) Inspect(c net.Conn, d gateway.Destination, k gateway.Kind) {
	defer c.Close()
	scheme := "http"
	var standin *store.Standin // the stand-in client certificate the client presented
	if k == gateway.KindTLS {
		tc := tls.Server(c, &tls.Config{
			NextProtos: []string{"h2", "http/1.1"},
			// A client may present a stand-in client certificate
			// (store.Standin): it is matched, not verified.
			ClientAuth: tls.RequestClientCert,
			GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				name := h.ServerName
				if name == "" {
					name = d.Asked
				}
				if name == "" {
					name = d.Host
				}
				if !sameName(name, d) {
					return nil, errMisdirected
				}
				return e.cfg.CA.Leaf(strings.ToLower(name))
			},
		})
		tc.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tc.Handshake(); err != nil {
			e.cfg.Log.Warn("connection blocked", "reason", "tls handshake failed", "host_sha256", hashed(d.Host))
			return
		}
		tc.SetDeadline(time.Time{})
		c, scheme = tc, "https"
		standin = e.standinOf(tc.ConnectionState().PeerCertificates)
		// A Redis client's TLS begins like any other; what it then says
		// does not. HTTP begins with a method's letter or, in HTTP/2, a
		// protocol agreed on in the handshake, which a Redis client does
		// not offer; a Redis command begins with "*". Only a host the
		// policy lets go uninspected is looked at so: for every other one
		// nothing changes.
		database := d.Database.Host != "" // where nothing but Redis goes (gateway)
		if e.cfg.Redis != nil && tc.ConnectionState().NegotiatedProtocol == "" && (database || e.cfg.Policy.Uninspected(d.Host)) {
			br := bufio.NewReader(tc)
			tc.SetReadDeadline(time.Now().Add(30 * time.Second)) // as long as a request's header may take
			first, err := br.Peek(1)
			if err != nil {
				return
			}
			tc.SetReadDeadline(time.Time{})
			pc := &peekedConn{Conn: tc, r: br}
			if first[0] == '*' {
				e.cfg.Redis(pc, d)
				return
			}
			c = pc
		}
		if database {
			e.cfg.Log.Warn("connection blocked", "reason", "it is not the protocol of the database that is open there", "host_sha256", hashed(d.Host))
			return
		}
	}
	tr := e.transport(d, standin, false)
	defer tr.CloseIdleConnections()
	l := &oneConn{c: c, closed: make(chan struct{})}
	h := &handler{e: e, d: d, scheme: scheme, tr: tr, rules: e.rules(), standin: standin}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed {
				l.Close()
			}
		},
	}
	if k == gateway.KindHTTP {
		// A client that speaks HTTP/2 in clear, by prior knowledge (gRPC
		// without TLS), is read as one that speaks HTTP/1.1 is; its
		// requests go on in HTTP/2 in clear, as it chose.
		srv.Protocols = new(http.Protocols)
		srv.Protocols.SetHTTP1(true)
		srv.Protocols.SetUnencryptedHTTP2(true)
		h.tr2 = e.transport(d, nil, true)
		defer h.tr2.CloseIdleConnections()
	}
	// A connection taken over (a WebSocket) is done when its handler says
	// so, not when the server lets go of it.
	h.release = func() { l.Close() }
	srv.Serve(l)
}

var (
	errMisdirected = errors.New("egress: server name differs from the name the client resolved")
	errEncoding    = errors.New("egress: unsupported content encoding")
	errStacked     = errors.New("egress: stacked content encodings")
)

// readBody reads a request body, decoding gzip, up to limit bytes. The
// body is read to its end, so its trailer, if any, is in r.Trailer.
// Codings are taken from every Content-Encoding line: a body in more than
// one (after identity) isn't decoded whole, so it is refused, not sent on
// with a layer unscanned. Spread over several lines, where only the first
// used to be read, that is errStacked; a list on one line is errEncoding,
// as any coding the scanner doesn't know.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return nil, err
	}
	var codings []string
	for _, line := range r.Header.Values("Content-Encoding") {
		for _, c := range strings.Split(line, ",") {
			// aws-chunked is S3's framing of a signed upload, taken off
			// where the request is signed again (sigv4.go).
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" && c != "aws-chunked" {
				codings = append(codings, c)
			}
		}
	}
	switch {
	case len(codings) == 0:
		return raw, nil
	case len(codings) > 1 && len(r.Header.Values("Content-Encoding")) > 1:
		return nil, errStacked
	case len(codings) > 1:
		return nil, errEncoding
	case codings[0] != "gzip" && codings[0] != "x-gzip":
		return nil, errEncoding
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("egress: body too large")
	}
	return b, err
}

// sameName reports whether the name a client asks for (TLS server name or
// HTTP Host) is the one it resolved, so a connection to one allowed host
// can't be steered to another.
func sameName(name string, d gateway.Destination) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if d.Asked != "" {
		return name == d.Asked
	}
	return name == d.Host
}

// transport is the upstream side: one per client connection, dialing the
// connection's destination and verifying its certificate. standin, if not
// nil, is the stand-in client certificate the client presented, whose
// real pair goes upstream when the destination asks for one (clientCert).
// HTTP/2 is spoken upstream where the server offers it; clearH2 makes a
// transport that speaks only HTTP/2 in clear, for a client that did.
func (e *Egress) transport(d gateway.Destination, standin *store.Standin, clearH2 bool) *http.Transport {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return e.cfg.Dial(ctx, d) },
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return e.dialTLS(ctx, d, standin, "h2", "http/1.1")
		},
		ForceAttemptHTTP2:     true, // the dialer is the transport's own, so it must be told
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       time.Minute,
		ResponseHeaderTimeout: 5 * time.Minute,
	}
	if clearH2 {
		tr.Protocols = new(http.Protocols)
		tr.Protocols.SetUnencryptedHTTP2(true)
	}
	return tr
}

// dialTLS connects to d over TLS, verified, offering protos.
func (e *Egress) dialTLS(ctx context.Context, d gateway.Destination, standin *store.Standin, protos ...string) (*tls.Conn, error) {
	c, err := e.cfg.DialVerified(ctx, d)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: d.Host, RootCAs: e.cfg.UpstreamRoots, NextProtos: protos,
		GetClientCertificate: e.clientCert(standin, d)})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// peekedConn is a TLS connection whose first bytes were looked at: they
// are read again from r.
type peekedConn struct {
	*tls.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// oneConn is a listener that yields a single connection.
type oneConn struct {
	mu     sync.Mutex
	c      net.Conn
	once   sync.Once
	closed chan struct{}
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.c
	l.c = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConn) Addr() net.Addr { return &net.TCPAddr{} }

type handler struct {
	e      *Egress
	d      gateway.Destination
	scheme string
	tr     *http.Transport
	tr2    *http.Transport // for a client that speaks HTTP/2 in clear; nil over TLS
	rules  *rules
	// standin is the stand-in client certificate the client presented.
	standin *store.Standin
	// release ends the connection's inspection once a handler that took
	// the connection over is done with it.
	release func()
	// resolved are the values put back from base64 markers for the request
	// being served (ServeHTTP works on its own copy of the handler, as
	// HTTP/2 serves several at a time on a connection); its response is
	// redacted against them (scrubResolved), and never streamed, so the
	// sweep sees it whole.
	resolved []resolvedValue
	// signedBy is the key ID (store.KeyPair.KeyID) of the key the request
	// being served was signed again with, unasked, toward its provider
	// (sigv4.go): a key the answer issues is issued under it.
	signedBy string
	// plainValues are the values registered Unmatched in the body being
	// redacted, checked for known values inside once it is done.
	plainValues []string
	// valued: a rule let a value into the request being served, put back or
	// in clear.
	valued bool
	// github: the request being served is a download from GitHub that needs
	// no login (github.go).
	github bool
}

// reject refuses a blocked request with 403: an alarm for a real value
// (strict), an approval to queue for a marker.
func (h *handler) reject(w http.ResponseWriter, blk *blocked) {
	e, d := h.e, h.d
	if e.cfg.Strict && blk.real {
		e.cfg.Alarms.Raise(alarm.Event{Severity: alarm.InClear(blk.typ), Face: "egress", Kind: "known value in clear in a request to a service", MarkerID: blk.id,
			Dest: d.Host, Detail: "the request was not sent"})
	}
	reason := blk.reason
	if blk.queue {
		// The user decides on the console (§8), which is told of each new
		// request (store.OnQueue); the agent doesn't wait.
		reason += asked(e.cfg.Store.Queue(store.Approval{ID: blk.id, Host: d.Host, Position: blk.pos.String(), Reason: blk.reason}))
		e.flush()
	}
	h.refuse(w, http.StatusForbidden, reason)
}

// asked is what the agent is told of a request that the user decides.
func asked(denied bool) string {
	if denied {
		return "; the user said no to it on the proxy's console, so don't try it again"
	}
	return "; the user is asked on the proxy's console: try again once they have allowed it"
}

// checkTrailer refuses a known value in a request trailer's names or
// values. Strict: a secret-shaped name too, as in a header (prepare): HTTP
// changes a name's case, so a value in one isn't matched as it was sent.
func (h *handler) checkTrailer(r *http.Request) *blocked {
	for k, vs := range r.Trailer {
		if h.e.cfg.Strict && secretShaped(k) {
			return &blocked{reason: "a trailer name shaped like a secret", real: true, pos: PosHeader}
		}
		for _, s := range append([]string{k}, vs...) {
			if hits := h.e.cfg.Engine.KnownHits(s); len(hits) > 0 {
				return &blocked{reason: "a known value in a request trailer", real: true, id: hits[0].ID, typ: hits[0].Type, pos: PosHeader}
			}
		}
	}
	return nil
}

// secretShaped reports whether a header's name could be a secret.
func secretShaped(name string) bool {
	return slices.ContainsFunc(strings.Split(name, "-"), func(s string) bool { return len(s) > 20 })
}

// hopHeaders apply to one connection and are never forwarded.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// One handler per request: HTTP/2 serves several at a time.
	one := *h
	one.resolved, one.plainValues, one.valued, one.github = nil, nil, false, false
	one.serve(w, r)
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	e, d := h.e, h.d
	host := r.Host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		host = hh
	}
	if !sameName(host, d) {
		h.refuse(w, http.StatusMisdirectedRequest, "host header differs from the name the client resolved")
		return
	}
	why := h.notADownload(r)
	if h.github = why == ""; !h.github && h.closed() {
		h.refuseClosed(w, &blocked{reason: why, missing: asksAPI(d.Host, r)})
		return
	}
	if p := e.cfg.Policy; p != nil && p.ReadOnly(d.Host) &&
		(r.Method != http.MethodGet && r.Method != http.MethodHead || r.ContentLength != 0 || r.Header.Get("Upgrade") != "") {
		if e.cfg.NotADownload != nil {
			e.cfg.NotADownload(d)
		}
		h.refuse(w, http.StatusForbidden, gateway.OnlyReads+"; for anything else the user allows it on the proxy's console")
		return
	}
	switch {
	case isWebSocket(r):
		h.upgrade(w, r)
		return
	case r.Header.Get("Upgrade") != "" && h.unredactable(r) != "":
		h.refuse(w, http.StatusBadGateway, h.unredactable(r))
		return
	case r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "":
		h.refuse(w, http.StatusNotImplemented, "CONNECT and upgrades other than WebSocket are not supported")
		return
	case isGRPC(r):
		h.grpc(w, r)
		return
	}
	body, err := readBody(w, r, e.cfg.BodyLimit)
	switch {
	case errors.Is(err, errStacked):
		if e.cfg.Strict {
			e.cfg.Alarms.Raise(alarm.Event{Face: "egress", Kind: "a request body in encodings that can't be scanned",
				Dest: d.Host, Detail: "the request was not sent"})
		}
		h.refuse(w, http.StatusForbidden, "request body in stacked encodings can't be scanned")
		return
	case errors.Is(err, errEncoding):
		h.refuse(w, http.StatusUnsupportedMediaType, "request body encoding can't be scanned")
		return
	case err != nil:
		h.refuse(w, http.StatusRequestEntityTooLarge, "request body too large or unreadable")
		return
	}

	// The trailer came with the body. It doesn't go on, but a known value
	// in it is refused as one in a header is.
	if blk := h.checkTrailer(r); blk != nil {
		h.reject(w, blk)
		return
	}

	if h.github {
		if blk := h.saysMore(r, body); blk != nil {
			if h.github = false; h.closed() {
				h.refuseClosed(w, blk)
				return
			}
		}
	}

	out := outgoing(r)
	out.Header.Del("Content-Encoding") // the body is sent on decoded
	var blk *blocked
	if isPush(r) {
		blk = h.checkPush(r, body)
	}
	switch {
	case h.github: // it holds nothing to put back
		h.sayDownload()
		asAnybody(out)
	case blk == nil:
		body, blk = h.prepare(out, body)
	}
	if blk != nil {
		h.reject(w, blk)
		return
	}
	h.address(out)
	// The transport asks for gzip and decodes it: what arrives is scannable.
	out.Header.Del("Accept-Encoding")
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	resp, err := h.transportFor(r).RoundTrip(out)
	if err != nil {
		h.unreached(w, err)
		return
	}
	if resp = h.sendOn(w, out, resp); resp == nil {
		return
	}
	if h.github {
		resp.Header.Del("Set-Cookie") // with it, the client's next request would be no such download
	}
	defer resp.Body.Close()
	h.relay(w, resp)
}

// outgoing returns a copy of r to be sent on, without what is for the client's own
// connection.
func outgoing(r *http.Request) *http.Request {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Trailer, out.TransferEncoding = nil, nil
	for _, k := range hopHeaders {
		out.Header.Del(k)
	}
	return out
}

// address sends out to the connection's destination.
func (h *handler) address(out *http.Request) {
	out.URL.Scheme = h.scheme
	out.URL.Host = net.JoinHostPort(h.d.Host, strconv.Itoa(int(h.d.Port)))
	out.Host = h.upstreamHost()
}

// upstreamHost is the Host the request goes on with.
func (h *handler) upstreamHost() string {
	if h.scheme == "https" && h.d.Port == 443 || h.scheme == "http" && h.d.Port == 80 {
		return h.d.Host
	}
	return net.JoinHostPort(h.d.Host, strconv.Itoa(int(h.d.Port)))
}

// transportFor is the upstream side for r: HTTP/2 in clear for a client
// that spoke it.
func (h *handler) transportFor(r *http.Request) *http.Transport {
	if h.tr2 != nil && r.ProtoMajor == 2 {
		return h.tr2
	}
	return h.tr
}

// isGRPC reports whether r is a gRPC call: a stream both ways of binary
// messages, which can't be read whole before it goes on.
func isGRPC(r *http.Request) bool {
	mt, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	return mt == "application/grpc" || strings.HasPrefix(mt, "application/grpc+")
}

// grpc passes a gRPC call on, only toward a host the policy lets go
// uninspected: its messages can't be redacted. Its metadata is checked and
// its markers put back as any request's headers; its messages are scanned
// for known values both ways, and one cuts the call off; the response's
// headers and trailers are redacted as any response's headers.
func (h *handler) grpc(w http.ResponseWriter, r *http.Request) {
	e, d := h.e, h.d
	if r.ProtoMajor != 2 || !e.cfg.Policy.Uninspected(d.Host) {
		h.refuse(w, http.StatusBadGateway, "gRPC can't be redacted: it goes only to hosts the policy lists as uninspected")
		return
	}
	out := outgoing(r)
	out.Header.Set("Te", "trailers") // a gRPC server wants it said
	if _, blk := h.prepare(out, nil); blk != nil {
		h.reject(w, blk)
		return
	}
	h.address(out)
	out.Host = out.URL.Host // with its port, whichever that is
	out.Body = io.NopCloser(&knownReader{h: h, r: r.Body, s: e.cfg.Engine.NewSentScanner()})
	out.ContentLength = -1
	resp, err := h.transportFor(r).RoundTrip(out)
	if err != nil {
		h.unreached(w, err)
		return
	}
	defer resp.Body.Close()
	o := store.Origin{Source: store.SourceResponse, Ref: d.Host}
	if !h.relayHeader(w, resp.Header, "", o) {
		return
	}
	w.WriteHeader(resp.StatusCode)
	if resp.Body == http.NoBody {
		return // status in the headers and nothing more
	}
	live := netutil.NewLive(w)
	live.Flush()
	s := h.engine().NewKnownScanner()
	chunk := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(chunk)
		if n > 0 {
			if h.knownIn(s.Write(chunk[:n])) != nil {
				panic(http.ErrAbortHandler)
			}
			if _, err := live.Write(chunk[:n]); err != nil {
				panic(http.ErrAbortHandler)
			}
		}
		if rerr == io.EOF {
			if h.knownIn(s.End()) != nil {
				panic(http.ErrAbortHandler)
			}
			break
		}
		if rerr != nil {
			panic(http.ErrAbortHandler)
		}
	}
	if !h.relayHeader(w, resp.Trailer, http.TrailerPrefix, o) {
		panic(http.ErrAbortHandler)
	}
	e.flush()
}

// knownReader reads a body that goes on as it comes, scanned for known
// values: a piece that holds one, or the end of one, is not read on and
// ends the body in an error.
type knownReader struct {
	h *handler
	r io.Reader
	s *detect.KnownScanner
}

func (k *knownReader) Read(p []byte) (int, error) {
	n, err := k.r.Read(p)
	hit := k.s.Write(p[:n])
	if hit == nil && err != nil {
		hit = k.s.End() // a short value that ends the body
	}
	if hit != nil {
		k.h.knownOut(hit, "the stream was cut off")
		return 0, errKnownValue
	}
	return n, err
}

// knownIn logs a known value found in what the host answers, with attrs. It returns
// errKnownValue then, and nil for no hit.
func (h *handler) knownIn(hit *detect.KnownHit, attrs ...any) error {
	if hit == nil {
		return nil
	}
	h.e.cfg.Log.Warn("known value in response", append([]any{"type", string(hit.Type), "marker_id", hit.ID, "host_sha256", hashed(h.d.Host)}, attrs...)...)
	return errKnownValue
}

// knownOut records a known value found in a stream on its way out, and
// what was done about it.
func (h *handler) knownOut(hit *detect.KnownHit, done string) {
	e := h.e
	e.cfg.Log.Warn("known value in a stream to a service", "type", string(hit.Type), "marker_id", hit.ID, "host_sha256", hashed(h.d.Host))
	if e.cfg.Strict {
		e.cfg.Alarms.Raise(alarm.Event{Severity: alarm.InClear(hit.Type), Face: "egress", Kind: "known value in clear in a stream to a service", MarkerID: hit.ID,
			Type: string(hit.Type), Dest: h.d.Host, Detail: done})
	}
}

// unreached answers a request whose host was not reached, with the reason,
// but not the name: that goes to the console only.
func (h *handler) unreached(w http.ResponseWriter, err error) { h.unreachedAt(w, h.d, "the host", err) }

// unreachedAt is unreached for d, which is what to the client.
func (h *handler) unreachedAt(w http.ResponseWriter, d gateway.Destination, what string, err error) {
	reason := "upstream request failed"
	if h.e.cfg.Unreached != nil {
		if why := h.e.cfg.Unreached(d, err); why != "" {
			reason = what + " can't be reached: " + why
		}
	}
	h.refuse(w, http.StatusBadGateway, reason)
}

// refuse answers with an error the agent can read. The reason names a
// rule, never a value.
func (h *handler) refuse(w http.ResponseWriter, status int, reason string) {
	h.e.cfg.Log.Warn("request blocked", "reason", reason, "host_sha256", hashed(h.d.Host), "status", status)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, "redaction proxy: "+reason+"\n")
}
