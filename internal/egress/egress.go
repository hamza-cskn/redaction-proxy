// Package egress inspects HTTP and TLS connections the gateway allowed
// (design §3.3): it terminates TLS with the proxy's CA, checks every request
// before it leaves, and redacts every response before it reaches the
// sandbox (R5).
package egress

import (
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
	"strconv"
	"strings"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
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
	Dial          func(ctx context.Context, d gateway.Destination) (net.Conn, error)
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
	// KubeAPI reports whether a host is a Kubernetes API server, whose
	// watches go on event by event; nil names none, so every watch is read
	// whole like any response.
	KubeAPI func(host string) bool
}

// Egress inspects connections. It is safe for concurrent use.
type Egress struct{ cfg Config }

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
	return &Egress{cfg: cfg}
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
			NextProtos: []string{"http/1.1"},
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
	}
	tr := e.transport(d, standin)
	defer tr.CloseIdleConnections()
	l := &oneConn{c: c, closed: make(chan struct{})}
	srv := &http.Server{
		Handler:           &handler{e: e, d: d, scheme: scheme, tr: tr, rules: e.rules()},
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				l.Close()
			}
		},
	}
	srv.Serve(l)
}

var (
	errMisdirected = errors.New("egress: server name differs from the name the client resolved")
	errBlocked     = errors.New("egress: request blocked")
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
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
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
func (e *Egress) transport(d gateway.Destination, standin *store.Standin) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return e.cfg.Dial(ctx, d) },
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := e.cfg.Dial(ctx, d)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, &tls.Config{ServerName: d.Host, RootCAs: e.cfg.UpstreamRoots, NextProtos: []string{"http/1.1"},
				GetClientCertificate: e.clientCert(standin, d)})
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return tc, nil
		},
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       time.Minute,
		ResponseHeaderTimeout: 5 * time.Minute,
	}
}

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
	rules  *rules
	// resolved are the values put back from base64 markers for the request
	// being served (one at a time on a connection); its response is
	// redacted against them (scrubResolved), and never streamed, so the
	// sweep sees it whole.
	resolved []resolvedValue
	// plainValues are the values registered Unmatched in the body being
	// redacted, checked for known values inside once it is done.
	plainValues []string
}

// reject refuses a blocked request with 403: an alarm for a real value
// (strict), a notice and an approval to queue for a marker.
func (h *handler) reject(w http.ResponseWriter, blk *blocked) {
	e, d := h.e, h.d
	if e.cfg.Strict && blk.real {
		e.cfg.Alarms.Raise(alarm.Event{Face: "egress", Kind: "known value in clear in a request to a service", MarkerID: blk.id,
			Dest: d.Host, Detail: "the request was not sent"})
	} else if e.cfg.Strict && blk.queue {
		e.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "egress", Kind: "a marker toward a destination it isn't bound to; approve it on the console to allow",
			MarkerID: blk.id, Dest: d.Host, Detail: "field " + blk.pos.String()})
	}
	if blk.queue {
		// The user decides on the console (§8); the agent doesn't wait.
		e.cfg.Store.Queue(store.Approval{ID: blk.id, Host: d.Host, Position: blk.pos.String(), Reason: blk.reason})
		if err := e.cfg.Store.Flush(); err != nil {
			e.cfg.Log.Error("marker store flush failed", "err", err)
		}
	}
	h.refuse(w, http.StatusForbidden, blk.reason)
}

// checkTrailer refuses a known value in a request trailer's names or
// values. Strict: a secret-shaped name too, as in a header (prepare): HTTP
// changes a name's case, so a value in one isn't matched as it was sent.
func (h *handler) checkTrailer(r *http.Request) *blocked {
	for k, vs := range r.Trailer {
		if h.e.cfg.Strict {
			for _, seg := range strings.Split(k, "-") {
				if len(seg) > 20 {
					return &blocked{reason: "a trailer name shaped like a secret", real: true, pos: PosHeader}
				}
			}
		}
		for _, s := range append([]string{k}, vs...) {
			if hits := h.e.cfg.Engine.KnownHits(s); len(hits) > 0 {
				return &blocked{reason: "a known value in a request trailer", real: true, id: hits[0].ID, pos: PosHeader}
			}
		}
	}
	return nil
}

// hopHeaders apply to one connection and are never forwarded.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e, d := h.e, h.d
	h.resolved = nil
	host := r.Host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		host = hh
	}
	switch {
	case !sameName(host, d):
		h.refuse(w, http.StatusMisdirectedRequest, "host header differs from the name the client resolved")
		return
	case r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "":
		h.refuse(w, http.StatusNotImplemented, "upgrades and CONNECT are not supported")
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

	out := r.Clone(r.Context())
	out.RequestURI = ""
	// The body goes on buffered, with a length, and without the trailer.
	out.Trailer, out.TransferEncoding = nil, nil
	for _, k := range hopHeaders {
		out.Header.Del(k)
	}
	out.Header.Del("Content-Encoding") // the body is sent on decoded
	if body, err = func() ([]byte, error) {
		var blk *blocked
		if isPush(r) {
			blk = h.checkPush(r, body)
		}
		b := body
		if blk == nil {
			b, blk = h.prepare(out, body)
		}
		if blk != nil {
			h.reject(w, blk)
			return nil, errBlocked
		}
		return b, nil
	}(); err != nil {
		return
	}
	out.URL.Scheme = h.scheme
	out.URL.Host = net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port)))
	out.Host = out.URL.Host
	if (h.scheme == "https" && d.Port == 443) || (h.scheme == "http" && d.Port == 80) {
		out.Host = d.Host
	}
	// The transport asks for gzip and decodes it: what arrives is scannable.
	out.Header.Del("Accept-Encoding")
	out.Body = io.NopCloser(strings.NewReader(string(body)))
	out.ContentLength = int64(len(body))
	resp, err := h.tr.RoundTrip(out)
	if err != nil {
		e.cfg.Log.Warn("upstream request failed", "host_sha256", hashed(d.Host))
		h.refuse(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()
	h.relay(w, resp)
}

// refuse answers with an error the agent can read. The reason names a
// rule, never a value.
func (h *handler) refuse(w http.ResponseWriter, status int, reason string) {
	h.e.cfg.Log.Warn("request blocked", "reason", reason, "host_sha256", hashed(h.d.Host), "status", status)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, "redaction proxy: "+reason+"\n")
}
