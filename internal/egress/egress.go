// Package egress inspects HTTP and TLS connections the gateway allowed
// (design §3.3): it terminates TLS with the proxy's CA, checks every request
// before it leaves, and redacts every response before it reaches the
// sandbox (R5).
package egress

import (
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
	var client *tls.Certificate // the real pair the client's stand-in stands for
	if k == gateway.KindTLS {
		tc := tls.Server(c, &tls.Config{
			NextProtos: []string{"http/1.1"},
			// A client may present the stand-in for a client certificate
			// (store.Standin); it is matched, not verified.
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
		client = e.clientPair(tc.ConnectionState().PeerCertificates, d)
	}
	tr := e.transport(d, client)
	defer tr.CloseIdleConnections()
	l := &oneConn{c: c, closed: make(chan struct{})}
	srv := &http.Server{
		Handler:           &handler{e: e, d: d, scheme: scheme, tr: tr, rules: newRules(e.cfg.Policy, e.approved)},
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
)

// readBody reads a request body, decoding gzip, up to limit bytes.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	var rd io.Reader = http.MaxBytesReader(w, r.Body, limit)
	switch enc := strings.ToLower(r.Header.Get("Content-Encoding")); enc {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(rd)
		if err != nil {
			return nil, err
		}
		rd = zr
	default:
		return nil, errEncoding
	}
	b, err := io.ReadAll(io.LimitReader(rd, limit+1))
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
// connection's destination and verifying its certificate. client, if not
// nil, is the real pair to present when the destination asks for a client
// certificate.
func (e *Egress) transport(d gateway.Destination, client *tls.Certificate) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return e.cfg.Dial(ctx, d) },
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := e.cfg.Dial(ctx, d)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, &tls.Config{ServerName: d.Host, RootCAs: e.cfg.UpstreamRoots, NextProtos: []string{"http/1.1"},
				GetClientCertificate: e.presentIf(client, d)})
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
}

// hopHeaders apply to one connection and are never forwarded.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e, d := h.e, h.d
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
	case errors.Is(err, errEncoding):
		h.refuse(w, http.StatusUnsupportedMediaType, "request body encoding can't be scanned")
		return
	case err != nil:
		h.refuse(w, http.StatusRequestEntityTooLarge, "request body too large or unreadable")
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, k := range hopHeaders {
		out.Header.Del(k)
	}
	out.Header.Del("Content-Encoding") // the body is sent on decoded
	if a := scannableAccept(out.Header.Get("Accept")); a != "" {
		out.Header.Set("Accept", a)
	}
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
			if blk.queue {
				// Between sessions, the user decides (§8); the agent doesn't wait.
				e.cfg.Store.Queue(store.Approval{ID: blk.id, Host: d.Host, Position: blk.pos.String(), Reason: blk.reason})
				if err := e.cfg.Store.Flush(); err != nil {
					e.cfg.Log.Error("marker store flush failed", "err", err)
				}
			}
			h.refuse(w, http.StatusForbidden, blk.reason)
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

// scannableAccept returns accept without Kubernetes protobuf, when it names
// another type to fall back on (kubectl describe asks for protobuf, then
// JSON): protobuf is binary, and a binary response is scanned only for known
// values. It returns "" when accept is to stay as it is.
func scannableAccept(accept string) string {
	if !strings.Contains(accept, "application/vnd.kubernetes.protobuf") {
		return ""
	}
	var kept []string
	for _, t := range strings.Split(accept, ",") {
		if t = strings.TrimSpace(t); t != "" && !strings.HasPrefix(t, "application/vnd.kubernetes.protobuf") {
			kept = append(kept, t)
		}
	}
	return strings.Join(kept, ",")
}

// refuse answers with an error the agent can read. The reason names a
// rule, never a value.
func (h *handler) refuse(w http.ResponseWriter, status int, reason string) {
	h.e.cfg.Log.Warn("request blocked", "reason", reason, "host_sha256", hashed(h.d.Host), "status", status)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, "redaction proxy: "+reason+"\n")
}
