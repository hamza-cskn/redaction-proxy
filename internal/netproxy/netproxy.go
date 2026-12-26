// Package netproxy goes out through the proxy that a network has in front
// of the internet, as many a company's does: the one HTTPS_PROXY names, for
// every host but those of NO_PROXY.
//
// The proxy looks the host's name up, so whoever dials here doesn't learn
// which address the connection leads to. It is for TLS whose certificate
// is verified before anything is sent, and for nothing else.
package netproxy

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"redactproxy/internal/netutil"
)

// Settings name the proxy, as the launcher finds it in its environment and
// hands it to the container.
type Settings struct {
	URL     string `json:"https_proxy"` // a name and a password may be in it
	NoProxy string `json:"no_proxy,omitempty"`
	// Socket is where the launcher hands connections on to a proxy that
	// listens on the host's loopback, which no container reaches.
	Socket string `json:"socket,omitempty"`
}

// FromEnv reads the settings from an environment. Without a URL there is no
// proxy.
func FromEnv(getenv func(string) string) Settings {
	return Settings{URL: strings.TrimSpace(cmp.Or(getenv("HTTPS_PROXY"), getenv("https_proxy"))),
		NoProxy: cmp.Or(getenv("NO_PROXY"), getenv("no_proxy"))}
}

// InContainer is a proxy's URL as programs in a container need it. here says
// that the proxy listens on this computer only: they reach it by the name
// that the computer has for them, host ("": the URL stays as it is).
func InContainer(raw, host string) (s string, here bool) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !loopback(u.Hostname()) {
		return raw, false
	}
	if host != "" {
		u.Host = strings.TrimSuffix(net.JoinHostPort(host, u.Port()), ":")
	}
	return u.String(), true
}

// Dialer connects to an address (net.Dialer.DialContext).
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Proxy is the network's proxy; nil is a network without one. It is safe for
// concurrent use.
type Proxy struct {
	url    *url.URL
	addr   string // its host and port
	socket string
	direct []rule // NO_PROXY
	dial   Dialer
	roots  *x509.CertPool
}

// timeout is how long the proxy may take to answer, which it does once it
// has reached the host itself.
const timeout = 30 * time.Second

// New returns the proxy that s names. dial connects to it and to the hosts
// it isn't for; roots verify a proxy that is itself reached over TLS (nil:
// the system's). An error holds nothing of the URL, which may have a
// password in it.
func New(s Settings, dial Dialer, roots *x509.CertPool) (*Proxy, error) {
	raw := s.URL
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("HTTPS_PROXY is not the address of a proxy, such as http://proxy.example.com:3128 " +
			"or http://NAME:PASSWORD@proxy.example.com:3128 (a character that isn't a letter or a digit is written as %XX in a password)")
	}
	port := map[string]string{"http": "80", "https": "443"}[u.Scheme]
	if port == "" {
		return nil, errors.New("HTTPS_PROXY names a kind of proxy that can't be used here: its address has to begin with http:// or https://")
	}
	return &Proxy{url: u, addr: net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), port)), socket: s.Socket,
		direct: parseRules(s.NoProxy), dial: dial, roots: roots}, nil
}

// Addr is the proxy's host and port.
func (p *Proxy) Addr() string { return p.addr }

// Loopback reports whether the proxy listens on this machine only.
func (p *Proxy) Loopback() bool { return loopback(p.url.Hostname()) }

func loopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && a.Unmap().IsLoopback()
}

// Covers reports whether a connection to host goes through the proxy.
func (p *Proxy) Covers(host string, port uint16) bool {
	host = netutil.NormHost(host)
	if p == nil || loopback(host) {
		return false
	}
	a, _ := netip.ParseAddr(host)
	return !slices.ContainsFunc(p.direct, func(r rule) bool { return r.names(host, a.Unmap(), port) })
}

// DialContext connects to addr, through the proxy if that covers it.
func (p *Proxy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil {
		return nil, err
	} else if !p.Covers(host, uint16(n)) {
		return p.dial(ctx, network, addr)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := p.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGone, err)
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	err = p.tunnel(c, addr)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// connect opens a connection to the proxy itself.
func (p *Proxy) connect(ctx context.Context) (net.Conn, error) {
	var c net.Conn
	var err error
	if p.socket == "" {
		c, err = p.dial(ctx, "tcp", p.addr)
	} else if c, err = p.dial(ctx, "unix", p.socket); err != nil {
		// Where the containers run in a virtual machine (Docker Desktop),
		// no socket leads out of it, but this name does.
		_, port, _ := net.SplitHostPort(p.addr)
		var host net.Conn
		if host, _ = p.dial(ctx, "tcp", net.JoinHostPort("host.docker.internal", port)); host != nil {
			c, err = host, nil
		}
	}
	if err != nil || p.url.Scheme != "https" {
		return c, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: p.url.Hostname(), RootCAs: p.roots})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// tunnel asks the proxy, on c, to connect c to addr.
func (p *Proxy) tunnel(c net.Conn, addr string) error {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u := p.url.User; u != nil {
		password, _ := u.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+password)))
	}
	if err := req.Write(c); err != nil {
		return err
	}
	answer := bufio.NewReader(io.LimitReader(c, 64<<10))
	resp, err := http.ReadResponse(answer, req)
	if err != nil {
		return fmt.Errorf("the network's proxy (HTTPS_PROXY) gave no answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Refused(resp.StatusCode)
	}
	if answer.Buffered() > 0 { // in TLS the server never speaks first
		return errors.New("the network's proxy (HTTPS_PROXY) sent more than its answer")
	}
	return nil
}

// ErrGone: the proxy itself can't be reached.
var ErrGone = errors.New("the network's proxy (HTTPS_PROXY) can't be reached")

// Refused is the status of a proxy that doesn't connect to a host.
type Refused int

func (r Refused) Error() string {
	return strings.TrimSpace(fmt.Sprintf("the network's proxy (HTTPS_PROXY) refused it: %d %s", int(r), http.StatusText(int(r))))
}

// Hint is what can be done about it.
func (r Refused) Hint() string {
	switch {
	case r == http.StatusProxyAuthRequired:
		return "it wants a name and a password: write them into HTTPS_PROXY, http://NAME:PASSWORD@HOST:PORT, and start again"
	case r >= 500:
		return "it doesn't reach the host either"
	}
	return "whoever runs the network decides what it lets through"
}

// Why says what of a failed connection is the proxy's doing, and what can be
// done about it; "" when it is nothing of the proxy's.
func Why(err error) (why, hint string) {
	var r Refused
	switch {
	case errors.As(err, &r):
		return r.Error(), r.Hint()
	case errors.Is(err, ErrGone):
		return ErrGone.Error(), "is it on, and is this computer in its network?"
	}
	return "", ""
}

// rule is an entry of NO_PROXY, as Go's and most other programs read it. A
// domain stands for itself and all below it, one with a leading dot (or
// "*.") for what is below it only; an address, a range and "*" stand for
// what they say. A port narrows a domain or an address.
type rule struct {
	every  bool
	prefix netip.Prefix
	domain string // with a leading dot
	below  bool   // not the domain itself
	port   string
}

func parseRules(list string) []rule {
	var out []rule
	for _, e := range strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ',' || r == ' ' }) {
		if p, err := netip.ParsePrefix(e); err == nil {
			out = append(out, rule{prefix: p.Masked()})
			continue
		}
		r, host := rule{every: e == "*"}, e
		if h, port, err := net.SplitHostPort(e); err == nil {
			host, r.port = h, port
		}
		if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			r.prefix = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		} else if host = strings.TrimPrefix(host, "*"); strings.Trim(host, ".") != "" {
			r.domain, r.below = "."+strings.Trim(host, "."), host[0] == '.'
		}
		out = append(out, r)
	}
	return out
}

// names reports whether the rule is about host, whose address is a if it is
// one.
func (r rule) names(host string, a netip.Addr, port uint16) bool {
	switch {
	case r.every:
		return true
	case r.port != "" && r.port != strconv.Itoa(int(port)):
		return false
	case r.prefix.IsValid():
		return r.prefix.Contains(a)
	}
	return r.domain != "" && !a.IsValid() && (strings.HasSuffix(host, r.domain) || !r.below && "."+host == r.domain)
}
