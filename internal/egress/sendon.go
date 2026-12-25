package egress

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/audit"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
	"redactproxy/internal/store"
)

// A registry can keep its files on another host and answer with a redirect to
// it: a large Go module is in a bucket of Google's, every Gradle on GitHub.
// The policy doesn't have those hosts, where anybody can put a file and see
// who asks for it. So the proxy follows such a redirect in the client's
// place, and what it finds is the registry's answer.
//
// Where that leads is for the registry to say and never for the sandbox. The
// registry is one whose operator alone decides about its redirects (SendsOn),
// asked over HTTPS, where nobody on the way can answer for it, by a request
// that says nothing but which file it wants (plainRequest). The next host is
// one of the public internet (the gateway's DialPublic) that shows its
// certificate, and gets a request of the proxy's own.

// maxHops is how many redirects are followed for one request. Gradle's file
// takes two.
const maxHops = 4

// plainHeaders are what a request for a file has. Any other header can be a
// credential, or what a careless server builds its redirect from
// (X-Forwarded-Host).
var plainHeaders = []string{"Accept", "Accept-Language", "Cache-Control", "Pragma", "Range", "User-Agent"}

// plainSegment is what stands between the slashes of a file's path: Go writes
// a capital letter with a "!". No "%", ":" or "\", and no slash that was
// escaped.
var plainSegment = regexp.MustCompile(`^[A-Za-z0-9._~!+@-]+$`)

// publicName is a host's name on the public internet, which has a dot. None
// of the ways to write an address is one.
var publicName = regexp.MustCompile(`^([a-z0-9_-]+\.)+[a-z][a-z0-9-]*$`)

// hopTransport carries the requests to the hosts that registries send on to.
func (e *Egress) hopTransport() *http.Transport {
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return e.cfg.DialPublic(ctx, gateway.Destination{Host: host, Port: 443})
	}
	return &http.Transport{
		DialContext:           dial, // nothing goes out in clear, and nothing past the gateway
		DialTLSContext:        netutil.DialTLS(dial, e.cfg.UpstreamRoots, 30*time.Second, "h2", "http/1.1"),
		ForceAttemptHTTP2:     true, // the dialer is the transport's own, so it must be told
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       time.Minute,
		ResponseHeaderTimeout: 5 * time.Minute,
	}
}

// sendOn returns the answer to out: resp, or what resp leads to if it is a
// registry's redirect that the client can't follow. That one is the
// registry's answer from here on. It returns nil once it has refused.
func (h *handler) sendOn(w http.ResponseWriter, out *http.Request, resp *http.Response) *http.Response {
	to := h.sentTo(resp)
	if to == nil || !h.sendsOn(out) || !h.mayLead(to.Host) || h.clientReaches(to.Host) {
		return resp
	}
	for range maxHops {
		io.CopyN(io.Discard, resp.Body, 4<<10) // read to its end, the connection is used again
		resp.Body.Close()
		req := (&http.Request{Method: out.Method, URL: to, Header: http.Header{}}).WithContext(out.Context())
		for _, k := range []string{"Accept", "Range"} {
			if v, ok := out.Header[k]; ok {
				req.Header[k] = v
			}
		}
		var err error
		if resp, err = h.e.hops.RoundTrip(req); err != nil {
			h.unreachedAt(w, gateway.Destination{Host: to.Host, Port: 443}, "the host that the registry sends on to", err)
			return nil
		}
		h.saySentOn(to.Host)
		if !redirects(resp) {
			resp.Request = out
			resp.Header.Del("Set-Cookie") // the client would send it to the registry
			return resp
		}
		if to = h.sentTo(resp); to == nil || !h.mayLead(to.Host) {
			resp.Body.Close()
			h.refuse(w, http.StatusBadGateway, "the registry's redirect leads to a host that the proxy doesn't go to")
			return nil
		}
	}
	resp.Body.Close()
	h.refuse(w, http.StatusBadGateway, "the registry's redirect leads to one redirect after another")
	return nil
}

func redirects(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// sentTo returns where a redirect leads, nil if that is nowhere the proxy
// goes. The host is written small, without the port.
func (h *handler) sentTo(resp *http.Response) *url.URL {
	if !redirects(resp) {
		return nil
	}
	u, err := resp.Location()
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return nil
	}
	u.Host = strings.ToLower(u.Hostname())
	p := h.e.cfg.Policy
	if !publicName.MatchString(u.Host) || p.Anthropic(u.Host) || p.DataHost(u.Host) ||
		slices.ContainsFunc(h.e.cfg.Store.Denied(), func(a store.Approval) bool { return strings.EqualFold(a.Host, u.Host) }) {
		return nil
	}
	return u
}

// sendsOn reports whether a redirect that answers r is the registry's choice
// and nobody else's.
func (h *handler) sendsOn(r *http.Request) bool {
	p := h.e.cfg.Policy
	return h.e.hops != nil && (h.github || h.scheme == "https" && h.d.Port == 443 && p.SendsOn(h.d.Host) && p.Registry(h.d.Host) &&
		!h.valued && plainRequest(r))
}

// mayLead reports whether the proxy follows a redirect to host. GitHub's lead
// to hosts of its own that are named; any other is for the client.
func (h *handler) mayLead(host string) bool { return !h.github || gateway.GitHubFiles(host) }

// plainRequest reports whether r, as it went to the registry, asks for a file
// and says nothing else.
func plainRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	for k := range r.Header {
		if !slices.Contains(plainHeaders, k) {
			return false
		}
	}
	for _, s := range strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/") {
		if s, err := url.PathUnescape(s); err != nil || s == "." || s == ".." || !plainSegment.MatchString(s) {
			return false
		}
	}
	return true
}

// clientReaches reports whether the client gets a file from host itself: the
// policy has the host, and lets a file from there through (relay).
func (h *handler) clientReaches(host string) bool {
	p := h.e.cfg.Policy
	return p.Allowed(host, 443) && (!h.e.cfg.Strict || p.Registry(host) || p.Uninspected(host))
}

// saySentOn writes down, once in a run, that the registry's files come from
// host too.
func (h *handler) saySentOn(host string) {
	if _, said := h.e.sentOn.LoadOrStore(h.d.Host+" "+host, true); said {
		return
	}
	h.e.cfg.Log.Info("a registry's redirect is followed", "registry_sha256", netutil.Hashed(h.d.Host), "host_sha256", netutil.Hashed(host))
	h.e.cfg.Audit.Record(audit.Event{Event: audit.Allowed, Face: "egress", Host: host, Port: 443, Entry: h.d.Host, Reason: "a registry keeps the file there"})
}
