package acplink

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// Route is the link's end in the proxy: a path on the host listener. It
// connects an editor that has the password to the bridge in the sandbox
// and relays between the two.
type Route struct {
	Password       string // the host command's; not the console's, not the TUI's
	Bridge         string // the bridge's address in the sandbox
	BridgePassword string
	// Relay translates between the editor and the agent until one of them
	// ends (acpface.Face.Relay).
	Relay func(editor, agent io.ReadWriter)
	Max   int // editors at once; default 4
	Log   *slog.Logger

	mu     sync.Mutex
	n      int               // the places taken
	open   map[net.Conn]bool // the editors' connections, for Close
	closed bool
}

// NewRoute returns a route.
func NewRoute(password, bridge, bridgePassword string, relay func(editor, agent io.ReadWriter), log *slog.Logger) *Route {
	return &Route{Password: password, Bridge: bridge, BridgePassword: bridgePassword, Relay: relay, Log: log, open: map[net.Conn]bool{}}
}

// ServeHTTP opens a link for a request that asks for one. Nothing a
// browser sends does: it can't set the password's header on a page of
// another origin, and what names an origin, or another host than the
// loopback's, is refused before the password is looked at.
func (rt *Route) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, reason string) { http.Error(w, "redaction proxy: "+reason, status) }
	host, _, err := net.SplitHostPort(r.Host)
	if ip := net.ParseIP(host); err != nil || r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" ||
		host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		refuse(http.StatusForbidden, "only the host's redactproxy acp connects here")
		return
	}
	if status, reason := asks(r, rt.Password); status != 0 {
		refuse(status, reason)
		return
	}
	max := rt.Max
	if max <= 0 {
		max = 4
	}
	rt.mu.Lock()
	full := rt.closed || rt.n >= max
	if !full {
		rt.n++
	}
	rt.mu.Unlock()
	if full {
		refuse(http.StatusServiceUnavailable, "as many editors are connected as the proxy takes")
		return
	}
	defer rt.forget(nil)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	agent, err := Dial(ctx, rt.Bridge, rt.BridgePassword)
	cancel()
	if err != nil {
		rt.Log.Warn("acp: the bridge in the sandbox didn't open a link", "err", err.Error())
		refuse(http.StatusBadGateway, "the agent's bridge in the sandbox didn't answer")
		return
	}
	defer agent.Close()
	editor, err := take(w)
	if err != nil {
		return
	}
	defer editor.Close()
	rt.mu.Lock()
	closed := rt.closed
	if !closed {
		rt.open[editor] = true
	}
	rt.mu.Unlock()
	if closed {
		return
	}
	defer rt.forget(editor)
	rt.Log.Info("acp: an editor connected")
	rt.Relay(editor, agent)
	rt.Log.Info("acp: an editor's connection ended")
}

// forget takes a connection off the ones Close ends, or, for nil, gives
// back a place.
func (rt *Route) forget(c net.Conn) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if c == nil {
		rt.n--
		return
	}
	delete(rt.open, c)
}

// Close ends every link, and the route opens no other.
func (rt *Route) Close() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.closed = true
	for c := range rt.open {
		c.Close()
	}
}
