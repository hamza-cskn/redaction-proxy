// Package acplink carries an editor's ACP connection to the agent in the
// sandbox, in three hops:
//
//	editor ──stdio──▶ Host   the command the editor starts, on the host
//	                   │     the proxy's host listener, on loopback
//	                  Route  in the proxy: it runs the translation between
//	                   │     the sandbox's network
//	                 Bridge  in the sandbox: it starts the agent
//
// A hop is one HTTP request that is upgraded to a stream of bytes, with a
// password. What the bytes mean is internal/acpface's business. When a hop
// ends, the ones behind it end: the bridge then kills the agent and
// everything the agent started.
package acplink

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	// Path is where a link is asked for, on the proxy's host listener and
	// on the bridge.
	Path     = "/__redactproxy-acp"
	protocol = "redactproxy-acp"
	// PasswordEnv names the variable the bridge finds its password in. The
	// agent doesn't get it; like the password of OpenCode's server, the
	// sandbox's own tools can read it, and no invariant rests on it.
	PasswordEnv = "REDACTPROXY_BRIDGE_PASSWORD"
)

// Refused is the other end's answer when it does not open a link.
type Refused struct {
	Status int
	Reason string
}

func (r *Refused) Error() string { return r.Reason }

// Dial opens a link to addr.
func Dial(ctx context.Context, addr, password string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Closing the connection is what ends a read that waits: a deadline
	// would have to be taken off again.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+Path, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", protocol)
	req.Header.Set("Authorization", "Bearer "+password)
	r := bufio.NewReader(conn)
	err = req.Write(conn)
	var resp *http.Response
	if err == nil {
		resp, err = http.ReadResponse(r, req)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		why, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		conn.Close()
		return nil, &Refused{resp.StatusCode, strings.TrimSpace(string(why))}
	}
	if !stop() {
		conn.Close()
		return nil, ctx.Err()
	}
	return &link{conn, r}, nil
}

// link is a connection whose first bytes may have been read already.
type link struct {
	net.Conn
	r *bufio.Reader
}

func (l *link) Read(p []byte) (int, error) { return l.r.Read(p) }

// asks reports whether r asks for a link with the password: 0, or the
// status and the reason of the refusal.
func asks(r *http.Request, password string) (status int, reason string) {
	got, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case !bearer || password == "" || subtle.ConstantTimeCompare([]byte(got), []byte(password)) != 1:
		return http.StatusUnauthorized, "the password is not this sandbox's"
	case r.Method != http.MethodGet || r.URL.Path != Path || r.Header.Get("Upgrade") != protocol ||
		!strings.EqualFold(r.Header.Get("Connection"), "Upgrade"):
		return http.StatusUpgradeRequired, "only an ACP link is served here"
	}
	return 0, ""
}

// take answers a request that asks for a link, and takes its connection
// from the server.
func take(w http.ResponseWriter) (net.Conn, error) {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "redaction proxy: this connection can't become a link", http.StatusInternalServerError)
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	if rw.Reader.Buffered() > 0 {
		conn.Close()
		return nil, errors.New("acplink: the other end spoke before it was answered")
	}
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", protocol); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
