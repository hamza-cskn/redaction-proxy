package testkit

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// NetProxy is the proxy of a company's network, as HTTPS_PROXY names one:
// it opens tunnels (CONNECT), and looks the names up itself.
type NetProxy struct {
	*httptest.Server
	hosts map[string]string
	login string

	mu    sync.Mutex
	asked []string
}

// StartNetProxy runs one until the test ends. hosts are the names and
// addresses it knows, each with the address of a server. login,
// "NAME:PASSWORD", is what it wants from its clients; "": nothing.
func StartNetProxy(t testing.TB, hosts map[string]string, login string) *NetProxy {
	p := &NetProxy{hosts: hosts, login: login}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(p.serve))
	p.Server.Start()
	t.Cleanup(p.Server.Close)
	return p
}

// Asked are the targets it was asked for, in order.
func (p *NetProxy) Asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

func (p *NetProxy) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.asked = append(p.asked, r.Host)
	p.mu.Unlock()
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.login))
	host, _, _ := net.SplitHostPort(r.Host)
	switch {
	case r.Method != http.MethodConnect:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	case p.login != "" && r.Header.Get("Proxy-Authorization") != want:
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	case strings.HasPrefix(host, "forbidden."):
		w.WriteHeader(http.StatusForbidden)
		return
	}
	up, err := net.Dial("tcp", p.hosts[host])
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer up.Close()
	w.WriteHeader(http.StatusOK)
	c, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	// The client may have begun already: buf has that.
	go func() { io.Copy(up, buf); up.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, up)
}
