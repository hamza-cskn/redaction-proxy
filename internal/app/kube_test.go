package app

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/gateway"
)

// Through the whole proxy: a watch to a Kubernetes API host (a server of a
// kubeconfig the user mounted, KubeAPIHosts) goes on event by event; the
// same watch to any other host is read whole, so nothing arrives while it
// stays open.
func TestWatchStreamsOnlyFromKubeAPIHosts(t *testing.T) {
	var local netip.Addr
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
				local = p.Addr()
				break
			}
		}
	}
	if !local.IsValid() {
		t.Skip("no non-loopback IPv4 address")
	}
	done := make(chan struct{})
	var end sync.Once
	stop := func() { end.Do(func() { close(done) }) }
	defer stop()
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json;stream=watch")
		io.WriteString(w, `{"type":"ADDED","object":{"kind":"Pod","metadata":{"name":"web"}}}`+"\n")
		w.(http.Flusher).Flush()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
		}
	}))
	var err error
	if api.Listener, err = net.Listen("tcp", net.JoinHostPort(local.String(), "0")); err != nil {
		t.Fatal(err)
	}
	api.Start()
	t.Cleanup(api.Close)
	port := uint16(api.Listener.Addr().(*net.TCPAddr).Port)

	var mu sync.Mutex
	orig := map[string]netip.AddrPort{}
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		pol, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{"kube.test:*", "other.test:*"}})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Policy, cfg.KubeAPIHosts = pol, []string{"kube.test"}
		cfg.OrigDst = func(c net.Conn) (netip.AddrPort, error) {
			for range 2000 {
				mu.Lock()
				d, ok := orig[c.RemoteAddr().String()]
				delete(orig, c.RemoteAddr().String()) // the next connection from this port goes elsewhere
				mu.Unlock()
				if ok {
					return d, nil
				}
				time.Sleep(time.Millisecond)
			}
			return netip.AddrPort{}, io.EOF
		}
		cfg.Resolve = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{local}, nil }
		cfg.Dial = (&net.Dialer{}).DialContext
		cfg.CAPath = filepath.Join(t.TempDir(), "ca.bin")
		gl, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", "0"))
		if err != nil {
			t.Fatal(err)
		}
		ls.Gateway = gl
	})
	watch := func(host string, wait time.Duration) (string, bool) {
		as, err := r.resolve(t, host)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			c, err := net.Dial("tcp", r.gateway)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			orig[c.LocalAddr().String()] = netip.AddrPortFrom(as[0], port)
			mu.Unlock()
			return c, nil
		}}}
		got := make(chan string, 1)
		go func() {
			resp, err := client.Get("http://" + host + ":" + strconv.Itoa(int(port)) + "/api/v1/pods?watch=1")
			if err != nil {
				got <- ""
				return
			}
			defer resp.Body.Close()
			l, _ := bufio.NewReader(resp.Body).ReadString('\n')
			got <- l
		}()
		select {
		case l := <-got:
			return l, true
		case <-time.After(wait):
			return "", false
		}
	}
	if l, ok := watch("kube.test", time.Minute); !ok || l == "" {
		t.Errorf("the kubeconfig server's watch: no event while it stayed open (%q)", l)
	}
	if _, ok := watch("other.test", 1500*time.Millisecond); ok {
		t.Error("another host's watch went on before its body ended")
	}
	stop()
}
