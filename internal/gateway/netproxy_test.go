package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/testkit"
)

// behind returns the network proxy np as the launcher's environment names
// it.
func behind(t *testing.T, np *testkit.NetProxy, noProxy string) *netproxy.Proxy {
	t.Helper()
	p, err := netproxy.New(netproxy.Settings{URL: np.URL, NoProxy: noProxy}, (&net.Dialer{}).DialContext, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Behind a network's proxy the gateway asks that for the name, and looks
// nothing up itself. What it can still judge, an address written out and a
// host the proxy isn't for, it judges as ever: the proxy is not asked to
// reach what the gateway doesn't.
func TestDialVerified(t *testing.T) {
	up := startUpstream(t, func(c net.Conn) { c.Close() })
	server := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), up.port).String()
	metadata := v4(169, 254, 169, 254)
	for _, c := range []struct {
		name, host string
		asked      string // what the proxy is asked for
		dialed     string // what the gateway dials itself
		loose      bool   // not strict
	}{
		{name: "a name", host: "api.example.com", asked: "api.example.com:443"},
		{name: "an address", host: "10.1.2.3", asked: "10.1.2.3:443"},
		{name: "the metadata address", host: "169.254.169.254"},
		{name: "the metadata address in IPv6", host: "::ffff:169.254.169.254"},
		{name: "a loopback", host: "127.0.0.1"},
		{name: "the Docker host", host: "172.20.0.1"},
		{name: "a synthetic address", host: "198.18.0.7", loose: true},
		{name: "a host the proxy isn't for", host: "wiki.corp.example", dialed: "10.7.7.7:443"},
		{name: "one that points at the metadata address", host: "rebound.corp.example"},
	} {
		np := testkit.StartNetProxy(t, map[string]string{"api.example.com": server, "10.1.2.3": server, "169.254.169.254": server, "172.20.0.1": server}, "")
		var dialed []string
		g := New(Config{Strict: !c.loose, Never: func() []netip.Addr { return []netip.Addr{v4(172, 20, 0, 1)} }, Proxy: behind(t, np, "corp.example"),
			Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
				switch host {
				case "wiki.corp.example":
					return []netip.Addr{v4(10, 7, 7, 7)}, nil
				case "rebound.corp.example":
					return []netip.Addr{metadata}, nil
				}
				t.Errorf("%s: %s was looked up", c.name, host)
				return nil, errors.New("no such host")
			},
			Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				a, _ := net.Pipe()
				return a, nil
			}})
		conn, err := g.DialVerified(t.Context(), Destination{Host: c.host, Port: 443})
		if err == nil {
			conn.Close()
		}
		if ok := c.asked != "" || c.dialed != ""; (err == nil) != ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := strings.Join(np.Asked(), ","); got != c.asked {
			t.Errorf("%s: the proxy was asked for %q, want %q", c.name, got, c.asked)
		}
		if got := strings.Join(dialed, ","); got != c.dialed {
			t.Errorf("%s: dialed %q, want %q", c.name, got, c.dialed)
		}
	}
}

// Nothing verifies the far end of raw TCP or of TLS that is passed through:
// it goes to an address the gateway has looked up and judged, not to where
// the network's proxy finds the name.
func TestUnverifiedTrafficStaysOffTheProxy(t *testing.T) {
	for name, data := range map[string]string{"raw TCP": "EHLO there\r\n", "TLS passed through": clientHello} {
		np := testkit.StartNetProxy(t, nil, "")
		var up netip.AddrPort
		r := newRig(t, rigOpts{
			policy: PolicyConfig{Allow: []string{"db.example.com:*"}, Passthrough: []string{"db.example.com"}},
			names:  fakeNames{v4(198, 18, 0, 9): sinkhole.Target{Name: "db.example.com"}},
			orig: func(a netip.AddrPort) (netip.AddrPort, error) {
				up = a
				return netip.AddrPortFrom(v4(198, 18, 0, 9), a.Port()), nil
			},
			proxy: behind(t, np, ""),
		})
		r.send(t, data)
		if got := r.outcome(); got != "tunnelled uninspected" || !slices.Equal(r.dials, []string{up.String()}) {
			t.Errorf("%s: %s, dialed %q", name, got, r.dials)
		}
		if got := np.Asked(); len(got) > 0 {
			t.Errorf("%s: the network's proxy was asked for %q", name, got)
		}
	}
}

// What the network's proxy refuses is told on the console, once, with what
// can be done about it.
func TestRefusedByTheNetworksProxy(t *testing.T) {
	np := testkit.StartNetProxy(t, nil, "me:"+testkit.Entropy(12, 5))
	var told []alarm.Event
	g := New(Config{Strict: true, Proxy: behind(t, np, ""), Alarm: func(e alarm.Event) { told = append(told, e) }})
	for range 3 {
		if _, err := g.DialVerified(t.Context(), Destination{Host: "api.example.com", Port: 443}); err == nil {
			t.Fatal("connected")
		}
	}
	if len(told) != 1 || told[0].Severity != alarm.Notice || told[0].Dest != "api.example.com:443" ||
		!strings.Contains(told[0].Kind, "HTTPS_PROXY") || !strings.Contains(told[0].Kind, "407") || !strings.Contains(told[0].Detail, "NAME:PASSWORD") {
		t.Errorf("told %+v", told)
	}
}
