package gateway

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// Where a registry's redirect may lead: an address of the public internet,
// and none that stands for the network this computer is in, the computer
// itself, or something that leads to one of these.
func TestPublic(t *testing.T) {
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"172.217.16.155", true},           // storage.googleapis.com
		{"140.82.121.4", true},             // github.com
		{"2a00:1450:4001:80f::201b", true}, // storage.googleapis.com
		{"::ffff:140.82.121.4", true},      // the same address, written as IPv6

		{"10.0.0.5", false},
		{"172.20.0.1", false}, // a Docker host
		{"192.168.1.1", false},
		{"100.64.0.1", false}, // a provider's shared addresses, Tailscale's too
		{"127.0.0.1", false},
		{"169.254.169.254", false}, // a cloud's metadata
		{"0.0.0.0", false},
		{"0.0.0.1", false},
		{"192.0.0.170", false},
		{"192.0.2.1", false}, // documentation
		{"198.18.0.5", false},
		{"198.51.100.7", false},
		{"203.0.113.7", false},
		{"224.0.0.251", false},
		{"255.255.255.255", false},
		{"240.0.0.1", false},
		{"::", false},
		{"::1", false},
		{"fe80::1", false},
		{"fd12:3456::1", false}, // unique local
		{"ff02::fb", false},
		{"::ffff:10.0.0.5", false},
		{"::ffff:169.254.169.254", false},
		{"2001:db8::1", false}, // documentation
		{"3fff::1", false},
		{"2001::1", false},        // Teredo
		{"2002:a00:5::1", false},  // 6to4 of 10.0.0.5
		{"64:ff9b::a00:5", false}, // NAT64 of 10.0.0.5
		{"64:ff9b:1::5", false},   // a network's own NAT64
		{"4000::1", false},        // not given out
	} {
		if got := public(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("public(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
}

// DialPublic is judged by the addresses that a name has when it is dialed:
// a name of the public internet that points into this network leads nowhere,
// and the console is told of it once.
func TestDialPublic(t *testing.T) {
	bucket := v4(172, 217, 16, 155)
	for _, c := range []struct {
		name   string
		host   string
		addrs  []netip.Addr // what the name has
		dialed string
		told   string // on the console
		loose  bool   // not strict
	}{
		{name: "a public address", host: "storage.googleapis.com", addrs: []netip.Addr{bucket}, dialed: "172.217.16.155:443"},
		{name: "one of several", host: "storage.googleapis.com", addrs: []netip.Addr{v4(10, 0, 0, 5), bucket}, dialed: "172.217.16.155:443"},
		{name: "a private address", host: "storage.googleapis.com", addrs: []netip.Addr{v4(10, 0, 0, 5)}, told: "its address isn't a public one"},
		{name: "a cloud's metadata", host: "rebound.example.com", addrs: []netip.Addr{v4(169, 254, 169, 254)}, told: "its address isn't a public one"},
		{name: "this computer", host: "rebound.example.com", addrs: []netip.Addr{v4(127, 0, 0, 1), netip.MustParseAddr("::1")}, told: "its address isn't a public one"},
		{name: "not strict either", host: "rebound.example.com", addrs: []netip.Addr{v4(127, 0, 0, 1)}, told: "its address isn't a public one", loose: true},
		{name: "a synthetic address", host: "rebound.example.com", addrs: []netip.Addr{v4(5, 10, 0, 5)}, told: "its address isn't a public one"},
		{name: "the proxy's own address, public as it is", host: "rebound.example.com", addrs: []netip.Addr{v4(5, 9, 1, 1)}, told: "its address isn't a public one", loose: true},
		{name: "no such name", host: "gone.example.com", told: "its name isn't found"},
		// Written out, no address is where a registry keeps its files.
		{name: "an address, public as it is", host: "172.217.16.155", told: "its address isn't a public one"},
		{name: "a private address, written out", host: "10.0.0.5", told: "its address isn't a public one"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var ev events
			var dialed []string
			g := New(Config{Strict: !c.loose, Policy: mustPolicy(t, PolicyConfig{}), Alarm: ev.raise, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				Never: func() []netip.Addr { return []netip.Addr{v4(5, 9, 1, 1)} }, Pool: netip.MustParsePrefix("5.10.0.0/16"),
				Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
					if host != c.host || c.addrs == nil {
						return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
					}
					return c.addrs, nil
				},
				Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
					dialed = append(dialed, addr)
					a, _ := net.Pipe()
					return a, nil
				}})
			for range 2 { // a tool tries again
				if conn, err := g.DialPublic(t.Context(), Destination{Host: c.host, Port: 443}); (err == nil) != (c.dialed != "") {
					t.Errorf("err = %v", err)
				} else if err == nil {
					conn.Close()
				}
			}
			var want []string
			if c.dialed != "" {
				want = []string{c.dialed, c.dialed}
			}
			if !slices.Equal(dialed, want) {
				t.Errorf("dialed %q, want %q", dialed, want)
			}
			told := ev.all()
			if c.told == "" && len(told) == 0 {
				return
			}
			if len(told) != 1 || c.told == "" || !strings.Contains(told[0].Kind, c.told) || told[0].Dest != c.host+":443" || told[0].Severity != alarm.Notice || !told[0].ConsoleOnly {
				t.Errorf("the console was told %+v, want %q once", told, c.told)
			}
		})
	}
}

// A host is the public's when every address that its name has here is: one that also
// has an address in this network is this network's. Behind a network's proxy, what
// has no address here is looked up there.
func TestPublicHost(t *testing.T) {
	np := testkit.StartNetProxy(t, nil, "")
	names := map[string][]netip.Addr{
		"fonts.example.com": {v4(172, 217, 16, 155), netip.MustParseAddr("2a00:1450:4001:80f::201b")},
		"both.example.com":  {v4(172, 217, 16, 155), v4(10, 0, 0, 5)},
		"wiki.example.com":  {v4(10, 7, 7, 7)},
		"vpn.example.com":   {v4(100, 64, 0, 7)},
		"own.example.com":   {v4(5, 9, 1, 1)},
		"fake.example.com":  {v4(5, 10, 0, 5)},
	}
	for _, c := range []struct {
		host         string
		here, behind bool // without the network's proxy, and with it
	}{
		{"fonts.example.com", true, true},
		{"both.example.com", false, false},
		{"wiki.example.com", false, false},
		{"vpn.example.com", false, false},
		{"own.example.com", false, false},
		{"fake.example.com", false, false},
		{"unknown.example.com", false, true},
		{"unknown.corp.example", false, false}, // a host that the proxy isn't for
		{"172.217.16.155", false, false},       // no name, so no certificate that says whose it is
		{"2a00:1450:4001:80f::201b", false, false},
	} {
		cfg := Config{Strict: true, Never: func() []netip.Addr { return []netip.Addr{v4(5, 9, 1, 1)} }, Pool: netip.MustParsePrefix("5.10.0.0/16"),
			Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
				if as := names[host]; as != nil {
					return as, nil
				}
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}}
		d := Destination{Host: c.host, Port: 443}
		if got := New(cfg).Public(t.Context(), d); got != c.here {
			t.Errorf("%s: %v", c.host, got)
		}
		cfg.Proxy = behind(t, np, "corp.example")
		if got := New(cfg).Public(t.Context(), d); got != c.behind {
			t.Errorf("%s, behind the network's proxy: %v", c.host, got)
		}
	}
	if got := np.Asked(); len(got) != 0 {
		t.Errorf("the network's proxy was asked for %q", got)
	}
}

// Behind a network's proxy the address that is dialed isn't seen: what the
// caller verifies is the certificate. A name of the network's own is known
// here all the same, and isn't asked of the proxy, nor is an address. A host
// that the proxy isn't for is judged by its address as ever.
func TestDialPublicBehindTheNetworksProxy(t *testing.T) {
	up := startUpstream(t, func(c net.Conn) { c.Close() })
	server := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), up.port).String()
	np := testkit.StartNetProxy(t, map[string]string{"storage.googleapis.com": server, "github.com": server, "wiki.corp.test": server, "10.0.0.5": server}, "")
	var dialed []string
	g := New(Config{Strict: true, Proxy: behind(t, np, "corp.example"),
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "storage.googleapis.com": // only the proxy knows the internet's names
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			case "github.com":
				return []netip.Addr{v4(140, 82, 121, 4)}, nil
			}
			return []netip.Addr{v4(140, 82, 121, 4), v4(10, 7, 7, 7)}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, net.ErrClosed
		}})
	for _, c := range []struct {
		host string
		want bool
	}{{"storage.googleapis.com", true}, {"github.com", true}, {"wiki.corp.test", false}, {"10.0.0.5", false}, {"mirror.corp.example", false}} {
		conn, err := g.DialPublic(t.Context(), Destination{Host: c.host, Port: 443})
		if (err == nil) != c.want {
			t.Errorf("%s: %v", c.host, err)
		}
		if err == nil {
			conn.Close()
		}
	}
	if got := np.Asked(); !slices.Equal(got, []string{"storage.googleapis.com:443", "github.com:443"}) || !slices.Equal(dialed, []string{"140.82.121.4:443"}) {
		t.Errorf("the proxy was asked for %q, and dialed %q", got, dialed)
	}
}

// Whose redirects are followed: the registries whose operator alone decides
// where they lead. A user's own host is never one of them, whatever list of
// the policy it stands in.
func TestSendsOn(t *testing.T) {
	p, err := ParsePolicy(PolicyConfig{Allow: []string{"artifacts.corp.example"}, Registries: []string{"artifacts.corp.example"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"proxy.golang.org", "services.gradle.org", "PROXY.golang.org."} {
		if !p.SendsOn(h) {
			t.Errorf("%s doesn't send on", h)
		}
	}
	for _, h := range []string{
		"artifacts.corp.example",
		"proxy.golang.org.evil.example", "xproxy.golang.org", "golang.org",
		"storage.googleapis.com", "github.com", // where they send on to
		// These send on to hosts that are registries themselves, or nowhere:
		// their redirects go to the client, as any other host's do.
		"crates.io", "static.crates.io", "plugins.gradle.org", "plugins-artifacts.gradle.org", "downloads.gradle.org", "registry.npmjs.org",
		"pypi.org", "files.pythonhosted.org", "rubygems.org", "api.nuget.org", "repo.packagist.org", "repo.maven.apache.org", "binaries.prisma.sh",
	} {
		if p.SendsOn(h) {
			t.Errorf("%s sends on", h)
		}
	}
}
