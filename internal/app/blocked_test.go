package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/gateway"
)

// The app gives its gateway what the proxy hides: an internal host's name and one of
// the user's domains are told by themselves, a public one may be told with others.
func TestBlockedHostsThroughApp(t *testing.T) {
	var to atomic.Value // where the sandbox's connection goes
	var host string
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		var err error
		if cfg.Policy, err = gateway.ParsePolicy(gateway.PolicyConfig{}); err != nil {
			t.Fatal(err)
		}
		cfg.DeclaredDomains, cfg.ConsoleToken = []string{"corp.example"}, "tok"
		cfg.OrigDst = func(net.Conn) (netip.AddrPort, error) { return to.Load().(netip.AddrPort), nil }
		cfg.Resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("nobody asks") }
		cfg.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("nobody dials") }
		cfg.CAPath, cfg.CACertOut = t.TempDir()+"/ca.bin", t.TempDir()+"/ca.pem"
		if ls.Gateway, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ls.Host, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		host = ls.Host.Addr().String()
	})
	want := []struct{ name, allow string }{
		{"crl3.digicert.com", "crl3.digicert.com"}, {"metadata.google.internal", ""}, {"db.corp.example", ""}, {"telemetry.nextjs.org", "telemetry.nextjs.org"},
	}
	for _, w := range want {
		as, err := r.resolve(t, w.name)
		if err != nil {
			t.Fatal(err)
		}
		to.Store(netip.AddrPortFrom(as[0], 443))
		c, err := net.Dial("tcp", r.gateway)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		io.ReadAll(c) // until it is closed
		c.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/__redactproxy/events", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	for _, w := range want {
		var e alarm.Event
		for e.Seq == 0 && sc.Scan() {
			if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				json.Unmarshal([]byte(data), &e)
			}
		}
		if e.Dest != w.name+":443" || e.Allow != w.allow {
			t.Errorf("%s: %+v", w.name, e)
		}
	}
}
