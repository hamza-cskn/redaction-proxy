package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// served reports whether anything still accepts connections at addr.
func served(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// closed reports whether a socket (a TCP listener or a packet conn) is
// closed: only a closed one refuses a deadline.
func closed(t *testing.T, s any) bool {
	d, ok := s.(interface{ SetDeadline(time.Time) error })
	if !ok {
		t.Fatalf("%T has no deadline", s)
	}
	return d.SetDeadline(time.Now().Add(time.Hour)) != nil
}

// The proxy is one unit: when a part of it stops serving, all of it stops,
// so the agent is never left with an LLM endpoint but no sinkhole or
// gateway in front of the rest.
func TestBehaviorOneListenerDownStopsAll(t *testing.T) {
	for _, name := range []string{"the sinkhole's UDP socket", "the sinkhole's TCP socket", "the LLM endpoint's socket"} {
		t.Run(name, func(t *testing.T) {
			var ls Listeners
			r := startAppWith(t, func(_ *Config, l *Listeners) { ls = *l })
			if !served(ls.LLM.Addr().String()) {
				t.Fatal("the proxy isn't up")
			}
			switch name {
			case "the sinkhole's UDP socket":
				ls.DNSUDP.Close()
			case "the sinkhole's TCP socket":
				ls.DNSTCP.Close()
			default:
				ls.LLM.Close()
			}
			select {
			case <-r.done:
				r.cancel = nil // already returned: nothing for the cleanup to stop
			case <-time.After(10 * time.Second):
				t.Fatal("the proxy went on without it")
			}
			// The proxy's own sockets are closed. A dial to their
			// addresses can't tell: another test may take a port as soon
			// as it is free, and accept the dial.
			if !closed(t, ls.LLM) || !closed(t, ls.DNSTCP) || !closed(t, ls.DNSUDP) {
				t.Fatal("part of the proxy is still served")
			}
		})
	}
}

// A configuration the proxy can't run with: Run returns an error, and
// nothing is left serving behind it.
func TestBehaviorRunRefusesAndServesNothing(t *testing.T) {
	policy, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	listen := func(t *testing.T) net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	junk := testkit.GitHub(61)
	for _, c := range []struct {
		name   string
		adjust func(t *testing.T, cfg *Config, ls *Listeners)
		gap    testkit.Gap // for "nothing is left serving"
	}{
		{"a store key of the wrong length", func(t *testing.T, cfg *Config, ls *Listeners) { cfg.StoreKey = cfg.StoreKey[:16] }, testkit.Works},
		{"no container ID", func(t *testing.T, cfg *Config, ls *Listeners) { cfg.ContainerID = "" }, testkit.Works},
		{"a store file that is no store", func(t *testing.T, cfg *Config, ls *Listeners) {
			os.WriteFile(cfg.StorePath, []byte(junk), 0o600)
		}, testkit.Works},
		// It would go over the user's values as text of the sandbox's.
		{"a store with a stand-in of another version", func(t *testing.T, cfg *Config, ls *Listeners) {
			st, err := store.Open(cfg.StorePath, cfg.StoreKey, cfg.ContainerID)
			if err != nil {
				t.Fatal(err)
			}
			mk, _ := st.Register("ada@acme.example", marker.Email, store.Origin{Source: store.SourceFile})
			st.SetAlias(marker.FindAll(mk)[0].ID, "e0123456789ab@mail.redacted.example")
			if err := st.Flush(); err != nil {
				t.Fatal(err)
			}
		}, testkit.Works},
		{"an SSH key that is no key", func(t *testing.T, cfg *Config, ls *Listeners) {
			ls.SSHAgent = listen(t)
			cfg.SSHKeys = []sshagent.File{{Name: "id_bad", PEM: []byte(junk)}}
		}, testkit.Works},
		{"a gateway without OrigDst", func(t *testing.T, cfg *Config, ls *Listeners) {
			ls.Gateway, cfg.Policy, cfg.CAPath = listen(t), policy, filepath.Join(t.TempDir(), "ca.bin")
		}, testkit.Works},
		// A bad CA is found after the LLM endpoint and the sinkhole began to
		// serve: Run shuts them down before it returns the error.
		{"a CA file that is no CA", func(t *testing.T, cfg *Config, ls *Listeners) {
			ls.Gateway, cfg.Policy, cfg.CAPath = listen(t), policy, filepath.Join(t.TempDir(), "ca.bin")
			os.WriteFile(cfg.CAPath, []byte(junk), 0o600)
			cfg.OrigDst = func(net.Conn) (a netip.AddrPort, err error) { return a, io.EOF }
			cfg.Resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, io.EOF }
			cfg.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF }
		}, testkit.Works},
		{"a host listener without a console token", func(t *testing.T, cfg *Config, ls *Listeners) { ls.Host = listen(t) }, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logged bytes.Buffer
			cfg := Config{Client: http.DefaultClient,
				StorePath: filepath.Join(t.TempDir(), "store.bin"), StoreKey: bytes.Repeat([]byte{3}, 32), ContainerID: "c1",
				Log: slog.New(slog.NewTextHandler(&logged, nil))}
			ls := Listeners{LLM: listen(t)}
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pc.Close() })
			ls.DNSUDP, ls.DNSTCP = pc, listen(t)
			c.adjust(t, &cfg, &ls)
			ready := false
			cfg.Ready = func() { ready = true }
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			err = Run(ctx, cfg, ls)
			if err == nil || ctx.Err() != nil {
				t.Fatalf("Run: %v (context: %v)", err, ctx.Err())
			}
			if ready {
				t.Error("the proxy reported ready")
			}
			testkit.AssertNoLeak(t, err.Error()+logged.String(), "error and log", junk, strings.Repeat("\x03", 32))
			// A served HTTP endpoint answers at once; a merely open socket
			// never does, which only a wait can show.
			client := &http.Client{Timeout: 500 * time.Millisecond}
			resp, herr := client.Get("http://" + ls.LLM.Addr().String() + "/")
			if herr == nil {
				resp.Body.Close()
			}
			testkit.Check(t, c.gap, herr != nil, "the LLM endpoint still answers after Run returned %q", err)
		})
	}
}
