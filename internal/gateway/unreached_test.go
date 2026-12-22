package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"redactproxy/internal/alarm"
)

// A host the sandbox may reach, and that doesn't answer, is named on the
// console with the reason, once: the agent only sees a tool fail. The log
// keeps the name hashed; a name that stands for a value is shown as the
// sandbox knows it.
func TestUnreachedNotice(t *testing.T) {
	var ev events
	g := New(Config{Strict: true, Alarm: ev.raise, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Policy: mustPolicy(t, PolicyConfig{}),
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "gone.test" {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			if host == "asked.test" { // as Go says it when the sandbox gave up
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: fmt.Errorf("lookup asked.test: %w", context.Canceled)}
			}
			return []netip.Addr{v4(203, 0, 113, 7)}, nil
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if ctx.Err() != nil {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: ctx.Err()}
			}
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}})
	dial := func(ctx context.Context, d Destination) {
		t.Helper()
		if c, err := g.DialDestination(ctx, d); err == nil {
			c.Close()
			t.Errorf("%s was reached", d.Host)
		}
	}
	for range 3 { // a tool tries again
		dial(context.Background(), Destination{Host: "gone.test", Port: 443})
		dial(context.Background(), Destination{Host: "down.test", Port: 443})
	}
	dial(context.Background(), Destination{Host: "db.corp.test", Asked: "m-1.marker.test", Marker: true, Port: 5432})
	gaveUp, cancel := context.WithCancel(context.Background())
	cancel()
	dial(gaveUp, Destination{Host: "slow.test", Port: 443})
	dial(context.Background(), Destination{Host: "asked.test", Port: 443})
	dial(context.Background(), Destination{Host: "127.0.0.1", Port: 443}) // never dialed: no matter of the network

	want := []struct{ dest, kind string }{
		{"gone.test:443", "the sandbox can't reach a host: its name isn't found: no internet, or a filter on DNS"},
		{"down.test:443", "the sandbox can't reach a host: the connection is refused"},
		{"m-1.marker.test:5432", "the sandbox can't reach a host: the connection is refused"},
	}
	got := ev.all()
	if len(got) != len(want) {
		t.Fatalf("%d notices, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if g := got[i]; g.Dest != w.dest || g.Kind != w.kind || g.Severity != alarm.Notice || !g.ConsoleOnly || g.Detail != "" {
			t.Errorf("notice %d: %+v, want %+v", i, g, w)
		}
	}
	if why := g.Unreached(Destination{Host: "down.test"}, errors.New("down.test says no")); why != "" {
		t.Errorf("an error of another kind: %q", why)
	}
}
