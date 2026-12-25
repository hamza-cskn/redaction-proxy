package netutil

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDialTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	to := srv.Listener.Addr().String()
	// A connection that is made has a minute: on a busy machine, half a second was too
	// short for one. Where nothing is limited, the minute ends first.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, c := range []struct {
		name, host, to string
		roots          *x509.CertPool
		protos         []string
		proto, err     string
		limit          time.Duration
	}{
		{name: "verified", host: "example.com", to: to, roots: roots},
		{name: "HTTP/2", host: "example.com", to: to, roots: roots, protos: []string{"h2", "http/1.1"}, proto: "h2"},
		{name: "a certificate for another name", host: "api.test", to: to, roots: roots, err: "not api.test"},
		{name: "a CA that isn't trusted", host: "example.com", to: to, err: "unknown authority"},
		{name: "a server that says nothing", host: "example.com", to: silent.Addr().String(), roots: roots, err: "deadline", limit: 100 * time.Millisecond},
	} {
		conn, err := DialTLS(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != c.host+":443" {
				t.Errorf("%s: dialed %s", c.name, addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, c.to)
		}, c.roots, cmp.Or(c.limit, time.Hour), c.protos...)(ctx, "tcp", c.host+":443")
		if err != nil {
			if c.err == "" || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v, want an error with %q", c.name, err, c.err)
			}
		} else if got := conn.(*tls.Conn).ConnectionState().NegotiatedProtocol; c.err != "" || got != c.proto {
			t.Errorf("%s: connected, speaking %q", c.name, got)
		}
		if conn != nil {
			conn.Close()
		}
		if ctx.Err() != nil {
			t.Fatalf("%s: it isn't over after a minute", c.name)
		}
	}
}
