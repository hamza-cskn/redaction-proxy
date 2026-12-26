package netutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

// DialTLS makes an http.Transport's DialTLSContext of dial: the connection
// is verified for its host against roots (nil: the system's) before
// anything is sent on it.
func DialTLS(dial func(ctx context.Context, network, addr string) (net.Conn, error), roots *x509.CertPool, timeout time.Duration, protos ...string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: roots, NextProtos: protos})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		return tc, nil
	}
}
