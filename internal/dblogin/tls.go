package dblogin

import (
	"crypto/tls"
	"crypto/x509"
	"errors"

	"redactproxy/internal/ca"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
)

// ServerTLS is the proxy as the server the client asked for: a leaf of its CA
// for the name the client resolved, as for HTTPS, and no other.
func ServerTLS(a *ca.CA, d gateway.Destination, protos ...string) *tls.Config {
	want := d.Asked
	if want == "" {
		want = d.Host
	}
	want = netutil.NormHost(want)
	return &tls.Config{
		NextProtos: protos,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName != "" && netutil.NormHost(h.ServerName) != want {
				return nil, errors.New("dblogin: server name differs from the name the client resolved")
			}
			return a.Leaf(want)
		},
	}
}

// ClientTLS is the proxy as host's client. A server whose certificate doesn't
// verify is still spoken to in TLS: verified says whether it did, against the
// roots and for the name egress verifies with, once the handshake is done.
func ClientTLS(host string, roots *x509.CertPool, verified *bool, protos ...string) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		NextProtos:         protos,
		InsecureSkipVerify: true, // VerifyConnection does it, and lets the others go on
		VerifyConnection: func(cs tls.ConnectionState) error {
			opts := x509.VerifyOptions{Roots: roots, DNSName: host, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			*verified = err == nil
			return nil
		},
	}
}
