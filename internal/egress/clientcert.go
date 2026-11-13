package egress

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"slices"

	"redactproxy/internal/gateway"
)

// Client certificates (store.Standin). The sandbox holds a dummy pair in
// place of a real client certificate and its key. A client presents the
// dummy to the proxy, which presents the real pair upstream: only to the
// destination of this connection, which the gateway allowlisted, and only
// when that server asks for a certificate from the real one's issuer. The
// real key signs inside the proxy's own handshake, which a server can't
// replay elsewhere.

// clientPair returns the real pair a client's certificate stands in for, or
// nil when it presented none or one that is no stand-in.
func (e *Egress) clientPair(peer []*x509.Certificate, d gateway.Destination) *tls.Certificate {
	if len(peer) == 0 {
		return nil
	}
	for _, sd := range e.cfg.Store.Standins() {
		b, _ := pem.Decode([]byte(sd.CertPEM))
		if b == nil || !bytes.Equal(b.Bytes, peer[0].Raw) {
			continue
		}
		cert, ok1 := e.cfg.Store.InScope(sd.Cert)
		key, ok2 := e.cfg.Store.InScope(sd.Key)
		if !ok1 || !ok2 {
			return nil
		}
		pair, err := tls.X509KeyPair([]byte(cert.Value), []byte(key.Value))
		if err != nil {
			e.cfg.Log.Warn("client certificate stand-in without a usable real pair", "host_sha256", hashed(d.Host))
			return nil
		}
		return &pair
	}
	return nil
}

// presentIf answers an upstream server's request for a client certificate:
// the real pair when the server accepts its issuer, otherwise none.
func (e *Egress) presentIf(real *tls.Certificate, d gateway.Destination) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if real == nil {
			return &tls.Certificate{}, nil
		}
		if !slices.ContainsFunc(cri.AcceptableCAs, func(dn []byte) bool { return bytes.Equal(dn, real.Leaf.RawIssuer) }) {
			e.cfg.Log.Warn("client certificate withheld", "reason", "the server doesn't ask for its issuer", "host_sha256", hashed(d.Host))
			return &tls.Certificate{}, nil
		}
		e.cfg.Log.Info("client certificate presented", "host_sha256", hashed(d.Host))
		return real, nil
	}
}
