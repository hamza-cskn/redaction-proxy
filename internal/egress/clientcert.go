package egress

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"slices"

	"redactproxy/internal/alarm"
	"redactproxy/internal/gateway"
	"redactproxy/internal/store"
)

// Client certificates (store.Standin). The sandbox holds a stand-in pair in
// place of a real client certificate and its key from a credential file
// the user mounted. A client presents the stand-in to the proxy, which
// presents the real pair upstream, when the server asks for a certificate
// from the real one's issuer, and only toward a host the mounted file binds
// the real key to (the server of its kubeconfig context; Standin.Hosts) or
// one the user approved for it on the console. The real key signs inside
// the proxy's own handshake, which a server can't replay elsewhere.

// PosClientCert is the position of an approval to present a client
// certificate: an approval of the key in any other field doesn't count.
const PosClientCert = "client-cert"

// standinOf returns the stand-in a client's certificate is, or nil when it
// presented none or one that is no stand-in. The TLS handshake proved the
// client holds the stand-in's key.
func (e *Egress) standinOf(peer []*x509.Certificate) *store.Standin {
	if len(peer) == 0 {
		return nil
	}
	for _, sd := range e.cfg.Store.Standins() {
		if b, _ := pem.Decode([]byte(sd.CertPEM)); b != nil && bytes.Equal(b.Bytes, peer[0].Raw) {
			return &sd
		}
	}
	return nil
}

// realPair returns the real pair sd stands in for.
func (e *Egress) realPair(sd *store.Standin, d gateway.Destination) *tls.Certificate {
	cert, ok1 := e.cfg.Store.InScope(sd.Cert)
	key, ok2 := e.cfg.Store.InScope(sd.Key)
	if !ok1 || !ok2 {
		return nil
	}
	pair, err := tls.X509KeyPair(store.PEMValue(cert.Value), store.PEMValue(key.Value))
	if err != nil {
		e.cfg.Log.Warn("client certificate stand-in without a usable real pair", "host_sha256", hashed(d.Host))
		return nil
	}
	return &pair
}

// clientCert answers an upstream server's request for a client
// certificate on a connection whose client presented sd (nil: none): the
// real pair when the key may go to d and the server accepts its issuer
// (or names none), otherwise none. A use toward a host the key isn't bound to waits for
// the user's approval; no binding of another host or approval of another
// field stands in for it.
func (e *Egress) clientCert(sd *store.Standin, d gateway.Destination) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	none := &tls.Certificate{}
	return func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if sd == nil {
			return none, nil
		}
		if !slices.Contains(sd.Hosts, d.Host) && !e.cfg.Store.Approved(sd.Key, d.Host, PosClientCert) {
			const reason = "a client certificate goes only to the host its key is bound to"
			e.cfg.Log.Warn("client certificate withheld", "reason", reason, "host_sha256", hashed(d.Host))
			if e.cfg.Strict {
				e.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "egress", Kind: "a client certificate toward a host its key isn't bound to; approve it on the console to allow",
					MarkerID: sd.Key, Dest: d.Host, Detail: "field " + PosClientCert})
			}
			e.cfg.Store.Queue(store.Approval{ID: sd.Key, Host: d.Host, Position: PosClientCert, Reason: reason})
			if err := e.cfg.Store.Flush(); err != nil {
				e.cfg.Log.Error("marker store flush failed", "err", err)
			}
			return none, nil
		}
		real := e.realPair(sd, d)
		if real == nil {
			return none, nil
		}
		// A server that names no issuer takes any (k3s's front listener
		// checks the certificate itself).
		if len(cri.AcceptableCAs) > 0 && !slices.ContainsFunc(cri.AcceptableCAs, func(dn []byte) bool { return bytes.Equal(dn, real.Leaf.RawIssuer) }) {
			e.cfg.Log.Warn("client certificate withheld", "reason", "the server doesn't ask for its issuer", "host_sha256", hashed(d.Host))
			return none, nil
		}
		e.cfg.Log.Info("client certificate presented", "host_sha256", hashed(d.Host))
		return real, nil
	}
}
