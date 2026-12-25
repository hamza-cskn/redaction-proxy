package scrub

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"

	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Standins puts stand-ins in a scrubbed credential file the user mounts
// (store.Standin): a program parses a client certificate and checks that
// its key matches, so a marker can't take their place. A client
// certificate and its key, found in the same file, become a pair the proxy
// CA signed, which the proxy swaps for the real one. Anything else keeps
// its marker: a key without its certificate, a key in a form the proxy
// can't present, a CA certificate. Only markers are replaced, and only by
// what the proxy CA made, so no real material reaches the copy.
type Standins struct {
	CA    *ca.CA
	Store *store.Store
	// Peers are the other scrubbed credential files of the launch: a
	// certificate pairs with its key, by public key, though each is in a
	// file of its own (client.crt and client.key).
	Peers []string
}

// Apply returns text, a scrubbed file, with stand-ins in place of the
// markers of each client certificate and its key, and the pairs it placed.
// The key of a certificate may be in another file (Peers); either gets its
// half.
// A value kept as base64 (a kubeconfig's *-data field) takes the stand-in
// in base64, a token that fits wherever the marker stood. A PEM value
// takes a multi-line block, so only where the file stays valid: escaped in
// a JSON document, and elsewhere only where the marker is a line of its
// own. Anywhere else the marker stays.
func (sd *Standins) Apply(text string) (string, []store.Standin, error) {
	inJSON := json.Valid([]byte(text))
	ms := marker.FindAll(text)
	certs, keys := map[string]*x509.Certificate{}, map[string]crypto.Signer{}
	entries := map[string]store.Entry{}
	var ids []string
	here := map[string]bool{} // IDs with a marker in text
	for i, t := range append([]string{text}, sd.Peers...) {
		inJSON := json.Valid([]byte(t))
		for _, m := range marker.FindAll(t) {
			if i == 0 {
				here[m.ID] = true
			}
			e, ok := sd.Store.InScope(m.ID)
			if !ok || e.Type != m.Type || slices.Contains(ids, m.ID) {
				continue
			}
			p := store.PEMValue(e.Value)
			if p == nil || !b64Value(e.Value) && !inJSON && !lineAlone(t, m.Start, m.End) {
				continue
			}
			switch e.Type {
			case marker.Certificate:
				if c := parseCert(p); c != nil && !c.IsCA {
					certs[m.ID] = c
				}
			case marker.PrivateKey:
				if k := parseKey(p); k != nil {
					keys[m.ID] = k
				}
			}
			entries[m.ID] = e
			ids = append(ids, m.ID)
		}
	}
	slices.Sort(ids)
	// A key pairs with one certificate only, the one valid longest: another
	// on the same key (an expired one next to its renewal) keeps its marker.
	best := map[string]string{} // key ID → the certificate it pairs with
	for _, id := range ids {
		c, ok := certs[id]
		if !ok {
			continue
		}
		if kid := matchingKey(c, keys, ids); kid != "" {
			if cur, ok := best[kid]; !ok || c.NotAfter.After(certs[cur].NotAfter) {
				best[kid] = id
			}
		}
	}
	repl := map[string]string{}
	var placed []store.Standin
	for _, kid := range sortedKeys(best) {
		id := best[kid]
		if !here[id] && !here[kid] {
			continue // a pair of the other files
		}
		st, ok := sd.Store.Standin(id)
		if !ok || st.Key != kid {
			certPEM, keyPEM, err := sd.CA.ClientStandin(marker.Format(marker.Certificate, id))
			if err != nil {
				return "", nil, err
			}
			st = store.Standin{Cert: id, Key: kid, CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
			sd.Store.AddStandin(st)
		}
		repl[id], repl[kid] = standinText(entries[id].Value, st.CertPEM), standinText(entries[kid].Value, st.KeyPEM)
		placed = append(placed, st)
	}
	if len(repl) == 0 {
		return text, nil, nil
	}
	var b strings.Builder
	last := 0
	for _, m := range ms {
		r, ok := repl[m.ID]
		if !ok {
			continue
		}
		switch {
		case b64Value(entries[m.ID].Value), lineAlone(text, m.Start, m.End):
		case inJSON:
			q, _ := json.Marshal(r)
			r = string(q[1 : len(q)-1])
		default:
			continue
		}
		b.WriteString(text[last:m.Start])
		b.WriteString(r)
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String(), placed, nil
}

// b64Value reports whether a registered value is base64 rather than PEM.
func b64Value(v string) bool { return !strings.HasPrefix(v, "-----BEGIN ") }

// standinText is a stand-in PEM block as it takes the place of the marker
// for real, a registered value: in base64 where the value was, padded as
// it was, on one line though the value was wrapped over several;
// otherwise PEM without its final newline, as detection finds a block, on one
// line if the value was.
func standinText(real, p string) string {
	if b64Value(real) {
		return detect.B64Like(strings.Join(strings.Fields(real), "")).EncodeToString([]byte(p))
	}
	p = strings.TrimSuffix(p, "\n")
	if oneLine(real) {
		return strings.ReplaceAll(p, "\n", `\n`)
	}
	return p
}

// lineAlone reports whether text[s:e] is a line of its own.
func lineAlone(text string, s, e int) bool {
	return (s == 0 || text[s-1] == '\n') && (e == len(text) || text[e] == '\n' || text[e] == '\r')
}

// matchingKey returns the ID of the key in keys whose public half is c's.
func matchingKey(c *x509.Certificate, keys map[string]crypto.Signer, ids []string) string {
	pub, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return ""
	}
	for _, id := range ids {
		if k, ok := keys[id]; ok && pub.Equal(k.Public()) {
			return id
		}
	}
	return ""
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// parseCert returns the first certificate in p, PEM, when every block in p
// is a certificate: a leaf, perhaps followed by its issuers.
func parseCert(p []byte) *x509.Certificate {
	var leaf *x509.Certificate
	for rest := p; ; {
		b, r := pem.Decode(rest)
		if b == nil {
			if leaf == nil || strings.TrimSpace(string(rest)) != "" {
				return nil
			}
			return leaf
		}
		rest = r
		c, err := x509.ParseCertificate(b.Bytes)
		if b.Type != "CERTIFICATE" || err != nil {
			return nil
		}
		if leaf == nil {
			leaf = c
		}
	}
}

// parseKey returns the unencrypted key in p, PEM, in a form TLS presents
// (an encrypted one needs a passphrase the proxy doesn't have):
// PKCS#8, PKCS#1 or SEC 1. Other blocks may come with it (an EC key's
// parameters), but no certificate.
func parseKey(p []byte) crypto.Signer {
	var key crypto.Signer
	for rest := p; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE" || strings.Contains(b.Type, "ENCRYPTED") || len(b.Headers) > 0 {
			return nil
		}
		if k := parseKeyDER(b.Bytes); k != nil {
			if key != nil {
				return nil
			}
			key = k
		}
	}
	return key
}

func parseKeyDER(der []byte) crypto.Signer {
	var k any
	var err error
	if k, err = x509.ParsePKCS8PrivateKey(der); err != nil {
		if k, err = x509.ParsePKCS1PrivateKey(der); err != nil {
			if k, err = x509.ParseECPrivateKey(der); err != nil {
				return nil
			}
		}
	}
	s, _ := k.(crypto.Signer)
	return s
}
