package scrub

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Standins gives scrubbed files working stand-ins for certificates and keys
// (store.Standin): a program parses them, so a marker can't take their
// place. A CA certificate becomes the proxy CA, which the proxy trusts the
// real one in place of; a client certificate and its key, found in the same
// file, become a dummy pair the proxy swaps for the real one. A key without
// its certificate stays a marker.
type Standins struct {
	CA    *ca.CA
	Store *store.Store
}

var b64Run = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

// markerSpot is a place in a scrubbed file that holds markers: a marker
// itself, or a base64 run whose decoded text holds some.
type markerSpot struct {
	start, end int
	text       string           // the marker, or the decoded text
	enc        *base64.Encoding // nil for a plain marker
	ids        []string
}

// apply puts stand-ins where text, a scrubbed file, holds markers of
// certificates and keys.
func (sd *Standins) apply(text string) (string, error) {
	var spots []markerSpot
	for _, m := range marker.FindAll(text) {
		spots = append(spots, markerSpot{start: m.Start, end: m.End, text: text[m.Start:m.End], ids: []string{m.ID}})
	}
	for _, r := range b64Run.FindAllStringIndex(text, -1) {
		run := text[r[0]:r[1]]
		enc := detect.B64Like(run)
		dec, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(run, "="))
		if err != nil {
			continue
		}
		ms := marker.FindAll(string(dec))
		if len(ms) == 0 {
			continue
		}
		s := markerSpot{start: r[0], end: r[1], text: string(dec), enc: enc}
		for _, m := range ms {
			s.ids = append(s.ids, m.ID)
		}
		spots = append(spots, s)
	}
	repl, err := sd.replacements(spots)
	if err != nil || len(repl) == 0 {
		return text, err
	}
	slices.SortFunc(spots, func(a, b markerSpot) int { return a.start - b.start })
	var b strings.Builder
	last := 0
	for _, s := range spots {
		out := s.text
		for _, m := range marker.FindAll(s.text) {
			if r, ok := repl[m.ID]; ok {
				out = strings.ReplaceAll(out, s.text[m.Start:m.End], r)
			}
		}
		if out == s.text {
			continue
		}
		if s.enc != nil {
			out = s.enc.EncodeToString([]byte(out))
		}
		b.WriteString(text[last:s.start])
		b.WriteString(out)
		last = s.end
	}
	b.WriteString(text[last:])
	return b.String(), nil
}

// replacements returns the stand-in, by marker ID, for each certificate and
// key among the markers of spots.
func (sd *Standins) replacements(spots []markerSpot) (map[string]string, error) {
	certs, keys := map[string]*x509.Certificate{}, map[string]crypto.Signer{}
	var ids []string
	for _, s := range spots {
		for _, id := range s.ids {
			if slices.Contains(ids, id) {
				continue
			}
			ids = append(ids, id)
			e, ok := sd.Store.InScope(id)
			if !ok {
				continue
			}
			switch e.Type {
			case marker.Certificate:
				if c := parseCert(e.Value); c != nil {
					certs[id] = c
				}
			case marker.PrivateKey:
				if k := parseKey(e.Value); k != nil {
					keys[id] = k
				}
			}
		}
	}
	slices.Sort(ids)
	repl := map[string]string{}
	for _, id := range ids {
		c, ok := certs[id]
		if !ok {
			continue
		}
		if c.IsCA {
			repl[id] = pemText(sd.CA.CertPEM())
			sd.Store.TrustUpstream(id)
			continue
		}
		kid := matchingKey(c, keys, ids)
		if kid == "" {
			continue
		}
		st, ok := sd.Store.Standin(id)
		if !ok || st.Key != kid {
			certPEM, keyPEM, err := sd.CA.ClientStandin(marker.Format(marker.Certificate, id))
			if err != nil {
				return nil, err
			}
			st = store.Standin{Cert: id, Key: kid, CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
			sd.Store.AddStandin(st)
		}
		repl[id], repl[kid] = pemText([]byte(st.CertPEM)), pemText([]byte(st.KeyPEM))
	}
	return repl, nil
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

// pemText is a PEM block as it takes a marker's place: the marker stood for
// the block without its final newline.
func pemText(b []byte) string { return strings.TrimSuffix(string(b), "\n") }

func parseCert(v string) *x509.Certificate {
	b, _ := pem.Decode([]byte(v))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c
}

func parseKey(v string) crypto.Signer {
	b, _ := pem.Decode([]byte(v))
	if b == nil {
		return nil
	}
	var k any
	var err error
	switch b.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(b.Bytes)
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	s, _ := k.(crypto.Signer)
	return s
}
