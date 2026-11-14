package scrub

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
// place. A CA certificate becomes the proxy CA; a client certificate and its
// key, found in the same file, become a dummy pair the proxy swaps for the
// real one. A key without its certificate stays a marker.
type Standins struct {
	CA    *ca.CA
	Store *store.Store
	// TrustCAs: the proxy trusts a CA certificate found for its own
	// connections, in the proxy CA's place. Only for credential files the
	// user mounts: a workspace file can come from a cloned repository, which
	// must not add trust anchors.
	TrustCAs bool
}

var b64Run = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

// markerSpot is a place in a scrubbed file that holds markers: a marker
// itself, or a base64 run whose decoded text holds some.
type markerSpot struct {
	start, end int
	text       string           // the marker, or the decoded text
	enc        *base64.Encoding // nil for a plain marker
}

// apply puts stand-ins where text, a scrubbed file, holds markers of
// certificates and keys. A stand-in is a multi-line PEM block, so it takes
// a marker's place only where the file stays valid: escaped in a JSON
// document, and elsewhere only where the marker is a line of its own (a PEM
// file, or the decoded text of a base64 value). Anywhere else the marker
// stays.
func (sd *Standins) apply(text string) (string, error) {
	inJSON := json.Valid([]byte(text))
	var spots []markerSpot
	placeable := map[string]bool{}
	for _, m := range marker.FindAll(text) {
		spots = append(spots, markerSpot{start: m.Start, end: m.End, text: text[m.Start:m.End]})
		if inJSON || lineAlone(text, m.Start, m.End) {
			placeable[m.ID] = true
		}
	}
	for _, r := range b64Run.FindAllStringIndex(text, -1) {
		run := text[r[0]:r[1]]
		dec, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(run, "="))
		if err != nil {
			continue
		}
		ms := marker.FindAll(string(dec))
		if len(ms) == 0 {
			continue
		}
		spots = append(spots, markerSpot{start: r[0], end: r[1], text: string(dec), enc: detect.B64Like(run)})
		for _, m := range ms {
			if lineAlone(string(dec), m.Start, m.End) {
				placeable[m.ID] = true
			}
		}
	}
	repl, err := sd.replacements(placeable)
	if err != nil || len(repl) == 0 {
		return text, err
	}
	slices.SortFunc(spots, func(a, b markerSpot) int { return a.start - b.start })
	var b strings.Builder
	last := 0
	for _, s := range spots {
		var out string
		if s.enc == nil {
			r, ok := repl[marker.FindAll(s.text)[0].ID]
			switch {
			case !ok:
				continue
			case inJSON:
				q, _ := json.Marshal(r)
				out = string(q[1 : len(q)-1])
			case lineAlone(text, s.start, s.end):
				out = r
			default:
				continue
			}
		} else {
			out = replaceLines(s.text, repl)
			if out == s.text {
				continue
			}
			out = s.enc.EncodeToString([]byte(out))
		}
		b.WriteString(text[last:s.start])
		b.WriteString(out)
		last = s.end
	}
	b.WriteString(text[last:])
	return b.String(), nil
}

// lineAlone reports whether text[s:e] is a line of its own.
func lineAlone(text string, s, e int) bool {
	return (s == 0 || text[s-1] == '\n') && (e == len(text) || text[e] == '\n' || text[e] == '\r')
}

// replaceLines replaces, in text, each marker with a replacement that is a
// line of its own.
func replaceLines(text string, repl map[string]string) string {
	var b strings.Builder
	last := 0
	for _, m := range marker.FindAll(text) {
		r, ok := repl[m.ID]
		if !ok || !lineAlone(text, m.Start, m.End) {
			continue
		}
		b.WriteString(text[last:m.Start])
		b.WriteString(r)
		last = m.End
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// replacements returns the stand-in, by marker ID, for each certificate and
// key among the markers that can take one, and records what the proxy needs
// for them: the real CA to trust, the dummy pair for the real one. A
// certificate pairs with a key only when both can take a stand-in, and a
// key with one certificate only: a second certificate on the same key
// (renewed next to the old one) keeps its marker.
func (sd *Standins) replacements(placeable map[string]bool) (map[string]string, error) {
	certs, keys := map[string]*x509.Certificate{}, map[string]crypto.Signer{}
	var ids []string
	for id := range placeable {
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
	slices.Sort(ids)
	repl := map[string]string{}
	paired := map[string]bool{}
	for _, id := range ids {
		c, ok := certs[id]
		if !ok {
			continue
		}
		if c.IsCA {
			repl[id] = pemText(sd.CA.CertPEM())
			if sd.TrustCAs {
				sd.Store.TrustUpstream(id)
			}
			continue
		}
		kid := matchingKey(c, keys, ids)
		if kid == "" || paired[kid] {
			continue
		}
		paired[kid] = true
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
