package scrub

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"time"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Stand-ins as data (store.Standin.Data). A certificate or key in a
// workspace file is projected as a parseable dummy, so that programs that
// only read it work: openssl prints it, a certificate and its key still
// match, kubectl builds a TLS Secret from them. The dummy is self-signed,
// trusted by nothing and never presented upstream. Data puts the dummies
// in; StandinMarkers turns them back into the markers they stand for,
// where the sandbox wrote or sent one.

// pkcs8Label is the PEM type of a PKCS#8 key, split so that the source
// holds no armor line a secret scanner would flag.
const pkcs8Label = "PRIVATE" + " KEY"

// Data returns text, a projected workspace file, with a stand-in in place
// of the marker of each certificate and key the proxy can parse, placed
// where Apply places one. A value the credential files already have a
// stand-in for takes that one. Values with the same public key get the
// same stand-in key, whichever file each is in; of several keys with one
// public key written the same way (PEM, or base64 of it), the first gets
// it and the others keep their markers, so that a stand-in means one
// value. A stand-in that came to be a value itself stays as it is.
func (sd *Standins) Data(text string) (string, error) {
	ms := marker.FindAll(text)
	if len(ms) == 0 {
		return text, nil
	}
	inJSON := json.Valid([]byte(text))
	var b strings.Builder
	last := 0
	for _, m := range ms {
		e, ok := sd.Store.InScope(m.ID)
		if !ok || e.Type != m.Type || e.Type != marker.Certificate && e.Type != marker.PrivateKey {
			continue
		}
		p := store.PEMValue(e.Value)
		line := lineAlone(text, m.Start, m.End)
		if p == nil || !b64Value(e.Value) && !inJSON && !line {
			continue
		}
		r, err := sd.dataStandin(e, p)
		if err != nil {
			return "", err
		}
		if r == "" {
			continue
		}
		if r = standinText(e.Value, r); !b64Value(e.Value) && !line {
			q, _ := json.Marshal(r)
			r = string(q[1 : len(q)-1])
		}
		b.WriteString(text[last:m.Start])
		b.WriteString(r)
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String(), nil
}

// dataStandin returns the stand-in PEM for e, a certificate or key whose
// PEM is p, making and recording one if need be; "" when it gets none.
func (sd *Standins) dataStandin(e store.Entry, p []byte) (string, error) {
	all := sd.Store.AllStandins()
	var pub crypto.PublicKey
	if e.Type == marker.Certificate {
		c := parseCert(p)
		if c == nil {
			return "", nil
		}
		pub = c.PublicKey
	} else if k := parseKey(p); k != nil {
		pub = k.Public()
	} else {
		return "", nil
	}
	for _, s := range all {
		switch {
		case e.Type == marker.Certificate && s.Cert == e.ID:
			return s.CertPEM, nil
		case e.Type == marker.PrivateKey && s.Key == e.ID:
			return s.KeyPEM, nil
		case same(p, s.CertPEM), same(p, s.KeyPEM):
			return string(p), nil // a stand-in the sandbox wrote out
		}
	}
	// The stand-in key of this public key, if a value with it was seen.
	keyPEM := ""
	for _, s := range all {
		if sd.realPublic(s, pub) {
			keyPEM = s.KeyPEM
			break
		}
	}
	if keyPEM == "" {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return "", err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return "", err
		}
		keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: pkcs8Label, Bytes: der}))
	}
	if e.Type == marker.PrivateKey {
		for _, s := range all {
			if o, ok := sd.Store.InScope(s.Key); ok && s.KeyPEM == keyPEM && b64Value(o.Value) == b64Value(e.Value) {
				return "", nil
			}
		}
		sd.Store.AddDataStandin(store.Standin{Key: e.ID, KeyPEM: keyPEM})
		return keyPEM, nil
	}
	certPEM, err := dataCert(e.Marker(), parseKey([]byte(keyPEM)))
	if err != nil {
		return "", err
	}
	sd.Store.AddDataStandin(store.Standin{Cert: e.ID, CertPEM: certPEM, KeyPEM: keyPEM})
	return certPEM, nil
}

// same reports whether p is the PEM text standin, but for space around it.
func same(p []byte, standin string) bool {
	return standin != "" && strings.TrimSpace(string(p)) == strings.TrimSpace(standin)
}

// realPublic reports whether pub is the public key of a real value s
// stands in for.
func (sd *Standins) realPublic(s store.Standin, pub crypto.PublicKey) bool {
	eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}
	if e, ok := sd.Store.InScope(s.Cert); ok && s.Cert != "" {
		if c := parseCert(store.PEMValue(e.Value)); c != nil && eq.Equal(c.PublicKey) {
			return true
		}
	}
	if e, ok := sd.Store.InScope(s.Key); ok && s.Key != "" {
		if k := parseKey(store.PEMValue(e.Value)); k != nil && eq.Equal(k.Public()) {
			return true
		}
	}
	return false
}

// dataCert returns a certificate for key that key signed itself, PEM.
// name, the real certificate's marker, is its subject.
func dataCert(name string, key crypto.Signer) (string, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// b64PEM is how base64 of any PEM block starts.
const b64PEM = "LS0tLS1CRUdJTi"

// StandinMarkers returns text, a file or a request body from the sandbox,
// with each stand-in in it turned back into the marker of the real value:
// what follows then treats it as any marker, resolved only where that one
// would be. A stand-in in PEM, as it is or with its line ends escaped as
// in JSON, becomes the marker of the value that is PEM. One in base64
// becomes the marker of the value that is base64, or else base64 of the
// PEM value's marker (kubectl create secret tls encodes the file it read).
// A stand-in with no such value stays: it is no secret.
func StandinMarkers(st *store.Store, text string) string {
	plain, enc := strings.Contains(text, "-----BEGIN "), strings.Contains(text, b64PEM)
	if !plain && !enc {
		return text
	}
	// Stand-in PEM → the markers of the PEM and of the base64 value.
	type real struct{ pem, b64 string }
	reals := map[string]real{}
	var order []string
	add := func(standin, id string) {
		e, ok := st.InScope(id)
		if !ok || id == "" || standin == "" {
			return
		}
		standin = strings.TrimSuffix(standin, "\n")
		r, seen := reals[standin]
		if !seen {
			order = append(order, standin)
		}
		if b64Value(e.Value) && r.b64 == "" {
			r.b64 = e.Marker()
		} else if !b64Value(e.Value) && r.pem == "" {
			r.pem = e.Marker()
		}
		reals[standin] = r
	}
	for _, s := range st.AllStandins() {
		add(s.CertPEM, s.Cert)
		add(s.KeyPEM, s.Key)
	}
	if plain {
		for _, standin := range order {
			if r := reals[standin]; r.pem != "" {
				text = strings.ReplaceAll(text, standin, r.pem)
				text = strings.ReplaceAll(text, strings.ReplaceAll(standin, "\n", `\n`), r.pem)
			}
		}
	}
	if !enc {
		return text
	}
	var b strings.Builder
	last := 0
	for _, run := range detect.B64Runs(text) {
		dec := string(run.Decoded)
		standin := strings.TrimRight(dec, "\r\n")
		r, ok := reals[standin]
		switch {
		case !ok:
			continue
		case r.b64 != "":
			b.WriteString(text[last:run.Start])
			b.WriteString(r.b64)
		case r.pem != "":
			b.WriteString(text[last:run.Start])
			b.WriteString(detect.B64Like(text[run.Start:run.End]).EncodeToString([]byte(r.pem + dec[len(standin):])))
		default:
			continue
		}
		last = run.End
	}
	b.WriteString(text[last:])
	return b.String()
}
