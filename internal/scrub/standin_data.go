package scrub

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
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
// where Apply places one; one that is PEM on one line anywhere but in JSON. A value the credential files already have a
// stand-in for takes that one. Values with the same public key get the
// same stand-in key, whichever file each is in, and a public key gets the
// public half of it: what the sandbox signs with the one it checks with the
// other. Of several keys with one public key written the same way (PEM, or
// base64 of it), the first gets it and the others keep their markers, so
// that a stand-in means one value. A stand-in that came to be a value itself
// stays as it is.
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
		if !ok || e.Type != m.Type {
			continue
		}
		p := pemOf(e.Value)
		line := lineAlone(text, m.Start, m.End)
		switch {
		case p == nil, oneLine(e.Value) && inJSON: // there its \n would be \\n
			continue
		case !b64Value(e.Value) && !oneLine(e.Value) && !inJSON && !line:
			continue
		}
		t := keyType(e.Type, p)
		if !hasKey(t) {
			continue
		}
		r, err := sd.dataStandin(e, t, p)
		if err != nil {
			return "", err
		}
		if r == "" {
			continue
		}
		if r = standinText(e.Value, r); !b64Value(e.Value) && !oneLine(e.Value) && !line {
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

// oneLine reports whether v is PEM on one line, with the two characters \n where its
// lines end: a .env file has a key so, and a string in code.
func oneLine(v string) bool {
	return !b64Value(v) && strings.Contains(v, `\n`) && !strings.Contains(v, "\n")
}

// pemOf is store.PEMValue, for PEM on one line too.
func pemOf(v string) []byte {
	if oneLine(v) {
		v = strings.NewReplacer(`\r`, "", `\n`, "\n").Replace(v)
	}
	return store.PEMValue(v)
}

// keyType is t, the type of a value whose PEM is p, or what p says of one that was
// registered by its name (JWT_PRIVATE_KEY in .env) and not by its shape.
func keyType(t marker.Type, p []byte) marker.Type {
	if t != marker.Declared {
		return t
	}
	switch label, _, _ := strings.Cut(strings.TrimPrefix(string(p), "-----BEGIN "), "-----"); {
	case label == "CERTIFICATE":
		return marker.Certificate
	case strings.HasSuffix(label, pkcs8Label):
		return marker.PrivateKey
	case strings.HasSuffix(label, "PUBLIC KEY"):
		return marker.PublicKey
	}
	return t
}

// hasKey reports whether a value of type t can have a stand-in as data.
func hasKey(t marker.Type) bool {
	return t == marker.Certificate || t == marker.PrivateKey || t == marker.PublicKey
}

// publicOf returns the public key of a value of type t whose PEM is p: a certificate's,
// a private key's or the key itself. It reports false for one that can't be read. A
// certificate can have a public key of a kind that is not known here: nil.
func publicOf(t marker.Type, p []byte) (crypto.PublicKey, bool) {
	switch t {
	case marker.Certificate:
		if c := parseCert(p); c != nil {
			return c.PublicKey, true
		}
	case marker.PrivateKey:
		if k := parseKey(p); k != nil {
			return k.Public(), true
		}
	case marker.PublicKey:
		if k := parsePublic(p); k != nil {
			return k, true
		}
	}
	return nil, false
}

// parsePublic returns the public key in p, one PEM block, if its private half can sign:
// not the key of an exchange (X25519), nor a PGP block.
func parsePublic(p []byte) crypto.PublicKey {
	b, rest := pem.Decode(p)
	if b == nil || strings.TrimSpace(string(rest)) != "" {
		return nil
	}
	if k, err := x509.ParsePKCS1PublicKey(b.Bytes); err == nil {
		return k
	}
	k, _ := x509.ParsePKIXPublicKey(b.Bytes)
	switch k.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
		return k
	}
	return nil
}

// publicLike returns pub as PEM in the form of real, a public key's: under its label,
// and in PKCS#1 if that one is ("RSA PUBLIC KEY", as a rule).
func publicLike(real []byte, pub crypto.PublicKey) (string, error) {
	b, _ := pem.Decode(real)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if k, ok := pub.(*rsa.PublicKey); ok {
		if _, other := x509.ParsePKCS1PublicKey(b.Bytes); other == nil {
			der, err = x509.MarshalPKCS1PublicKey(k), nil
		}
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: der})), err
}

// newKey makes a key of the kind of pub, the public key of a real value: a program that
// signs with ES256 asks for one of that curve. An RSA key is one of 2048 bits, whatever
// the real one has, and so is the key of a kind that no key can be made of.
func newKey(pub crypto.PublicKey) (crypto.Signer, error) {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.GenerateKey(pub.Curve, rand.Reader)
	case ed25519.PublicKey:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	return rsa.GenerateKey(rand.Reader, 2048)
}

// privateLike returns key as PEM in the form of the key in real: PKCS#8, or the one that
// keys of its kind had before that, PKCS#1 ("RSA PRIVATE KEY") or SEC 1 ("EC PRIVATE
// KEY"). Not every program reads both. It is PKCS#8 when real holds no private key.
func privateLike(real []byte, key crypto.Signer) (string, error) {
	older := false
	for b, rest := pem.Decode(real); b != nil && !older; b, rest = pem.Decode(rest) {
		_, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		older = err != nil && parseKeyDER(b.Bytes) != nil
	}
	b := pem.Block{Type: pkcs8Label}
	var err error
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if older {
			b.Type, b.Bytes = "RSA "+pkcs8Label, x509.MarshalPKCS1PrivateKey(k)
		}
	case *ecdsa.PrivateKey:
		if older {
			b.Type = "EC " + pkcs8Label
			b.Bytes, err = x509.MarshalECPrivateKey(k)
		}
	}
	if b.Type == pkcs8Label {
		b.Bytes, err = x509.MarshalPKCS8PrivateKey(key)
	}
	return string(pem.EncodeToMemory(&b)), err
}

// dataStandin returns the stand-in PEM for e, a certificate or key, of type t,
// whose PEM is p, making and recording one if need be; "" when it gets none.
func (sd *Standins) dataStandin(e store.Entry, t marker.Type, p []byte) (string, error) {
	pub, ok := publicOf(t, p)
	if !ok {
		return "", nil
	}
	all := sd.Store.AllStandins()
	for _, s := range all {
		switch {
		case t == marker.Certificate && s.Cert == e.ID:
			return s.CertPEM, nil
		case t == marker.PrivateKey && s.Key == e.ID:
			return s.KeyPEM, nil
		case t == marker.PublicKey && s.Pub == e.ID:
			return s.PubPEM, nil
		case same(p, s.CertPEM), same(p, s.KeyPEM), same(p, s.PubPEM):
			return string(p), nil // a stand-in the sandbox wrote out
		}
	}
	// The stand-in key of this public key, if a value with it was seen.
	var key crypto.Signer
	for _, s := range all {
		if sd.realPublic(s, pub) {
			key = parseKey([]byte(s.KeyPEM))
			break
		}
	}
	var err error
	if key == nil {
		if key, err = newKey(pub); err != nil {
			return "", err
		}
	}
	keyPEM, err := privateLike(p, key)
	if err != nil {
		return "", err
	}
	// taken reports whether standin stands for another value already, id, that is
	// written as e is.
	taken := func(id, standin, mine string) bool {
		o, ok := sd.Store.InScope(id)
		return ok && standin == mine && b64Value(o.Value) == b64Value(e.Value)
	}
	switch t {
	case marker.PrivateKey:
		if slices.ContainsFunc(all, func(s store.Standin) bool { return taken(s.Key, s.KeyPEM, keyPEM) }) {
			return "", nil
		}
		sd.Store.AddDataStandin(store.Standin{Key: e.ID, KeyPEM: keyPEM})
		return keyPEM, nil
	case marker.PublicKey:
		pubPEM, err := publicLike(p, key.Public())
		if err != nil {
			return "", err
		}
		if slices.ContainsFunc(all, func(s store.Standin) bool { return taken(s.Pub, s.PubPEM, pubPEM) }) {
			return "", nil
		}
		sd.Store.AddDataStandin(store.Standin{Pub: e.ID, PubPEM: pubPEM, KeyPEM: keyPEM})
		return pubPEM, nil
	}
	certPEM, err := dataCert(e.Marker(), key)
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
	for _, v := range []struct {
		id string
		t  marker.Type
	}{{s.Cert, marker.Certificate}, {s.Key, marker.PrivateKey}, {s.Pub, marker.PublicKey}} {
		if e, ok := sd.Store.InScope(v.id); ok {
			if k, _ := publicOf(v.t, pemOf(e.Value)); k != nil && eq.Equal(k) {
				return true
			}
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
		add(s.PubPEM, s.Pub)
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
