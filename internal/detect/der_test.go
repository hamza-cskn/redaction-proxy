package detect

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
)

// signingCert returns a certificate that signs others, as every list of the
// web's authorities has them, and its key in PEM.
func signingCert(t *testing.T, name string, key crypto.Signer) (cert, private string) {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 158))
	return signingCertNo(t, serial, name, key)
}

// signingCertNo is signingCert with the serial number.
func signingCertNo(t *testing.T, serial *big.Int, name string, key crypto.Signer) (cert, private string) {
	t.Helper()
	common := name + " Root"
	if strings.Contains(name, ".") {
		common = name
	}
	c := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{Country: []string{"US"}, Organization: []string{name}, CommonName: common},
		DNSNames:  []string{"db1." + strings.ToLower(strings.ReplaceAll(name, " ", "-")) + ".internal"},
		NotBefore: time.Unix(1.7e9, 0), NotAfter: time.Unix(2.1e9, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return certBlock("CERTIFICATE", der), certBlock("PRIVATE KEY", pk)
}

// A sandbox that installed a virtual environment wrote pip's list of public
// authorities (certifi/cacert.pem), and 318 pieces of it were taken for pieces
// of the certificates of the project's tests (pgbouncer/pgbouncer): what says
// that a key is one of RSA with 4096 bits, that a certificate may sign others.
func TestPartialSkipsWhatAllCertificatesHave(t *testing.T) {
	made := func(name string) (certs, keys []string) {
		one, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		two, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []crypto.Signer{one, two} {
			c, p := signingCert(t, name, k)
			certs, keys = append(certs, c), append(keys, p)
		}
		return certs, keys
	}
	certs, keys := made("Acme Tools")
	others, _ := made("Public Trust")
	for name, br := range map[string]string{"lines": "\n", "one line": `\n`, "CRLF": "\r\n"} {
		e, st := newEngine(t, Config{})
		learn := func(v string, typ marker.Type) {
			if _, err := st.Register(strings.ReplaceAll(v, "\n", br), typ, fromFile); err != nil {
				t.Fatal(err)
			}
		}
		for i := range certs {
			learn(certs[i], marker.Certificate)
			learn(keys[i], marker.PrivateKey)
		}
		known := e.knownValues()
		for _, o := range others {
			for _, f := range known.find(o) {
				t.Errorf("%s: %q of another certificate is taken for a piece of %s", name, o[f.Start:f.End], f.Type)
			}
		}

		// What is a key's own is found, one line of it as well: all of an RSA
		// key behind its public half, the first line of an EC key. Of a
		// certificate the serial number and the signature.
		found := func(what, v string, from, to int) {
			l := strings.Split(v, "\n")
			l = l[1 : len(l)-1]
			for _, l := range l[from:min(to, len(l))] {
				if len(l) > 40 && len(known.find(l)) == 0 {
					t.Errorf("%s: a line of %s is not found: %q", name, what, l)
				}
			}
		}
		found("an RSA key", keys[0], 6, 99)
		found("an EC key", keys[1], 0, 2)
		for i, rest := range []int{5, 1} {
			found("a certificate", certs[i], 0, 1)
			found("a certificate", certs[i], strings.Count(certs[i], "\n")-1-rest, 99)
		}
	}
	// No structure of DER, a piece of any place is one.
	for _, v := range []string{"", "MIIE", certs[0][:200] + "\n", strings.Replace(keys[0], "A", "%", 3), strings.Repeat("MIIEvQIBADANBgkqhkiG9w0B", 9)} {
		if ownOf(v) != nil {
			t.Errorf("%.40q is read as a certificate", v)
		}
	}
}

// "internal" at the end of a host's name, with the algorithm behind it, was a piece of the
// one certificate where the pieces fell so: that hangs on how long its serial number is. The
// name can be the owner's as well as one of those that the certificate is for.
func TestPartialSkipsWhereHostsEnd(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, names := range [][2]string{{"Acme Tools", "Public Trust"}, {"a7.acme-tools.internal", "b.public-trust.internal"}} {
		theirs, _ := signingCertNo(t, big.NewInt(0x5b), names[1], other)
		for bytes := range 20 {
			serial := new(big.Int).Lsh(big.NewInt(0x41), uint(8*bytes))
			cert, _ := signingCertNo(t, serial, names[0], key)
			e, st := newEngine(t, Config{})
			if _, err := st.Register(cert, marker.Certificate, fromFile); err != nil {
				t.Fatal(err)
			}
			for _, f := range e.knownValues().find(theirs) {
				t.Errorf("serial number of %d bytes: %q of another certificate is taken for a piece of this one", bytes+1, theirs[f.Start:f.End])
			}
		}
	}
}

// A program has a certificate in one string, and each of its lines is known alone and
// can't be read (n8n-io/n8n, packages/cli/test/integration/saml/sample-metadata.ts). The
// name of the algorithm in one of them was found in a recorded answer, and then in every
// other certificate of the project.
func TestAlgorithmIsNoPieceOfALine(t *testing.T) {
	const line = "Qw7nXk2fVb9sLd4hTj6mRc8pYg3zzANBgkqhkiG9w0BAQsFAAOCAgEAx7Qp2LmV"
	const other = "see Kf3mZt8Rw1Yc5VbNANBgkqhkiG9w0BAQsFAAOCAgEAk9Tg4HsWe2Lp6Dxo there"
	for _, mode := range []bool{false, true} {
		e, st := newEngine(t, Config{Paranoid: mode})
		if _, err := st.Register(line, marker.Certificate, fromFile); err != nil {
			t.Fatal(err)
		}
		if got := shownIn(t, e, "", other); !mode && got != other {
			t.Errorf("another certificate's line became %q", got)
		}
		for _, piece := range []string{line, line[:28], line[40:]} {
			if got := shownIn(t, e, "", "see "+piece+" there"); strings.Contains(got, piece) {
				t.Errorf("paranoid %v shows %q", mode, piece)
			}
		}
	}
}

// A test has a certificate that is cut off after its second line and must be refused
// (plausible/analytics). It can't be read as a whole, and "signed with RSA and SHA-256"
// counted as its own: 76 of the 120 authorities that Debian lists had it, and castore's
// cacerts.pem was written with markers, so no program trusted anybody.
func TestCutCertificateIsNoPieceOfOthers(t *testing.T) {
	key := func() crypto.Signer {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	cert, private := signingCert(t, "Acme Tools", key())
	other, otherKey := signingCert(t, "Acme Tools", key())
	cut := func(pem string, lines int) string { return strings.Join(strings.Split(pem, "\n")[:1+lines], "\n") }
	for _, mode := range []bool{false, true} {
		e, st := newEngine(t, Config{Paranoid: mode})
		learn := func(v string, typ marker.Type) {
			if _, err := st.Register(v, typ, fromFile); err != nil {
				t.Fatal(err)
			}
		}
		for lines := 1; lines < 12; lines++ {
			learn(strings.ReplaceAll(cut(cert, lines), "\n", "\n        "), marker.Certificate)
		}
		learn(cut(private, 12), marker.PrivateKey)
		known := e.knownValues()
		if !mode {
			for _, o := range []string{other, otherKey} {
				for _, f := range known.find(o) {
					t.Errorf("%q of another one is taken for a piece of %s", o[f.Start:f.End], f.Type)
				}
			}
		}
		// Its serial number and the key that it is for, and all of the private key behind
		// its public half, are found line by line.
		for what, l := range map[string]string{"the certificate's first line": strings.Split(cert, "\n")[1],
			"a line of the private key": strings.Split(private, "\n")[8]} {
			if len(known.find("see "+l+" there")) == 0 {
				t.Errorf("paranoid %v: %s is not found", mode, what)
			}
		}
		if shown := shownIn(t, e, "", "see "+strings.Split(cert, "\n")[2]+" there"); mode && strings.Contains(shown, strings.Split(cert, "\n")[2]) {
			t.Errorf("paranoid shows the second line: %q", shown)
		}
	}
}

// A name that has a dot is no host's for that: all of it is hidden where a piece of the
// certificate with nothing but the name stands. Of a host's, only an ending that
// everybody can have is shown.
func TestPartialHidesTheOwnersName(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]string{
		"vault.k7Qm2Xv9Lp4Rt8Wz3Bn6HcYd5Fg1Js0":               "",
		"J.P.Morgan-Project-Falcon-Acquisition-Of-Initech":    "",
		"Acme Tools Secret Project Falcon":                    "",
		"https://id.example/8f14e45fceea167a5a36dedd4bea2543": "",
		"svc@corp.projectfalconacquisition":                   "",
		"db1.projectfalcon":                                   "",
		"Project Falcon Of Initech.internal":                  "",
		"svc@projectfalconacquisition.internal":               "",
		"a7.acme-tools.internal":                              "internal",
		"*.projectfalcon.localdomain":                         "localdomain",
	} {
		for bytes := range 3 { // the name's place in the base64
			c := &x509.Certificate{SerialNumber: new(big.Int).Lsh(big.NewInt(0x41), uint(8*bytes)), Subject: pkix.Name{CommonName: name},
				NotBefore: time.Unix(1.7e9, 0), NotAfter: time.Unix(2.1e9, 0)}
			signer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Some CA"}, NotBefore: c.NotBefore, NotAfter: c.NotAfter}
			der, err := x509.CreateCertificate(rand.Reader, c, signer, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			v := base64.StdEncoding.EncodeToString(der)
			e, st := newEngine(t, Config{})
			if _, err := st.Register(v, marker.Certificate, fromFile); err != nil {
				t.Fatal(err)
			}
			at := strings.Index(string(der), name)
			start, end := (at*8+5)/6, (at+len(name)-len(open))*8/6 // the characters that only the name is in
			from := (at - 8) * 8 / 6
			hidden := make([]bool, len(v))
			for _, f := range e.knownValues().find(v[from : (at+len(name)+8)*8/6]) {
				for i := f.Start; i < f.End; i++ {
					hidden[from+i] = true
				}
			}
			if i := slices.Index(hidden[start:end], false); i >= 0 {
				t.Errorf("%s, serial number of %d bytes: the name shows from its character %d on in base64", name, bytes+1, i)
			}
		}
	}
}

// Where a certificate says which one it was signed with, the serial number of that one has
// the tag of a host's name. It is a number, whatever its bytes read as.
func TestSignersNumberIsNoHost(t *testing.T) {
	const number = "projectfalcon.internal"
	field := func(tag byte, v string) string { return string([]byte{tag, byte(len(v))}) + v }
	for what, tc := range map[string]struct {
		der  string
		open int
	}{
		"who signed": {field(0x30, field(0x80, "the key's sign")+field(0xa1, field(0x82, "ca.example"))+field(0x82, number)), 0},
		"a host":     {field(0x30, field(0x81, "jo@acme.example")+field(0x82, number)), len("internal")},
	} {
		own := make([]bool, len(tc.der))
		if !markOwn([]byte(tc.der), own) {
			t.Fatalf("%s: not read", what)
		}
		shown := 0
		for _, is := range own[len(own)-len(number):] {
			if !is {
				shown++
			}
		}
		if shown != tc.open {
			t.Errorf("%s: %d bytes are not its own, want %d", what, shown, tc.open)
		}
	}
}
