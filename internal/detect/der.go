package detect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
)

// minOwnNumber is how long, in bytes, a number in a certificate or a key is that
// no other has: a serial number, a key, a signature.
const minOwnNumber = 16

// hostTag is the tag of a host's name among the names that a certificate is for.
const hostTag = 2

// ownOf reports for each byte of v, a certificate or a key in base64, whether it
// writes what is its own: a long number, the name of its owner. What is between
// them stands in thousands of others: an algorithm, a length, a date, the name
// of who signed. pip brings the authorities of the whole web in one file
// (certifi/cacert.pem), and a piece of a project's certificate that isn't its
// own would be found in most of them. The public half of a key is none of its
// own either: it stands in a file for everybody. It returns nil if v can't be
// read.
func ownOf(v string) []bool {
	lo, hi := unarmored(v)
	var text []byte
	var at []int // where in v each character of text is
	for i := lo; i < hi; i++ {
		switch c := v[i]; {
		case c == '\\' && i+1 < hi && (v[i+1] == 'n' || v[i+1] == 'r'):
			i++
		case isAlnum(c) || c == '+' || c == '/':
			text, at = append(text, c), append(at, i)
		}
	}
	der, err := base64.RawStdEncoding.DecodeString(string(text))
	own := make([]bool, len(der))
	if err != nil || len(der) == 0 || !markOwn(der, own) {
		return nil
	}
	for _, open := range openParts(der) {
		if i := bytes.Index(der, open); i >= 0 {
			clear(own[i : i+len(open)])
		}
	}
	out := make([]bool, len(v))
	for i, p := range at { // six bits, of one byte or of two
		out[p] = own[i*6/8] && own[min((i*6+5)/8, len(own)-1)]
	}
	return out
}

// openParts returns what a certificate or a private key has that others show
// too: who signed it, which comes before the owner and can be the same, and the
// public half of its key.
func openParts(der []byte) [][]byte {
	if c, err := x509.ParseCertificate(der); err == nil {
		return [][]byte{c.RawIssuer, c.RawSubjectPublicKeyInfo}
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		key, err = x509.ParsePKCS1PrivateKey(der)
	}
	if err != nil {
		key, _ = x509.ParseECPrivateKey(der)
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k != nil {
			return [][]byte{k.N.Bytes()}
		}
	case *ecdsa.PrivateKey:
		if k != nil {
			if pub, err := k.PublicKey.ECDH(); err == nil {
				return [][]byte{pub.Bytes()}
			}
		}
	}
	return nil
}

// markOwn marks in own the long numbers and the names of the DER structures der.
// It reports whether all of der is such.
func markOwn(der []byte, own []bool) bool {
	for len(der) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(der, &v)
		if err != nil {
			return false
		}
		n := len(der) - len(rest)
		in := own[n-len(v.Bytes) : n]
		switch {
		case v.IsCompound:
			if !markOwn(v.Bytes, in) {
				return false
			}
		case v.Class == asn1.ClassContextSpecific && v.Tag == hostTag,
			v.Class == asn1.ClassUniversal && (v.Tag == asn1.TagUTF8String || v.Tag == asn1.TagPrintableString || v.Tag == asn1.TagIA5String):
			for i := range in {
				in[i] = true
			}
		case v.Class == asn1.ClassUniversal && (v.Tag == asn1.TagInteger || v.Tag == asn1.TagBitString || v.Tag == asn1.TagOctetString):
			// An extension, and a key in a structure that names its kind, are
			// structures in a string.
			skip := 0
			if v.Tag == asn1.TagBitString {
				skip = 1
			}
			nested := v.Tag != asn1.TagInteger && len(v.Bytes) > skip && (v.Bytes[skip] == 0x30 || v.Bytes[skip] == asn1.TagOctetString) && markOwn(v.Bytes[skip:], in[skip:])
			for i := range in {
				in[i] = nested && in[i] || !nested && len(in) >= minOwnNumber
			}
		}
		der, own = rest, own[n:]
	}
	return true
}
