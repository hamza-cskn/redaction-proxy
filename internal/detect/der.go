package detect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"slices"
	"strings"
)

// minOwnNumber is how long, in bytes, a number in a certificate or a key is that
// no other has: a serial number, a key, a signature.
const minOwnNumber = 16

// hostTag is the tag of a host's name among the names that a certificate is for.
const hostTag = 2

// signerTag is the tag of who signed, where a certificate says with which key (RFC 5280,
// 4.2.1.1). The serial number behind it has the tag of a host's name.
const signerTag = 1

// ownOf reports for each byte of v, a certificate or a key in base64, whether it writes what is
// its own: a long number, the name of its owner. What is between them stands in thousands of
// others, such as the authorities that pip brings: an algorithm, a length, a date, the name of
// who signed. The public half of a key is none of its own either: it stands in a file for
// everybody. It returns nil if v can't be read.
func ownOf(v string) []bool {
	der, at := derOf(v)
	own := make([]bool, len(der))
	if len(der) == 0 || !markOwn(der, own) {
		return nil
	}
	for _, open := range openParts(der) {
		if i := bytes.Index(der, open); i >= 0 {
			clear(own[i : i+len(open)])
		}
	}
	return ownText(v, own, at)
}

// ownOfCut is ownOf for a certificate or a key that is cut off, as the invalid one of
// a test is: only its long numbers are its own. Which name is the owner's and which
// that of who signed can't be told of a part. nil: v is no such beginning.
func ownOfCut(v string) []bool {
	der, at := derOf(v)
	var h asn1.RawValue
	if _, err := asn1.Unmarshal(append(slices.Clone(der), make([]byte, maxCut)...), &h); err != nil || !h.IsCompound || len(h.FullBytes) <= len(der) {
		return nil
	}
	whole := append(slices.Clone(der), make([]byte, len(h.FullBytes)-len(der))...)
	for n := len(der); n > 0 && n > len(der)-maxHead; n-- {
		clear(whole[n:]) // the cut can go through a structure's head
		own := make([]bool, len(whole))
		if markNumbers(whole, own, false) {
			return ownText(v, own[:len(der)], at)
		}
	}
	return nil
}

// maxCut is how many bytes can be missing from a certificate that is cut off.
const maxCut = 1 << 14

// maxHead is how long the tag and the length of a structure in one are, in bytes.
const maxHead = 5

// algorithmNames are how certificates and keys name what they are made with, in base64 at
// each of its three places: RSA, alone and with SHA-1, 256, 384 and 512, and the curves
// P-256 and P-384, alone and with the same.
var algorithmNames = func() (out []string) {
	rsa, ec := "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01", "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06"
	names := []string{"\x30\x13" + ec + "\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", "\x30\x10" + ec + "\x05\x2b\x81\x04\x00\x22"}
	for _, with := range []string{"\x01", "\x05", "\x0b", "\x0c", "\x0d"} {
		names = append(names, rsa+with+"\x05\x00")
	}
	for _, with := range []string{"\x02", "\x03", "\x04"} {
		names = append(names, "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03"+with)
	}
	for _, n := range names {
		for off := range 3 {
			out = append(out, b64Embedded(n, off))
		}
	}
	return out
}()

// algorithmName reports whether s is a piece of an algorithm's name.
func algorithmName(s string) bool {
	return slices.ContainsFunc(algorithmNames, func(a string) bool { return strings.Contains(a, s) })
}

// derOf returns the bytes that v writes in base64, none if it is none, and where in v
// each character of it is.
func derOf(v string) (der []byte, at []int) {
	lo, hi := unarmored(v)
	var text []byte
	for i := lo; i < hi; i++ {
		switch c := v[i]; {
		case c == '\\' && i+1 < hi && (v[i+1] == 'n' || v[i+1] == 'r'):
			i++
		case isAlnum(c) || c == '+' || c == '/':
			text, at = append(text, c), append(at, i)
		}
	}
	der, err := base64.RawStdEncoding.DecodeString(string(text))
	if err != nil {
		return nil, nil
	}
	return der, at
}

// ownText carries own, of the bytes that v writes, over to the characters of v at at.
func ownText(v string, own []bool, at []int) []bool {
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
func markOwn(der []byte, own []bool) bool { return markNumbers(der, own, true) }

// markNumbers is markOwn for a structure that can be cut off, with zeros for the rest,
// and marks the names only if names says so.
func markNumbers(der []byte, own []bool, names bool) bool {
	signer := false // what comes next is the serial number of who signed, no host
	for len(der) > 0 {
		if der[0] == 0 && !names {
			return true // no structure begins so: behind the cut
		}
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(der, &v)
		if err != nil {
			return false
		}
		n := len(der) - len(rest)
		in := own[n-len(v.Bytes) : n]
		switch {
		case v.IsCompound:
			if !markNumbers(v.Bytes, in, names) {
				return false
			}
		case v.Class == asn1.ClassContextSpecific && v.Tag == hostTag,
			v.Class == asn1.ClassUniversal && (v.Tag == asn1.TagUTF8String || v.Tag == asn1.TagPrintableString || v.Tag == asn1.TagIA5String):
			for i := range in {
				in[i] = names
			}
			if !signer {
				clear(in[len(in)-len(openEnding(v.Bytes)):])
			}
		case v.Class == asn1.ClassUniversal && (v.Tag == asn1.TagInteger || v.Tag == asn1.TagBitString || v.Tag == asn1.TagOctetString):
			// An extension, and a key in a structure that names its kind, are
			// structures in a string.
			skip := 0
			if v.Tag == asn1.TagBitString {
				skip = 1
			}
			nested := v.Tag != asn1.TagInteger && len(v.Bytes) > skip && (v.Bytes[skip] == 0x30 || v.Bytes[skip] == asn1.TagOctetString) && markNumbers(v.Bytes[skip:], in[skip:], names)
			for i := range in {
				in[i] = nested && in[i] || !nested && len(in) >= minOwnNumber
			}
		}
		signer = v.Class == asn1.ClassContextSpecific && v.Tag == signerTag && v.IsCompound
		der, own = rest, own[n:]
	}
	return true
}

// openHostRE is the name of a host, or of all hosts below one, with an ending that is
// reserved for everybody. A shorter one than these fills no piece, and one that is not
// here can say whose the host is.
var openHostRE = re(`(?i)^(?:\*\.)?` + hostLabel + `+(internal|example|invalid|localhost|localdomain)$`)

// openEnding returns the end of name that is none of its own: "internal" at the end of a
// host's name, and the algorithm behind it, are in the certificates of others as well. Of
// any other text all is its own.
func openEnding(name []byte) []byte {
	if m := openHostRE.FindSubmatch(name); m != nil {
		return m[1]
	}
	return nil
}
