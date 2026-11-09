package detect

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"strings"

	"redactproxy/internal/marker"
)

// Formats from the §10.2 table without a generic shape: credential file
// formats, age keys, JWK members and DER structures in base64.

func formatRules() []rule {
	return []rule{
		// .pgpass: host:port:database:user:password, one entry per line. The
		// host must hold a letter or a dot, so times like 12:30:45 don't match.
		{name: "pgpass", typ: marker.Password, prio: 72, keywords: []string{":"}, group: 1, check: notWildcard,
			re: re(`(?m)^(?:\*|[A-Za-z0-9_\-]*[A-Za-z.][A-Za-z0-9_.\-]*):(?:\*|\d{1,5}):(?:\*|[^:\s\\]+):(?:\*|[^:\s\\]+):((?:\\.|[^:\s\\])+)[ \t]*\r?$`)},
		// htpasswd and LDAP userPassword schemes.
		{name: "scheme-hash", typ: marker.PasswordHash, prio: 70, keywords: []string{"{"},
			re: re(`\{(?:S?SHA(?:256|384|512)?|S?MD5|CRYPT|PBKDF2(?:-SHA\d+)?)\}[A-Za-z0-9+/.$]{20,}={0,2}`)},
		// /etc/shadow with a traditional DES crypt hash (13 characters). Hashes
		// with a $id$ prefix are found by password-hash.
		{name: "shadow-des", typ: marker.PasswordHash, prio: 70, keywords: []string{":"}, group: 1,
			re: re(`(?m)^[a-z_][a-z0-9_.\-]*\$?:([./A-Za-z0-9]{13})(?::\d*){7}[ \t]*\r?$`)},
		// age identities and recipients (bech32).
		{name: "age-identity", typ: marker.PrivateKey, prio: 100, keywords: []string{"age-secret-key-1", "age-plugin-"},
			re: re(`AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}|AGE-PLUGIN-[A-Z0-9]+-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{20,}`)},
		{name: "age-recipient", typ: marker.PublicKey, prio: 95, keywords: []string{"age1"},
			re: re(`\bage1(?:[a-z0-9]+1)?[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{50,}\b`)},
		// DER in base64 (certificates, keys, PKCS#12), single-line or wrapped at
		// 64 or 76 columns. DER starts with a SEQUENCE (0x30), so its base64
		// starts with "M"; the candidate counts only if it parses.
		{name: "der-base64", prio: 100, match: matchDER,
			re: re(`\bM[A-Za-z0-9+/]{30,}={0,2}`)},
	}
}

func notWildcard(text string, s, e int) bool { return text[s:e] != "*" }

// matchDER extends a base64 candidate across wrapped lines and keeps it
// only if the bytes are a certificate, key or PKCS#12 bundle.
func matchDER(text string, m []int) (int, int, marker.Type, bool) {
	s, e := m[0], m[1]
	for w := e - s; (w == 64 || w == 76) && e < len(text); {
		next := e
		if text[next] == '\r' {
			next++
		}
		if next >= len(text) || text[next] != '\n' {
			break
		}
		next++
		end := next
		for end < len(text) && isStdB64(text[end]) {
			end++
		}
		for end < len(text) && text[end] == '=' {
			end++
		}
		if end == next {
			break
		}
		w, e = end-next, end
	}
	t, ok := derType(decodeWrapped(text[s:e]))
	return s, e, t, ok
}

func isStdB64(c byte) bool { return isAlnum(c) || c == '+' || c == '/' }

func decodeWrapped(s string) []byte {
	s = strings.NewReplacer("\r", "", "\n", "").Replace(s)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	if err != nil {
		return nil
	}
	return b
}

// derType reports what a DER structure holds. Only complete, well-formed
// structures count.
func derType(b []byte) (marker.Type, bool) {
	if len(b) < 24 || b[0] != 0x30 {
		return "", false
	}
	if _, err := x509.ParseCertificate(b); err == nil {
		return marker.Certificate, true
	}
	if _, err := x509.ParseCertificateRequest(b); err == nil {
		return marker.Certificate, true
	}
	if _, err := x509.ParsePKCS8PrivateKey(b); err == nil || isPKCS8(b) {
		return marker.PrivateKey, true
	}
	if _, err := x509.ParsePKCS1PrivateKey(b); err == nil {
		return marker.PrivateKey, true
	}
	if _, err := x509.ParseECPrivateKey(b); err == nil {
		return marker.PrivateKey, true
	}
	if _, err := x509.ParsePKIXPublicKey(b); err == nil {
		return marker.PublicKey, true
	}
	if _, err := x509.ParsePKCS1PublicKey(b); err == nil {
		return marker.PublicKey, true
	}
	if isPFX(b) {
		return marker.Certificate, true
	}
	return "", false
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// isPKCS8 recognizes a PKCS#8 PrivateKeyInfo whose algorithm Go can't parse.
func isPKCS8(b []byte) bool {
	var k struct {
		Version    int
		Algorithm  algorithmIdentifier
		PrivateKey []byte
	}
	rest, err := asn1.Unmarshal(b, &k)
	return err == nil && len(rest) == 0 && k.Version <= 1 && len(k.Algorithm.Algorithm) > 0 && len(k.PrivateKey) > 0
}

var (
	oidPKCS7Data       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

// isPFX recognizes a PKCS#12 PFX: version 3 and an authSafe of type data or
// signedData.
func isPFX(b []byte) bool {
	var p struct {
		Version  int
		AuthSafe struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
		}
		MacData asn1.RawValue `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(b, &p)
	return err == nil && len(rest) == 0 && p.Version == 3 &&
		(p.AuthSafe.ContentType.Equal(oidPKCS7Data) || p.AuthSafe.ContentType.Equal(oidPKCS7SignedData))
}

// JWK (RFC 7517): within an object with "kty", the private members are
// private key material and n, x, y are the public key (D-02). Objects are
// flat, so a brace-free match finds them.
var (
	jwkObjectRE = re(`\{[^{}]*"kty"\s*:\s*"(?:RSA|EC|OKP|oct)"[^{}]*\}`)
	jwkMemberRE = re(`"(d|p|q|dp|dq|qi|k|n|x|y)"\s*:\s*"([A-Za-z0-9_\-]{16,}={0,2})"`)
)

func jwkMembers(text string) []Finding {
	if !strings.Contains(text, `"kty"`) {
		return nil
	}
	var out []Finding
	for _, o := range jwkObjectRE.FindAllStringIndex(text, -1) {
		obj := text[o[0]:o[1]]
		for _, m := range jwkMemberRE.FindAllStringSubmatchIndex(obj, -1) {
			t := marker.PrivateKey
			switch obj[m[2]:m[3]] {
			case "n", "x", "y":
				t = marker.PublicKey
			}
			out = append(out, Finding{Start: o[0] + m[4], End: o[0] + m[5], Type: t, Rule: "jwk", prio: 100})
		}
	}
	return out
}
