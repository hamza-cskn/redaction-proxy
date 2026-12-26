// Package testkit builds test inputs at runtime and checks outputs for
// leaks, following the legacy proxy's test rules (its docs/testing.md).
// Test sources never hold literal secrets: agents read this repository
// through the proxy, which redacts them, and secret scanners flag them on
// push.
package testkit

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/jsontree"
)

// Key is a distinctive 36-character key body. On its own it is not a secret.
const Key = "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"

// PEM returns an armor line such as BEGIN PRIVATE KEY between five dashes.
func PEM(line string) string {
	d := strings.Repeat("-", 5)
	return d + line + d
}

// PrivateKey returns a private key block; kind is "" or a word such as "RSA".
func PrivateKey(kind, body string) string {
	label := "PRIVATE KEY"
	if kind != "" {
		label = kind + " " + label
	}
	return PEM("BEGIN "+label) + "\n" + body + "\n" + PEM("END "+label)
}

// B64URL is unpadded base64url, as JWTs use it.
func B64URL(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// JWT joins base64url header and payload JSON with a signature.
func JWT(header, payload, signature string) string {
	return B64URL(header) + "." + B64URL(payload) + "." + signature
}

// Entropy returns n distinctive alphanumeric characters for seed.
func Entropy(n int, seed uint64) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	x := seed*0x9E3779B97F4A7C15 + 0x2545F4914F6CDD1D
	b := make([]byte, n)
	for i := range b {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = alphabet[x%uint64(len(alphabet))]
	}
	return string(b)
}

// GitHub returns a classic GitHub token for seed.
func GitHub(seed uint64) string { return "ghp_" + Entropy(36, seed) }

// FindLeak returns an 8-character piece of secret that appears in text.
func FindLeak(text, secret string) (string, bool) {
	if len(secret) < 8 {
		return secret, secret != "" && strings.Contains(text, secret)
	}
	for i := 0; i+8 <= len(secret); i++ {
		if w := secret[i : i+8]; strings.Contains(text, w) {
			return w, true
		}
	}
	return "", false
}

// AssertNoLeak fails when text shares an 8-character piece with a secret.
func AssertNoLeak(t testing.TB, text, where string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if w, ok := FindLeak(text, s); ok {
			t.Fatalf("%s leaks %q", where, w)
		}
	}
}

// Signature returns a piece of the signature of the certificate cert, PEM or base64
// of that, for AssertNoLeak. What stands before it can be the same in any two: the
// dates, and the numbers of the algorithms.
func Signature(cert string) string { return cert[len(cert)-200 : len(cert)-160] }

// keyRE is the stand-in of a key (standin.Key); no made-up value looks like one.
var keyRE = regexp.MustCompile(`(?:facade|FACADE)[A-Za-z0-9]{6,}={0,2}`)

// KeyMarked is s with by in the place of each stand-in of a key.
func KeyMarked(s, by string) string { return keyRE.ReplaceAllLiteralString(s, by) }

var markerRE = regexp.MustCompile(`__redacted_([a-z0-9]+)_[0-9a-f]{32}__`)

// LegacyView rewrites markers and keys' stand-ins as the legacy proxy's marker names, so the
// legacy suite's expected outputs compare directly. Types the legacy proxy
// never redacted stay visible as [type].
func LegacyView(s string) string {
	return markerRE.ReplaceAllStringFunc(KeyMarked(s, "[REDACTED_API_KEY]"), func(m string) string {
		switch t := markerRE.FindStringSubmatch(m)[1]; t {
		case "password":
			return "REDACTED_PASSWORD"
		case "apikey", "token":
			return "[REDACTED_API_KEY]"
		case "jwt":
			return "[REDACTED_JWT]"
		case "privatekey":
			return "[REDACTED_PRIVATE_KEY]"
		case "ip":
			return "[REDACTED_IP]"
		default:
			return "[" + t + "]"
		}
	})
}

// Markers counts the markers in s.
func Markers(s string) int { return len(markerRE.FindAllStringIndex(s, -1)) }

// Stringify encodes v like JavaScript's JSON.stringify: compact, without
// HTML escaping.
func Stringify(v any) string {
	b, err := jsontree.Encode(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// NestedArgs wraps text the way tool arguments carry it: a JSON object whose
// arguments field is itself JSON.
func NestedArgs(text string) string {
	return Stringify(jsontree.Obj("arguments", Stringify(jsontree.Obj("content", text))))
}

var b64RunRE = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)

// AssertNoKeyMaterial fails when text, decoded every way a program could
// read it (base64 runs and PEM blocks, nested), shares random material
// with any of ders, a key's encodings (PKCS#1, PKCS#8, its private
// scalar): raw, in base64 or in hex. Every PEM block and its base64 start
// alike, so the comparison is on material from the middle.
func AssertNoKeyMaterial(t testing.TB, text, where string, ders ...[]byte) {
	t.Helper()
	views := []string{text}
	for i := 0; i < len(views) && len(views) < 256; i++ {
		for _, run := range b64RunRE.FindAllString(views[i], -1) {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
				if b, err := enc.DecodeString(run); err == nil {
					views = append(views, string(b))
					break
				}
			}
		}
		for rest := []byte(views[i]); ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			views = append(views, string(b.Bytes))
		}
	}
	all := strings.Join(views, "\n")
	for _, d := range ders {
		mid := func(b []byte) string { return string(b[len(b)/2 : len(b)/2+16]) }
		for _, s := range []string{mid(d), mid([]byte(base64.StdEncoding.EncodeToString(d))), mid([]byte(hex.EncodeToString(d)))} {
			if strings.Contains(all, s) {
				t.Fatalf("%s holds material of a real key", where)
			}
		}
	}
}
