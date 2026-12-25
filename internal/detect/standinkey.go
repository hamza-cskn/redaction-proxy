package detect

import (
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// A key's marker stops programs that look at the form of their keys when they start,
// so a key gets a stand-in of its form (standin.Key). What is a key, and no password
// or token, is said by the name it was found under and by how it looks. Both are in the
// store, so every place that shows the value shows it alike.

// longKey is the length from which it is a key's length that a program asks for, and no
// more its characters: 64 bytes, what HMAC-SHA512 wants at least.
const longKey = 64

var (
	keyCharsRE = re(`^[A-Za-z0-9+/_\-]+={0,2}$`)
	allHexRE   = re(`^(?:0x)?(?:[0-9a-f]+|[0-9A-F]+)$`)
	// prefixedRE is a token that says whose it is: sk_live_…, whsec_…, ghp_….
	prefixedRE = re(`^[a-z][a-z0-9]{1,9}[_\-]`)
	// longRE is a long key: one word, or a sentence. With a quote, a brace, a colon or
	// a semicolon it may be a document, an address or a connection string, and one word
	// with a dot in it a JWT.
	longRE = re(`^(?:[A-Za-z0-9+/_\-!?@#$%^&*()~]+={0,2}|[A-Za-z0-9.+/_\-!?@#$%^&*()~]+(?: [A-Za-z0-9.+/_\-!?@#$%^&*()~]+)+)$`)
)

// isKey reports whether e is the key of an application: by its name (keyNamed), and a
// value that is random, or as long as only keys are. One that reads as words or begins
// as a service's token does keeps its marker, which nobody takes for a value.
func isKey(e store.Entry) bool {
	v := e.Value
	if e.Rule == "vendor-key" || !keyNamed(e) || prefixedRE.MatchString(v) || asymmetric(v) || ownForm(v) {
		return false
	}
	switch {
	case len(v) >= longKey && longRE.MatchString(v):
		return entropy(v) >= 3
	case allHexRE.MatchString(v):
		return len(v) >= standin.KeyMinHex && entropy(v) >= 2.5
	}
	return len(v) >= standin.KeyMin && keyCharsRE.MatchString(v) && entropy(v) >= 3 &&
		strings.ContainsAny(v, "0123456789") && !readsAsText(v) && !slug(v)
}

// asymmetric reports whether v is a key pair's half, or a certificate, in base64: of its
// PEM, which has a stand-in of its own (package scrub), or of the bytes in that. Letters
// that only look alike are none to a program.
func asymmetric(v string) bool {
	return strings.HasPrefix(v, "LS0tLS1CRUdJTi") || ownOf(v) != nil // "-----BEGIN "
}

// KeyStandin returns the stand-in of the value with marker ID id if it is a key, making
// one the first time.
func (e *Engine) KeyStandin(id string) (string, bool) {
	if en, ok := e.store.Lookup(id); ok && isKey(en) {
		return standin.Key(e.store, id, en.Value)
	}
	return "", false
}

// nameRules are the rules that take a value for its name's sake, with keyRules, or for
// its file's. The others know a value by its form or as a part of another: a wallet's
// phrase, the numbers of a JWK, a line of a PEM block. Those have no use for a form alone.
var nameRules = words("secret-heavy-env secret-heavy-lone-key wary-setting")

// keyNamed reports whether e was found under the name of a key. A rule that goes by the
// name gives the type; what the search of the settings files declares has the name. A
// token stays one when only the sandbox may have called it a key.
func keyNamed(e store.Entry) bool {
	switch e.Type {
	case marker.APIKey, marker.PrivateKey:
		return keyRules[e.Rule] || nameRules[e.Rule] || keyName(EnglishName(e.Key))
	case marker.Declared:
		return keyName(EnglishName(e.Key))
	case marker.Token:
		return !e.Foreign && keyName(EnglishName(e.Key))
	}
	return false
}

// keyName reports whether name is a key's: one that keyType knows, or any other whose last
// word is a key or a salt (TOKEN_SYMMETRIC_KEY).
func keyName(name string) bool {
	if t, ok := keyType(name); ok {
		return t == marker.APIKey || t == marker.PrivateKey
	}
	toks := splitIdent(once(name))
	return len(toks) > 0 && (strings.HasSuffix(toks[len(toks)-1], "key") || toks[len(toks)-1] == "salt")
}

// ownForm reports whether v is a token by its form alone, whatever stands before it.
func ownForm(v string) bool {
	low := strings.ToLower(v)
	for i := range gitleaksRules() {
		r := &gitleaksRules()[i]
		if serviceRules()[r.name] {
			continue
		}
		for _, f := range r.apply(v, low, ProfileDefault, nil, nil) {
			if f.Start == 0 && f.End == len(v) {
				return true
			}
		}
	}
	return false
}
