// Package marker creates and recognizes redaction markers of the form
// __redacted_<type>_<hexid>__ (design §4, D-10, D-12).
package marker

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
)

// IDLen is the length of a marker ID in hex characters (128 bits).
const IDLen = 32

// Type is a marker type: lowercase letters and digits only, never "_".
type Type string

// The type vocabulary (D-60).
const (
	Password     Type = "password"
	PasswordHash Type = "passwordhash"
	PrivateKey   Type = "privatekey"
	PublicKey    Type = "publickey"
	APIKey       Type = "apikey"
	Token        Type = "token"
	JWT          Type = "jwt"
	Certificate  Type = "certificate"
	IP           Type = "ip"
	Hostname     Type = "hostname"
	Email        Type = "email"
	Phone        Type = "phone"
	Name         Type = "name"
	Address      Type = "address"
	Card         Type = "card"
	IBAN         Type = "iban"
	NationalID   Type = "nationalid"
	Declared     Type = "declared"
)

var personal = map[Type]bool{
	Email: true, Phone: true, Name: true, Address: true,
	Card: true, IBAN: true, NationalID: true,
}

// Personal reports whether t is personal data, which is never de-redacted (R6).
func (t Type) Personal() bool { return personal[t] }

var typeRE = regexp.MustCompile(`^[a-z0-9]+$`)

// Valid reports whether t can appear in a marker.
func (t Type) Valid() bool { return typeRE.MatchString(string(t)) }

// Pattern matches a marker anywhere in text, even glued to surrounding text.
// Group 1 is the type, group 2 the ID.
var Pattern = regexp.MustCompile(`__redacted_([a-z0-9]+)_([0-9a-f]{32})__`)

// Format returns the marker for a type and ID.
func Format(t Type, id string) string {
	return "__redacted_" + string(t) + "_" + id + "__"
}

// Minter derives marker IDs from values with a keyed HMAC.
type Minter struct{ key []byte }

// NewMinter returns a Minter using key, which must be at least 32 bytes.
func NewMinter(key []byte) (*Minter, error) {
	if len(key) < 32 {
		return nil, errors.New("marker: HMAC key must be at least 32 bytes")
	}
	return &Minter{key: append([]byte(nil), key...)}, nil
}

// ID returns the 128-bit ID of value as 32 lowercase hex characters.
// The same value always gets the same ID (N1).
func (m *Minter) ID(value string) string {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil)[:IDLen/2])
}

// Match is a marker found in text.
type Match struct {
	Start, End int
	Type       Type
	ID         string
}

// FindAll returns every marker in s, in order.
func FindAll(s string) []Match {
	idx := Pattern.FindAllStringSubmatchIndex(s, -1)
	out := make([]Match, 0, len(idx))
	for _, m := range idx {
		out = append(out, Match{Start: m[0], End: m[1], Type: Type(s[m[2]:m[3]]), ID: s[m[4]:m[5]]})
	}
	return out
}
