package leaf

import (
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
)

const (
	// MarkerHead is how every marker begins.
	MarkerHead = "__redacted_"
	maxType    = 20
	// maxMarker bounds the tail held back from a stream: the longest a
	// marker can be.
	maxMarker = len(MarkerHead) + maxType + 1 + 32 + 2
)

// HoldFrom returns where s's tail could still grow into a marker or the
// stand-in of an email address or a key; the text before it can be sent. A
// complete one is not held, but for a key's: the store alone knows its length.
func HoldFrom(s string) int {
	whole := marker.FindAll(s)
	inside := func(i int) bool {
		for _, m := range whole {
			if i > m.Start && i < m.End {
				return true
			}
		}
		return false
	}
	for i := max(0, len(s)-max(maxMarker, standin.KeyMax+len("0x%3D%3D"))); i < len(s); i++ {
		if s[i] == '_' && !inside(i) && markerPrefix(s[i:]) || wordStart(s, i) && standin.EmailPrefix(s[i:]) ||
			(wordStart(s, i) || len(s)-i >= len(standin.KeyHead)) && !inside(i) && standin.KeyPrefix(s[i:]) {
			return i
		}
	}
	return len(s)
}

// wordStart reports whether a word starts at s[i]: after no letter or
// digit, or after the letter of an escape in JSON ("\n"). An email
// address's stand-in begins with a letter many words end with.
func wordStart(s string, i int) bool {
	if i == 0 {
		return true
	}
	c := s[i-1] | 0x20
	return !(c >= 'a' && c <= 'z' || s[i-1] >= '0' && s[i-1] <= '9') || i > 1 && s[i-2] == '\\'
}

// markerPrefix reports whether t is a proper prefix of a marker:
// __redacted_<type>_<32 hex>__.
func markerPrefix(t string) bool {
	if len(t) <= len(MarkerHead) {
		return strings.HasPrefix(MarkerHead, t)
	}
	if !strings.HasPrefix(t, MarkerHead) {
		return false
	}
	rest := t[len(MarkerHead):]
	j := 0
	for j < len(rest) && (rest[j] >= 'a' && rest[j] <= 'z' || rest[j] >= '0' && rest[j] <= '9') {
		j++
	}
	if j == len(rest) {
		return j <= maxType
	}
	if j == 0 || j > maxType || rest[j] != '_' {
		return false
	}
	hex := rest[j+1:]
	k := 0
	for k < len(hex) && k < 32 && (hex[k] >= '0' && hex[k] <= '9' || hex[k] >= 'a' && hex[k] <= 'f') {
		k++
	}
	if k == len(hex) {
		return true
	}
	if k < 32 {
		return false
	}
	tail := hex[32:]
	return len(tail) < 2 && strings.HasPrefix("__", tail)
}
