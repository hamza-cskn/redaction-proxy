package uiface

import (
	"strings"

	"redactproxy/internal/marker"
)

const (
	markerHead = "__redacted_"
	maxType    = 20
	// maxMarker bounds the tail held back from a stream: the longest a
	// marker can be.
	maxMarker = len(markerHead) + maxType + 1 + 32 + 2
)

// holdFrom returns where s's tail could still grow into a marker; the text
// before it can be sent. A complete marker is not held.
func holdFrom(s string) int {
	whole := marker.FindAll(s)
	inside := func(i int) bool {
		for _, m := range whole {
			if i > m.Start && i < m.End {
				return true
			}
		}
		return false
	}
	for i := max(0, len(s)-maxMarker); i < len(s); i++ {
		if s[i] == '_' && !inside(i) && markerPrefix(s[i:]) {
			return i
		}
	}
	return len(s)
}

// markerPrefix reports whether t is a proper prefix of a marker:
// __redacted_<type>_<32 hex>__.
func markerPrefix(t string) bool {
	if len(t) <= len(markerHead) {
		return strings.HasPrefix(markerHead, t)
	}
	if !strings.HasPrefix(t, markerHead) {
		return false
	}
	rest := t[len(markerHead):]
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
