package leaf

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
)

func TestHoldFrom(t *testing.T) {
	mk := marker.Format(marker.Token, strings.Repeat("ab", 16))
	for _, c := range []struct {
		s    string
		hold int // characters held back
	}{
		{"plain text", 0}, {"x_", 1}, {"x __red", 5}, {"x " + mk[:20], 20}, {"x " + mk[:len(mk)-1], len(mk) - 1},
		{"x " + mk, 0}, {"x __redacted_toKen", 0}, {"snake_case_name", 0},
	} {
		if got := len(c.s) - HoldFrom(c.s); got != c.hold {
			t.Errorf("%q: held %d, want %d", c.s, got, c.hold)
		}
	}
}
