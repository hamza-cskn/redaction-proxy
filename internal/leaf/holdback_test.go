package leaf

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
)

func TestHoldFrom(t *testing.T) {
	mk := marker.Format(marker.Token, strings.Repeat("ab", 16))
	mail := "e0123456789ab@" + standin.EmailDomain
	enc := strings.Replace(mail, "@", "%40", 1)
	for _, c := range []struct {
		s    string
		hold int // characters held back
	}{
		{"plain text", 0}, {"x_", 1}, {"x __red", 5}, {"x " + mk[:20], 20}, {"x " + mk[:len(mk)-1], len(mk) - 1},
		{"x " + mk, 0}, {"x __redacted_toKen", 0}, {"snake_case_name", 0},
		{"x " + mail[:1], 1}, {"x " + mail[:13], 13}, {"x " + mail[:14], 14}, {"x " + mail[:len(mail)-1], len(mail) - 1}, {mail[:20], 20},
		{"to=" + enc[:14], 14}, {"to=" + enc[:len(enc)-1], len(enc) - 1}, {"<E0123456789AB@Redacted", 22}, {`"a\n` + mail[:20], 20},
		{"x " + mail, 0}, {"to=" + enc, 0}, {"some code", 0}, {"the end", 0}, {"x " + mail[:13] + "/", 0}, {"e@redacted", 0},
		{"x fac", 3}, {"K=facade12Ab", 10}, {"K=FACADE12AB", 10}, {"0xfacade12", 10}, {"xyfacade12", 8}, {"xyfac", 0}, {"facade12Ab ", 0}, {"facade12-b", 0},
		{"facade" + strings.Repeat("a", 300), 0}, {"a leaf", 0}, {"K=facade12Ab%3", 12},
	} {
		if got := len(c.s) - HoldFrom(c.s); got != c.hold {
			t.Errorf("%q: held %d, want %d", c.s, got, c.hold)
		}
	}
}
