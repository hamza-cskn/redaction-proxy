package alarm

import (
	"testing"

	"redactproxy/internal/marker"
)

// A known value in clear is an alarm when its type is random, a notice
// when the sandbox could hold the same value by chance.
func TestInClear(t *testing.T) {
	for _, typ := range []marker.Type{marker.IP, marker.Hostname} {
		if InClear(typ) != Notice {
			t.Errorf("%s: want a notice", typ)
		}
	}
	for _, typ := range []marker.Type{marker.Password, marker.PasswordHash, marker.PrivateKey, marker.PublicKey, marker.APIKey,
		marker.Token, marker.JWT, marker.Certificate, marker.Email, marker.Phone, marker.Name, marker.Address, marker.Card,
		marker.IBAN, marker.NationalID, marker.Declared, ""} {
		if InClear(typ) != Alarm {
			t.Errorf("%s: want an alarm", typ)
		}
	}
}
