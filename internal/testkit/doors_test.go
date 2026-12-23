package testkit

import (
	"fmt"
	"testing"
)

// The number of a marker is no value, though it can have the digits of one.
func TestDoorShows(t *testing.T) {
	d := Door{Kind: Kind{Name: "a PIN", Key: "pin", Value: fmt.Sprint(40064)}}
	mk := "__redacted_password_56247d7ee662ad3afa60434" + d.Value + "660c__"
	for text, want := range map[string]bool{"PIN=" + mk + "\n": false, "PIN=" + mk + "\nLEVEL=" + d.Value + "\n": true, "PIN=" + d.Value: true, "PIN=": false} {
		if d.Shows(text) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
}
