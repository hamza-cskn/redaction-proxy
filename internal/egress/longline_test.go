package egress

import (
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A log that is followed goes on line by line. A line that hadn't ended after 64 KiB, such
// as a request in JSON, went on up to its last byte but one, wherever that was. In a value,
// the sandbox read the value's head, also of one that the store knows. Where the pieces end
// the network decides, so the sandbox asks for the log again and again.
func TestLongLineIsCutInAValue(t *testing.T) {
	const lineMaxHold = 64 << 10
	pol, err := gateway.ParsePolicy(allowAll)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Repeat("the shop is open ", 4000)
	for _, c := range []struct {
		name, before, value string
		known               bool
	}{
		{"a token", "token ", testkit.GitHub(9), false},
		{"a password", `{"password": "`, testkit.Entropy(20, 9), false},
		{"a password of the user's .env", `{"q": "`, testkit.Entropy(20, 11), true},
	} {
		most := 0
		for cut := 1; cut < len(c.value); cut++ {
			w := newWorld(t, allowAll, nil)
			if c.known {
				w.store.Register(c.value, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
			}
			s := &lineStream{h: &handler{e: New(Config{Engine: w.engine, Policy: pol})}, o: store.Origin{Source: store.SourceResponse}}
			head := words[:(64<<10)-len(c.before)-cut] + c.before
			var out string
			for _, piece := range []string{head + c.value[:cut+1], c.value[cut+1:] + "\" and more\n"} {
				got, err := s.write([]byte(piece))
				if err != nil {
					t.Fatal(err)
				}
				out += got
			}
			shown := 0
			for shown < len(c.value) && strings.Contains(out, c.before+c.value[:shown+1]) {
				shown++
			}
			most = max(most, shown)
		}
		if most > 6 {
			t.Errorf("%s: %d of its %d characters are shown", c.name, most, len(c.value))
		}
	}
}

// A stream held back 64 bytes, and in a text without a blank for 64 KiB (JSON without any)
// it was cut right before them. Of a value that is longer the head went out.
func TestLongValueIsCutInAStream(t *testing.T) {
	pw := testkit.Entropy(100, 9)
	w := newWorld(t, allowAll, nil)
	s := w.engine.NewTextStream(detect.ProfileDefault, store.Origin{Source: store.SourceResponse})
	text := strings.Repeat(`"a":1,`, 12_000) + `"password":"` + pw
	var out string
	for _, piece := range []string{text[:len(text)-len(pw)+34+64], text[len(text)-len(pw)+34+64:] + `","b":2}`} {
		got, err := s.Write(piece)
		if err != nil {
			t.Fatal(err)
		}
		out += got
	}
	rest, err := s.Close()
	if err != nil {
		t.Fatal(err)
	}
	if out += rest; strings.Contains(out, pw[:20]) {
		t.Errorf("the head of a password of 100 characters is shown: %q", out[strings.Index(out, `"password"`):][:80])
	}
}
