package detect

import (
	"math/rand/v2"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Feeding text in any pieces gives output that leaks no value and, with
// markers resolved through the store, equals the input.
func TestTextStreamAnySplit(t *testing.T) {
	token := testkit.GitHub(21)
	pem := block(testkit.Entropy(40, 22), "PRIVATE KEY")
	text := "start " + token + " then 10.20.30.40 and postgres://u:S3cretPass-9@db.example/x\n" + pem + "\nend"
	secrets := []string{token, "10.20.30.40", "S3cretPass-9", pem[len("-----BEGIN PRIVATE KEY-----\n"):][:16]}
	run := func(t *testing.T, e *Engine, pieces []string) {
		t.Helper()
		s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
		var out strings.Builder
		for _, p := range pieces {
			o, err := s.Write(p)
			if err != nil {
				t.Fatal(err)
			}
			out.WriteString(o)
		}
		o, err := s.Close()
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(o)
		testkit.AssertNoLeak(t, out.String(), "stream output", secrets...)
		restored := marker.Pattern.ReplaceAllStringFunc(standin.Markers(e.store, out.String()), func(mk string) string {
			en, _ := e.store.Lookup(marker.FindAll(mk)[0].ID)
			return en.Value
		})
		if restored != text {
			t.Fatalf("pieces %q:\nrestored %q\nwant     %q", pieces, restored, text)
		}
	}
	ne := engines(t)
	for cut := 0; cut <= len(text); cut++ {
		run(t, ne(), []string{text[:cut], text[cut:]})
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		var pieces []string
		for rest := text; rest != ""; {
			n := min(len(rest), 1+r.IntN(12))
			pieces = append(pieces, rest[:n])
			rest = rest[n:]
		}
		run(t, ne(), pieces)
	}
}
