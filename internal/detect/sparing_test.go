package detect

import (
	"crypto/sha1"
	"fmt"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What the caller knows for no value is none, whatever stands around it, and isn't learned.
// Everything else in the text is hidden as ever.
func TestSparing(t *testing.T) {
	e, st := newEngine(t, Config{})
	o := store.Origin{Source: store.SourceSandbox}
	var list strings.Builder // longer than a value over many lines may be to be judged
	numbers := map[string]bool{}
	for i := range 2 * maxFoldedLen / 40 {
		n := fmt.Sprintf("%x", sha1.Sum(fmt.Append(nil, i)))
		numbers[n] = true
		list.WriteString(n + "\n")
	}
	first := list.String()[:40]
	if _, err := st.Register(first, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
		t.Fatal(err)
	}
	before := st.Version()
	spare := e.Sparing(func(text string) (spans [][2]int) {
		for i := 0; i+40 <= len(text); i++ {
			if numbers[text[i:i+40]] {
				spans = append(spans, [2]int{i, i + 40})
			}
		}
		return spans
	})
	for _, text := range []string{list.String(), "password=" + first + "\n", `{"commit": "` + first + `", "token": "` + first + `"}`, "v1.0-3-g" + first + "\n"} {
		res, err := spare.Redact(text, ProfileDefault, o)
		if err != nil || res.Text != text || st.Version() != before {
			t.Errorf("%.80q: %.200q, %v", text, res.Text, err)
		}
		if spare.Later().In(text, ProfileDefault, 0) {
			t.Errorf("%.80q: is to be read again", text)
		}
	}
	key, known := testkit.GitHub(9510), testkit.Entropy(20, 9511)
	if _, err := st.Register(known, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
		t.Fatal(err)
	}
	text := first + " " + known + "\ntoken: " + key + "\n" + first + known + "\n"
	res, err := spare.Redact(text, ProfileDefault, o)
	testkit.AssertNoLeak(t, res.Text, "beside a number", key, known)
	if err != nil || strings.Count(res.Text, first) != 2 {
		t.Errorf("%q, %v", res.Text, err)
	}
	if res, _ := e.Redact(first, ProfileDefault, o); res.Text == first {
		t.Error("without Sparing the value is known")
	}
}
