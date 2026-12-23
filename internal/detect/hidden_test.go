package detect

import (
	"slices"
	"testing"

	"redactproxy/internal/testkit"
)

// Hidden says what RedactFile would hide, by the rules for that file, and
// leaves the store as it is.
func TestHidden(t *testing.T) {
	word, random, known := "sun"+"shine", testkit.Entropy(20, 9321), testkit.Entropy(20, 9322)
	for _, c := range []struct {
		what, file, text string
		want             []string
	}{
		{"nothing", "a.yml", "a: 1\n", nil},
		{"each place", "a.yml", "password: " + word + "\nnote: " + word + "\ndb_password: " + word + "\n", []string{word, word}},
		{"code", "a.go", "x = T{password: " + word + "}\n// password: " + random + "\n", []string{random}},
		{"a JSON document", "a.json", `{"a": {"password": "` + word + `"}, "b": "` + known + `"}`, []string{word, known}},
		{"a known value", "a.txt", "It is " + known + " now.\n", []string{known}},
	} {
		e, st := newEngine(t, Config{})
		if _, err := e.Redact("password: "+known+"\n", ProfileDefault, fromFile); err != nil {
			t.Fatal(err)
		}
		v, n := st.Version(), len(st.Entries())
		parts, err := e.Hidden(c.file, c.text, ProfileDefault, "")
		var got []string
		for _, h := range parts {
			got = append(got, c.text[h[0]:h[1]])
		}
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, %v; want %q", c.what, got, err, c.want)
		}
		if st.Version() != v || len(st.Entries()) != n {
			t.Errorf("%s: the store changed", c.what)
		}
	}
}
