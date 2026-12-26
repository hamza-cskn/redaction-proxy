package detect

import (
	"fmt"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Every place of an exemption is one: a file that has a known value there
// reads as the user wrote it, for one kind of value at least. The tests of the
// doors in fsproj, gitexec and egress go by these places, so an exemption
// without one would be tried by none.
//
// Everywhere else the same value is a secret at the same place, whatever its
// kind: in a text that is no file, which the sandbox can choose the
// surroundings in, and in a file too once the sandbox put it somewhere by its
// marker.
func TestExemptions(t *testing.T) {
	for i, x := range exemptions {
		if len(x.places) == 0 {
			t.Errorf("%s: no place to try it at", x.name)
		}
		for j, pl := range x.places {
			t.Run(fmt.Sprintf("%s/%s", x.name, pl[0]), func(t *testing.T) {
				t.Parallel()
				var read []string
				for _, k := range testkit.Kinds(100*i + j) {
					value := k.Value
					if strings.HasSuffix(pl[0], ".json") {
						value = strings.ReplaceAll(value, "\n", `\n`)
					}
					text := strings.ReplaceAll(pl[1], "%s", value)
					e, st := newEngine(t, Config{})
					if _, err := e.Redact(k.Key+": "+k.Value+"\n", ProfileDefault, fromFile); err != nil {
						t.Fatal(err)
					}
					en, ok := st.Find(k.Value)
					if !ok {
						t.Fatalf("%s: %q is not known", k.Name, k.Value)
					}
					shows := func(what string, res Result, err error) bool {
						if err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						return strings.Contains(res.Text, value)
					}
					file := func() (Result, error) { return e.RedactFile(pl[0], text, ProfileDefault, fromFile) }
					res, err := file()
					if known := matched(en); known && shows("a file", res, err) {
						read = append(read, k.Name)
					} else if known {
						continue
					}
					at := strings.Index(text, value)
					if res, err = e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox}); MatchedAt(en, text, at, at+len(value)) && shows("no file", res, err) {
						t.Errorf("%s shows in a text that is no file: %q", k.Name, res.Text)
					}
					st.MatchEverywhere(en.ID, store.AsBytes)
					if res, err = file(); shows("a file, moved", res, err) && !x.always {
						t.Errorf("%s shows although the sandbox put it there: %q", k.Name, res.Text)
					}
				}
				// An address that nobody knows is a version in an answer,
				// but not in what a command of the sandbox's prints.
				addr := testkit.Kinds(100*i + j + 50)[0].Value
				for _, chosen := range []bool{false, true} {
					e, _ := newEngine(t, Config{})
					res, err := e.Redact(strings.ReplaceAll(pl[1], "%s", addr), ProfileDefault, store.Origin{Source: store.SourceResponse, Chosen: chosen})
					if shows := strings.Contains(res.Text, addr); err != nil || shows && (chosen || !x.open) {
						t.Errorf("an address that nobody knows shows (chosen %v): %q %v", chosen, res.Text, err)
					} else if shows {
						read = append(read, "address")
					}
				}
				if len(read) == 0 {
					t.Errorf("hidden for every kind: no place of this exemption's: %q", pl[1])
				}
			})
		}
	}
}
