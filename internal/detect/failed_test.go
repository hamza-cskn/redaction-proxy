package detect

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A text that a reader fails on is an error for whoever asked, by every way in: a
// panic in one of them would take the proxy down with all that runs in it. The error
// says where, and nothing of the text. The next text is read as ever.
func TestReaderThatFails(t *testing.T) {
	pw := testkit.Entropy(20, 9911)
	bad := "\nDB_PASSWORD=" + pw + "\nPORT=80\nbad\n"
	fails := map[string]func(text string) []Finding{
		"a finding without a type": func(text string) []Finding {
			at := strings.Index(text, "bad")
			return []Finding{{Start: at, End: at + 3, Value: "bad"}}
		},
		"a panic of the runtime's":  func(text string) []Finding { return []Finding{{Value: text[len(text)+1:]}} },
		"a panic that has the text": func(text string) []Finding { panic("no such thing in " + text) },
		"a panic without a value":   func(string) []Finding { panic(nil) },
	}
	says := map[string]string{ // as a regexp
		"a finding without a type":  `store: invalid type ""`,
		"a panic of the runtime's":  `a reader failed at detect/failed_test\.go:[0-9]+: runtime error: slice bounds out of range`,
		"a panic that has the text": `a reader failed at detect/failed_test\.go:[0-9]+: a string`,
		"a panic without a value":   `a reader failed at detect/failed_test\.go:[0-9]+: panic called with nil`,
	}
	o := store.Origin{Source: store.SourceFile, Ref: "f"}
	for name, fail := range fails {
		t.Run(name, func(t *testing.T) {
			st, err := store.Open(filepath.Join(t.TempDir(), "s.bin"), make([]byte, 32), "s")
			if err != nil {
				t.Fatal(err)
			}
			e := New(st, Config{Also: func(text string) []Finding {
				if strings.Contains(text, "bad") {
					return fail(text)
				}
				return nil
			}})
			res := func(r Result, err error) (string, error) { return r.Text, err }
			for way, read := range map[string]func(string) (string, error){
				"Redact":      func(s string) (string, error) { return res(e.Redact(s, ProfileDefault, o)) },
				"RedactFile":  func(s string) (string, error) { return res(e.RedactFile("a.txt", s, ProfileDefault, o)) },
				"RedactField": func(s string) (string, error) { return res(e.RedactField("note", s, ProfileDefault, o)) },
				"RedactAfter": func(s string) (string, error) { return res(e.RedactAfter("before ", s, ProfileDefault, o)) },
				"in base64":   func(s string) (string, error) { return res(e.RedactEncoded("k: "+b64(s)+"\n", ProfileDefault, o)) },
				"in JSON": func(s string) (string, error) {
					return res(e.Redact(`{"a": `+testkit.Stringify(s)+`}`, ProfileDefault, o))
				},
				"ForAnswers": func(s string) (string, error) { return res(e.ForAnswers("h").Redact(s, ProfileDefault, o)) },
				"in a stream": func(s string) (string, error) {
					st := e.NewTextStream(ProfileDefault, o)
					a, err := st.Write(s + strings.Repeat("and more ", 20)) // it isn't held back
					b, err2 := st.Close()
					return a + b, errors.Join(err, err2)
				},
			} {
				got, err := read(bad)
				var failed *Failed
				if !errors.As(err, &failed) || got != "" {
					t.Errorf("%s: %q, %v", way, got, err)
					continue
				}
				if !regexp.MustCompile("^" + says[name]).MatchString(err.Error()) {
					t.Errorf("%s: the error says %q, want %q", way, err, says[name])
				}
				testkit.AssertNoLeak(t, err.Error(), way, pw)
				good, err := read(strings.Replace(bad, "bad", "good", 1))
				if err != nil || strings.Contains(good, pw) || good == "" {
					t.Errorf("%s, the text after it: %q, %v", way, good, err)
				}
			}
			if name == "a finding without a type" {
				return // a dry run registers none
			}
			if _, err := e.Hidden("a.txt", bad, ProfileDefault); err == nil {
				t.Error("Hidden: no error")
			}
		})
	}
	var err error
	func() { defer Caught(&err) }()
	if err != nil {
		t.Errorf("without a panic: %v", err)
	}
}
