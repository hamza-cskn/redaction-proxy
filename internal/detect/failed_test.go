package detect

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/marker"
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
					a, err := writeNow(st, s+strings.Repeat("and more ", 20)) // it isn't held back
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
			if _, err := e.Hidden("a.txt", bad, ProfileDefault, "f"); err == nil {
				t.Error("Hidden: no error")
			}
		})
	}
	// The ways to what was moved ask no reader. Without a store they fail too.
	_, inErr := new(Engine).MovedIn("text", false, "a.txt")
	_, shownErr := new(Engine).MovedShown("text", [][2]int{{0, 4}}, false, "a.txt")
	_, _, placeErr := new(Engine).PlaceOf("a text", 2, 6)
	for _, err := range []error{inErr, shownErr, placeErr} {
		if failed := (*Failed)(nil); !errors.As(err, &failed) {
			t.Errorf("what was moved, without a store: %v", err)
		}
	}
	var err error
	func() { defer Caught(&err) }()
	if err != nil {
		t.Errorf("without a panic: %v", err)
	}
}

// The search for the values that are known has no error to give back, and catches
// nothing itself. Around a file fsproj does that, around a request net/http. What the
// sandbox sends on a WebSocket is searched in a goroutine of its own (egress): a panic
// there ends the proxy with all that runs in it.
func TestKnownValuesThatFail(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s.bin"), make([]byte, 32), "s")
	if err != nil {
		t.Fatal(err)
	}
	e, pw := New(st, Config{}), testkit.Entropy(20, 9912)
	if _, err := e.RedactAs(pw, marker.Password, "test", store.Origin{Source: store.SourceFile, Ref: "f"}); err != nil {
		t.Fatal(err)
	}
	text := "It was " + pw + "."
	masked := func(s string, _ []KnownHit) bool { return !strings.Contains(s, pw) }
	ways := []struct {
		name  string
		finds func() bool
	}{
		{"KnownHits", func() bool { return len(e.KnownHits(text)) == 1 }},
		{"SentHits", func() bool { return len(e.SentHits(text)) == 1 }},
		{"MaskKnown", func() bool { return masked(e.MaskKnown(text)) }},
		{"MaskSent", func() bool { return masked(e.MaskSent(text)) }},
		{"MarkKnown", func() bool { return masked(e.MarkKnown(text)) }},
		{"ScanKnown", func() bool { return e.ScanKnown([]byte(text)) != nil }},
	}
	for _, w := range ways {
		if !w.finds() {
			t.Errorf("%s doesn't find the value", w.name)
		}
	}
	e.knownValues().ac.kids = nil // a matcher with a mistake in it
	var out []string
	for _, w := range ways {
		func() {
			defer func() {
				if recover() != nil {
					out = append(out, w.name)
				}
			}()
			w.finds()
		}()
	}
	testkit.Check(t, testkit.Wrong, len(out) == 0, "a panic comes out of %s", strings.Join(out, ", "))
}
