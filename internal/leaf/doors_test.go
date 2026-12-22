package leaf

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The user sees real values where the sandbox wrote markers, in surroundings of
// the sandbox's choice, and quotes them in the next message. None of these
// surroundings makes a value none there, and the text as a whole goes back as
// it came (echoTable).
//
// A value that is hidden only where a rule finds it is in clear in a quote. To
// have what was shown matched in all that the user writes, as with a service
// that got such a value (egress), would make a marker of every word that a
// guess ever took for a password: of "string", in the user's own sentences.
func TestDoorsOfWhatTheUserQuotes(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	eng := detect.New(st, detect.Config{})
	tr := New(Config{Face: "ui", Engine: eng, Store: st, Alarms: alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})})
	inPlace := map[string]string{"weak guess": "", "password that is a word": "", "password that is a number": "", "short password": ""}
	shown := 0
	for _, d := range testkit.Doors(detect.ExemptPlaces()) {
		if d.Declared {
			continue // the launcher's
		}
		p := detect.ProfileDefault
		if scrub.SecretFile(d.File) {
			p = detect.ProfileSecretHeavy
		}
		res, err := eng.RedactFile(d.File, d.Home(), p, store.Origin{Source: store.SourceFile, Ref: d.File})
		ms := standin.FindAll(st, res.Text)
		if err != nil || len(ms) == 0 {
			t.Fatalf("%s: %q %v", d, res.Text, err)
		}
		sent := d.At(res.Text[ms[0].Start:ms[0].End])
		seen := tr.Resolve(sent)
		if !d.Shows(seen) {
			continue // a URL of another host's
		}
		shown++
		if got := tr.Redact(seen); got != sent {
			t.Errorf("%s: %q comes back as %q", d, sent, got)
		}
		got := tr.Redact("> " + seen + "\nwhat is that?")
		if last, open := inPlace[d.Name]; !open && d.Shows(got) {
			t.Errorf("%s: a quote: %q", d, got)
		} else if open && last == "" && d.Shows(got) {
			inPlace[d.Name] = got
		}
	}
	for kind, got := range inPlace {
		testkit.Check(t, testkit.Leak, got == "", "a %s in a quote: %q", kind, got)
	}
	if shown < 500 {
		t.Errorf("only %d values are shown", shown)
	}
}
