package leaf

import (
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// The stand-in of an email address, wherever a stream cuts it, reaches the
// user as the address, as a marker does, and no piece of it before. In a URL
// it is the address as the URL has it, and only toward a host it is bound
// to.
func TestStandinSplitInStream(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	eng := detect.New(st, detect.Config{})
	res, err := eng.Redact("Alice.Smith@acme-tools.io", detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "users.csv"})
	if err != nil || !strings.HasSuffix(res.Text, "@"+standin.EmailDomain) {
		t.Fatalf("%q %v", res.Text, err)
	}
	a := res.Text
	enc := strings.Replace(a, "@", "%40", 1)
	tr := New(Config{Face: "ui", Shown: "the TUI", Engine: eng, Store: st, Alarms: alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}),
		Bound: func(id, host string) bool { return id == standin.FindAll(st, a)[0].ID && host == "crm.acme-tools.io" }})

	text := "mail " + a + ` or {"to":"x\n` + a + `"}, see https://crm.acme-tools.io/?q=` + enc + " but https://other.test/?q=" + enc + " end"
	want := `mail Alice.Smith@acme-tools.io or {"to":"x\nAlice.Smith@acme-tools.io"}, see https://crm.acme-tools.io/?q=Alice.Smith%40acme-tools.io but https://other.test/?q=` + enc + " end"
	if got := tr.Resolve(text); got != want {
		t.Fatalf("whole:\n%s\nwant\n%s", got, want)
	}
	other := strings.Index(text, "https://other.test")
	for cut := 1; cut < len(text); cut++ {
		var s Stream
		first := tr.Chunk(&s, text[:cut])
		if cut < other && strings.Contains(first, "redacted") {
			t.Fatalf("cut at %d: a stand-in, or a piece of one, reached the user: %q", cut, first)
		}
		if got := first + tr.Chunk(&s, text[cut:]) + tr.Rest(&s); got != want {
			t.Fatalf("cut at %d (%q):\n%s\nwant\n%s", cut, text[max(0, cut-8):cut], got, want)
		}
	}
	// The TUI sends what it showed back: it goes in its first form.
	if got := tr.Redact(want); got != text {
		t.Errorf("sent back: %s", got)
	}
}
