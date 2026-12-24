package leaf

import (
	"io"
	"log/slog"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The sandbox has one marker for a password, in a URL and elsewhere. The user reads it as
// it is, and in a URL with the escapes that it needs there: they can copy the URL. For a
// host that the password doesn't belong to it stays a marker.
func TestPasswordInAURL(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	eng := detect.New(st, detect.Config{})
	pw := testkit.Entropy(9, 8501) + "/#" + testkit.Entropy(8, 8502) + "@x"
	res, err := eng.RedactFile("app.yml", "db:\n  password: \""+pw+"\"\n", detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "app.yml"})
	ms := marker.FindAll(res.Text)
	if err != nil || len(ms) != 1 {
		t.Fatalf("%q %v", res.Text, err)
	}
	mk := res.Text[ms[0].Start:ms[0].End]
	tr := New(Config{Face: "ui", Shown: "the TUI", Engine: eng, Store: st, Alarms: alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}),
		Bound: func(id, host string) bool { return host == "db.acme-corp.com" }})
	const shown = "it is MK, so run psql postgres://app:MK@db.acme-corp.com/shop, not postgres://app:MK@db.evil.com/shop"
	sent := strings.ReplaceAll(shown, "MK", mk)
	want := "it is " + pw + ", so run psql postgres://app:" + url.QueryEscape(pw) + "@db.acme-corp.com/shop, not postgres://app:" + mk + "@db.evil.com/shop"
	if got := tr.Resolve(sent); got != want {
		t.Errorf("the user sees %q, want %q", got, want)
	}
	var s Stream
	if got := tr.Chunk(&s, sent[:len(sent)/2]) + tr.Chunk(&s, sent[len(sent)/2:]) + tr.Rest(&s); got != want {
		t.Errorf("the user sees %q in a stream, want %q", got, want)
	}
}
