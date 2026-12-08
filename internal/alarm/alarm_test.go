package alarm

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"testing"

	"redactproxy/internal/marker"
)

// A known value in clear is an alarm when its type is random, a notice
// when the sandbox could hold the same value by chance.
func TestInClear(t *testing.T) {
	for _, typ := range []marker.Type{marker.IP, marker.Hostname} {
		if InClear(typ) != Notice {
			t.Errorf("%s: want a notice", typ)
		}
	}
	for _, typ := range []marker.Type{marker.Password, marker.PasswordHash, marker.PrivateKey, marker.PublicKey, marker.APIKey,
		marker.Token, marker.JWT, marker.Certificate, marker.Email, marker.Phone, marker.Name, marker.Address, marker.Card,
		marker.IBAN, marker.NationalID, marker.Declared, ""} {
		if InClear(typ) != Alarm {
			t.Errorf("%s: want an alarm", typ)
		}
	}
}

// The same event about the same value is kept once and counted; the log
// has every one. An event that differs in anything (the file, the
// destination, what happened, what was done) is another event.
func TestRaiseCountsRepeats(t *testing.T) {
	var logged bytes.Buffer
	b := New(Config{Log: slog.New(slog.NewTextHandler(&logged, nil))})
	live, stop := b.Subscribe()
	defer stop()
	e := Event{Face: "vendor", Kind: "known value in a request to an LLM vendor", MarkerID: "aa", Type: "password", Dest: "anthropic", Detail: "sent as its marker"}
	for range 3 {
		b.Raise(e)
	}
	other := []Event{e, e, e, e, e}
	other[0].MarkerID = "bb"
	other[1].Dest = "openai"
	other[2].Kind = "known value written to a file"
	other[3].Detail = "the request was not sent"
	other[4].Path = "src/a.js"
	for _, o := range other {
		b.Raise(o)
	}
	got := b.Recent(0)
	if len(got) != 1+len(other) || got[0].Count != 3 || got[0].Seq != 1 {
		t.Fatalf("kept %d events, the first %+v", len(got), got[0])
	}
	for i, g := range got[1:] {
		if g.Count != 1 || g.Seq != uint64(i+2) {
			t.Errorf("event %d: %+v", i, g)
		}
	}
	if n := len(live); n != 1+len(other) {
		t.Errorf("%d events sent to the console, want %d", n, 1+len(other))
	}
	if n := strings.Count(logged.String(), "msg=alarm"); n != 3+len(other) {
		t.Errorf("%d alarms logged, want %d", n, 3+len(other))
	}
	// An event that names no value is never counted into another.
	for range 2 {
		b.Raise(Event{Severity: Notice, Face: "files", Kind: "a file was withheld", Path: "a"})
	}
	if n := len(b.Recent(0)); n != 3+len(other) {
		t.Errorf("%d events kept", n)
	}
	// A repeat still counts toward a freeze.
	f := New(Config{FreezeAfter: 2, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	f.Raise(e)
	f.Raise(e)
	if !f.Frozen() {
		t.Error("two alarms of one value did not freeze")
	}
}

// An event for the console only is not logged: its raiser logs it, with
// the name hashed.
func TestRaiseConsoleOnly(t *testing.T) {
	var logged bytes.Buffer
	b := New(Config{Log: slog.New(slog.NewTextHandler(&logged, nil))})
	b.Raise(Event{Severity: Notice, Face: "gateway", Kind: "a connection was blocked", Dest: "internal.example:443", ConsoleOnly: true})
	if logged.Len() != 0 {
		t.Errorf("logged: %s", logged.String())
	}
	if got := b.Recent(0); len(got) != 1 || got[0].Dest != "internal.example:443" {
		t.Errorf("kept: %+v", got)
	}
}
