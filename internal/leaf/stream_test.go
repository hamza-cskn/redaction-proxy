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
	"redactproxy/internal/testkit"
)

// The user sees the address where the sandbox has its stand-in, next to a port
// or an index as well (tcpdump, an SNMP table), and in a drawing. An address in
// clear is one there, but in a drawing, which the sandbox read so in a file
// (detect's drawable).
func TestStandinAddressResolved(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	eng := detect.New(st, detect.Config{})
	const real = "23.94.71.18"
	res, err := eng.Redact(real, detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "hosts.txt"})
	if err != nil || !strings.HasPrefix(res.Text, "198.19.") {
		t.Fatalf("%q %v", res.Text, err)
	}
	bus := alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	// notices is how often the user is told of an address while show runs.
	notices := func(show func(tr *Translator)) int {
		before := 0
		for _, e := range bus.Recent(0) {
			before -= e.Count
		}
		show(New(Config{Face: "ui", Shown: "the TUI", Engine: eng, Store: st, Alarms: bus}))
		for _, e := range bus.Recent(0) {
			before += e.Count
		}
		return before
	}
	icon := `<path d="M16 2c.6.2.7.` + real + `z"/>`
	for _, c := range []struct {
		shown, seen string
		notices     int
	}{
		{"IP " + res.Text + ".443 > 192.0.2.7.51234", "IP " + real + ".443 > 192.0.2.7.51234", 0},
		{"iso.3.6.1.2.1.4.20.1.1." + res.Text + " = 1", "iso.3.6.1.2.1.4.20.1.1." + real + " = 1", 0},
		{`<path d="M` + res.Text + `"/>`, `<path d="M` + real + `"/>`, 0},
		{icon, icon, 0},
		{"IP " + real + ".443", "IP " + real + ".443", 1},
	} {
		if n := notices(func(tr *Translator) {
			var s Stream
			if got := tr.Resolve(c.shown); got != c.seen {
				t.Errorf("the user sees %q, want %q", got, c.seen)
			}
			if got := tr.Chunk(&s, c.shown) + tr.Rest(&s); got != c.seen {
				t.Errorf("the user sees %q in a stream, want %q", got, c.seen)
			}
		}); n != c.notices {
			t.Errorf("%q: %d notices, want %d", c.shown, n, c.notices)
		}
	}
	// A stream doesn't wait for the end of a drawing.
	n := notices(func(tr *Translator) {
		var s Stream
		cut := len(icon) - len(`"/>`)
		if got := tr.Chunk(&s, icon[:cut]) + tr.Chunk(&s, icon[cut:]) + tr.Rest(&s); got != icon {
			t.Errorf("an icon in two pieces: %q", got)
		}
	})
	testkit.Check(t, testkit.FalsePositive, n == 0, "%d notices of an icon in two pieces", n)
}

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

// So does the stand-in of a key, which has no end that a stream could see.
func TestKeyStandinSplitInStream(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	eng := detect.New(st, detect.Config{})
	key := testkit.Entropy(32, 7701)
	res, err := eng.Redact("JWT_SECRET="+key+"\n", detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil || !strings.HasPrefix(res.Text, "JWT_SECRET="+standin.KeyHead) {
		t.Fatalf("%q %v", res.Text, err)
	}
	a := strings.TrimSpace(strings.TrimPrefix(res.Text, "JWT_SECRET="))
	tr := New(Config{Face: "ui", Shown: "the TUI", Engine: eng, Store: st, Alarms: alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})})
	for _, form := range [][2]string{{"the key is " + a + ", in .env", "the key is " + key + ", in .env"}, {"JWT_SECRET=" + a, "JWT_SECRET=" + key}} {
		for cut := 1; cut < len(form[0]); cut++ {
			var s Stream
			first := tr.Chunk(&s, form[0][:cut])
			if strings.Contains(first, standin.KeyHead) {
				t.Fatalf("cut at %d: a piece of the stand-in reached the user: %q", cut, first)
			}
			if got := first + tr.Chunk(&s, form[0][cut:]) + tr.Rest(&s); got != form[1] {
				t.Fatalf("cut at %d: %q, want %q", cut, got, form[1])
			}
		}
	}
}
