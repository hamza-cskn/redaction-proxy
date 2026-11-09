package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A piece of a known value is matched where the value itself was printed only
// in part (D-79). The match must line up with the right place in the value:
// a PEM footer repeats the words of its header, and a piece found in the
// footer once grew into the text after the block as if it were the header.
func TestPartialMatchesStayAligned(t *testing.T) {
	e := engines(t)()
	body := testkit.Entropy(64, 7)
	v := block(body, "RSA PRIVATE KEY")
	mk, err := e.store.Register(v, marker.PrivateKey, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	o := store.Origin{Source: store.SourceSandbox}

	res, err := e.Redact(v+"\nkeep", ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != mk+"\nkeep" {
		t.Fatalf("got %q, want %q", res.Text, mk+"\nkeep")
	}
	if n := len(e.store.Entries()); n != 1 {
		t.Fatalf("store holds %d values; redacting a known value must not register a longer one", n)
	}

	// A partial print of the body is still caught, without its neighbours.
	res, err = e.Redact("leaked: "+body[10:40]+" end", ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, body[10:26]) || !strings.HasPrefix(res.Text, "leaked: ") || !strings.HasSuffix(res.Text, " end") {
		t.Fatalf("partial print: got %q", res.Text)
	}

	// The armor lines alone are not the secret: another key's header and
	// footer don't match this value.
	other := block(testkit.Entropy(64, 8), "RSA PRIVATE KEY")
	res, err = e.Redact(other, ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range marker.FindAll(res.Text) {
		if m.ID == marker.FindAll(mk)[0].ID {
			t.Fatalf("another key was matched as part of this one: %q", res.Text)
		}
	}
}

// A value with a repeated part: a piece of the repeat matched in the second
// context must not be extended as if it were the first.
func TestPartialMatchesSkipRepeatedPieces(t *testing.T) {
	e := engines(t)()
	a, r, b := testkit.Entropy(16, 11), testkit.Entropy(24, 12), testkit.Entropy(15, 13)
	// The two copies of r are 40 bytes apart, a multiple of the 8-byte step,
	// so both copies yield the same pieces.
	v := a + r + "\n" + b + r
	if _, err := e.store.Register(v, marker.APIKey, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	res, err := e.Redact("say "+b+r+"\nkeep", ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Text, "say ") || !strings.HasSuffix(res.Text, "__\nkeep") || strings.Contains(res.Text, r[:12]) {
		t.Fatalf("got %q", res.Text)
	}
}

func TestUnarmored(t *testing.T) {
	for _, c := range []struct {
		v      string
		lo, hi int
	}{
		{block("BODY", "RSA PRIVATE KEY"), len(testkit.PEM("BEGIN RSA PRIVATE KEY")), len(testkit.PEM("BEGIN RSA PRIVATE KEY")) + len("\nBODY\n")},
		{testkit.PEM("BEGIN PRIVATE KEY") + "-BODY-" + testkit.PEM("END PRIVATE KEY"), len(testkit.PEM("BEGIN PRIVATE KEY")), len(testkit.PEM("BEGIN PRIVATE KEY")) + len("-BODY-")},
		{"no armor at all", 0, len("no armor at all")},
	} {
		if lo, hi := unarmored(c.v); lo != c.lo || hi != c.hi {
			t.Errorf("unarmored(%q) = %d,%d want %d,%d", c.v, lo, hi, c.lo, c.hi)
		}
	}
}
