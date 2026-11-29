package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Helpers for the behaviour suites (behavior_*_test.go). A case states the
// wanted behaviour; testkit.Gap marks the cases the code doesn't meet yet.

// redactFresh redacts text with a new engine and store, so cases can't
// teach each other values.
func redactFresh(t *testing.T, cfg Config, text string, p Profile) (Result, *store.Store) {
	t.Helper()
	e, st := newEngine(t, cfg)
	res, err := e.Redact(text, p, store.Origin{})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	res.Text = standin.Markers(st, res.Text)
	return res, st
}

// expectRedacted wants no 8-character piece of any secret left in the
// redacted text (the whole secret, for shorter ones).
func expectRedacted(t *testing.T, gap testkit.Gap, cfg Config, text string, p Profile, secrets ...string) Result {
	t.Helper()
	res, _ := redactFresh(t, cfg, text, p)
	leaked := ""
	for _, s := range secrets {
		if w, ok := testkit.FindLeak(res.Text, s); ok {
			leaked = w
			break
		}
	}
	testkit.Check(t, gap, leaked == "", "%q is left in the output %q; findings %s", leaked, res.Text, describe(res.Findings))
	return res
}

// expectKept wants every piece still readable in the redacted text. With
// no pieces, the whole text must come out unchanged.
func expectKept(t *testing.T, gap testkit.Gap, cfg Config, text string, p Profile, pieces ...string) Result {
	t.Helper()
	res, _ := redactFresh(t, cfg, text, p)
	if len(pieces) == 0 {
		testkit.Check(t, gap, res.Text == text, "text changed to %q; findings %s", res.Text, describe(res.Findings))
		return res
	}
	missing := ""
	for _, piece := range pieces {
		if !strings.Contains(res.Text, piece) {
			missing = piece
			break
		}
	}
	testkit.Check(t, gap, missing == "", "%q was redacted: output %q; findings %s", missing, res.Text, describe(res.Findings))
	return res
}
