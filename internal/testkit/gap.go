package testkit

import (
	"fmt"
	"testing"
)

// Gap says whether the code has the behaviour a test case wants. A case
// states what should happen; a case the code doesn't meet yet carries the
// kind of its gap, and stays in the suite as a record.
type Gap string

const (
	// Works: the code behaves as the case wants.
	Works Gap = ""
	// Leak: a sensitive value passes unredacted (a false negative).
	Leak Gap = "leak"
	// FalsePositive: harmless text is redacted.
	FalsePositive Gap = "false positive"
	// Wrong: any other behaviour that differs from the wanted one.
	Wrong Gap = "wrong"
)

// Check reports the outcome of one case: ok says whether the code behaved as
// wanted, and the message describes what was seen when it did not. A case
// without a gap fails when ok is false. A case with a gap is logged as
// "KNOWN GAP" while ok is false, and fails once ok is true, so a fix can't
// leave a stale mark behind. `go test -v | grep "KNOWN GAP"` lists them all.
func Check(t testing.TB, gap Gap, ok bool, format string, args ...any) {
	t.Helper()
	switch {
	case gap == Works && !ok:
		t.Errorf(format, args...)
	case gap != Works && ok:
		t.Errorf("the known gap (%s) is closed: remove its mark", gap)
	case gap != Works:
		t.Logf("KNOWN GAP (%s): %s", gap, fmt.Sprintf(format, args...))
	}
}
