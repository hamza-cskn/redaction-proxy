package testkit

import (
	"slices"
	"testing"
)

// A limit in the tests is worth what Growth can tell apart, on a busy machine
// too. What makes garbage is the hard one: the collector's own work can grow with
// the square of it.
func TestGrowth(t *testing.T) {
	sum := 0
	for name, c := range map[string]struct {
		work  func(n int) func()
		grows bool
	}{
		"with its size": {func(n int) func() {
			return func() {
				for i := range 200 * n {
					sum += i & 3
				}
			}
		}, false},
		"with its size, and garbage": {func(n int) func() {
			return func() {
				var all [][4]string
				for i := range n {
					all = append(all, [4]string{string(rune('a' + i%26))})
				}
				slices.SortStableFunc(all, func(a, b [4]string) int { return 0 })
				sum += len(all)
			}
		}, false},
		"with the square of it": {func(n int) func() {
			return func() {
				for i := range n {
					for j := range n {
						sum += (i ^ j) & 3
					}
				}
			}
		}, true},
	} {
		if by := Growth(4000, MostGrowth, c.work); by >= MostGrowth != c.grows {
			t.Errorf("%s: %.1f", name, by)
		} else {
			t.Logf("%s: %.1f", name, by)
		}
	}
}

// Work that is over before the processor's clock ticks once is told apart too. What
// takes as long with any size came out as anything from 0.1 to 2.7 times as long.
//
// Both are timed for the whole three seconds, and the best times count: on GitHub's
// virtual Mac a loop takes up to three times as long from one moment to the next.
func TestGrowthOfShortWork(t *testing.T) {
	sum := 0
	if by := Growth(4000, 0, func(int) func() { return func() { sum++ } }); by < 0.25 || by > 2.5 {
		t.Errorf("always the same: %.2f", by)
	}
	// Still far below a tick, but no longer so little that calling it takes as long
	// as what it does: with 64 rounds a fast processor came out at 2.47, and with 1024
	// a Mac's at 2.3, which goes on faster after some thousand of them.
	if by := Growth(1<<14, 0, func(n int) func() {
		return func() {
			for i := range n {
				sum += i & 3
			}
		}
	}); by < 2.5 {
		t.Errorf("with its size: %.2f", by)
	}
}
