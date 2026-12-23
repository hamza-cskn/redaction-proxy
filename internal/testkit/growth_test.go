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
