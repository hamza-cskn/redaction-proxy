package fsproj

import (
	"slices"
	"strings"
)

// splitLines splits s into lines that keep their terminators, so joining
// them gives s back byte for byte.
func splitLines(s string) []string { return slices.Collect(strings.Lines(s)) }

// match reports, for each line of b, the index of the line of a it is kept
// from, or -1 if b inserted it: the longest common subsequence by Myers'
// algorithm. maxCost bounds the work; past it, nothing is matched.
func match(a, b []string, maxCost int) []int {
	out := make([]int, len(b))
	for i := range out {
		out[i] = -1
	}
	// Common prefix and suffix first: most edits are small.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		out[pre] = pre
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		out[len(b)-1-suf] = len(a) - 1 - suf
		suf++
	}
	a, b = a[pre:len(a)-suf], b[pre:len(b)-suf]
	if len(a) == 0 || len(b) == 0 {
		return out
	}
	keep := func(x, y int) { out[pre+y] = pre + x }
	trace, ok := shortestEdit(a, b, maxCost)
	if !ok {
		return out // too different: every line counts as written anew
	}
	// Walk back through the snapshots.
	off := (len(trace[0]) - 1) / 2
	x, y := len(a), len(b)
	for d := len(trace) - 1; d > 0; d-- {
		v, k := trace[d], x-y
		if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
			k++
		} else {
			k--
		}
		px := v[off+k]
		py := px - k
		for x > px && y > py && x > 0 && y > 0 {
			x--
			y--
			keep(x, y)
		}
		x, y = px, py
	}
	for x > 0 && y > 0 {
		x--
		y--
		keep(x, y)
	}
	return out
}

// shortestEdit finds how few lines have to go from a and come from b to make one of the
// other. For each number of them up to that, it returns how far into a each diagonal came
// with fewer: the diagonal k is in the place k behind the middle. It reports false if it
// takes more than most.
func shortestEdit(a, b []string, most int) (trace [][]int, ok bool) {
	n, m := len(a), len(b)
	most = min(n+m, most)
	off := most + 1
	v := make([]int, 2*most+3)
	for d := 0; d <= most; d++ {
		trace = append(trace, slices.Clone(v))
		for k := -d; k <= d; k += 2 {
			x := v[off+k-1] + 1
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			}
			for y := x - k; x < n && y < m && a[x] == b[y]; y++ {
				x++
			}
			v[off+k] = x
			if x >= n && x-k >= m {
				return trace, true
			}
		}
	}
	return nil, false
}

// hunk is a place where an edit changed a text: lines [i, ni) of the new
// one stand where lines [j, nj) of the old one stood.
type hunk struct{ i, ni, j, nj int }

// hunks returns the changes between the lines kept, in order: from says of
// each new line which of the n old ones it is (match).
func hunks(from []int, n int) []hunk {
	var out []hunk
	i, j := 0, 0
	add := func(ni, nj int) {
		if i < ni || j < nj {
			out = append(out, hunk{i, ni, j, nj})
		}
		i, j = ni+1, nj+1
	}
	for ni, nj := range from {
		if nj >= 0 {
			add(ni, nj)
		}
	}
	add(len(from), n)
	return out
}
