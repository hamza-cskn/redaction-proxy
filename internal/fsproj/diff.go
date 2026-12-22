package fsproj

import "strings"

// splitLines splits s into lines that keep their terminators, so joining
// them gives s back byte for byte.
func splitLines(s string) []string {
	var out []string
	for s != "" {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i+1])
		s = s[i+1:]
	}
	return out
}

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
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]
	n, m := len(ma), len(mb)
	if n == 0 || m == 0 {
		return out
	}
	maxD := n + m
	if maxD > maxCost {
		maxD = maxCost
	}
	off := maxD + 1
	v := make([]int, 2*maxD+3)
	var trace [][]int
	found := -1
	for d := 0; d <= maxD && found < 0; d++ {
		snap := make([]int, len(v))
		copy(snap, v)
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && ma[x] == mb[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = d
				break
			}
		}
	}
	if found < 0 {
		return out // too different: every line counts as written anew
	}
	// Walk back through the snapshots.
	x, y := n, m
	for d := found; d > 0; d-- {
		vp := trace[d]
		k := x - y
		var pk int
		if k == -d || (k != d && vp[off+k-1] < vp[off+k+1]) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := vp[off+pk]
		py := px - pk
		for x > px && y > py && x > 0 && y > 0 {
			x--
			y--
			out[pre+y] = pre + x
		}
		x, y = px, py
	}
	for x > 0 && y > 0 {
		x--
		y--
		out[pre+y] = pre + x
	}
	return out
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
