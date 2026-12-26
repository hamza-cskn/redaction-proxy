package detect

import (
	"math/rand/v2"
	"slices"
	"testing"
)

// mapAutomaton, the automaton as it was, is an Aho-Corasick matcher over bytes.
type mapAutomaton struct {
	next  []map[byte]int32
	fail  []int32
	out   [][]int32
	depth []int32 // length of the pattern prefix a state stands for
}

func newMapAutomaton(pats []string) *mapAutomaton {
	a := &mapAutomaton{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int32{nil}, depth: []int32{0}}
	for i, p := range pats {
		cur := int32(0)
		for j := 0; j < len(p); j++ {
			nx, ok := a.next[cur][p[j]]
			if !ok {
				nx = int32(len(a.next))
				a.next = append(a.next, map[byte]int32{})
				a.fail = append(a.fail, 0)
				a.out = append(a.out, nil)
				a.depth = append(a.depth, a.depth[cur]+1)
				a.next[cur][p[j]] = nx
			}
			cur = nx
		}
		a.out[cur] = append(a.out[cur], int32(i))
	}
	queue := make([]int32, 0, len(a.next))
	for _, v := range a.next[0] {
		queue = append(queue, v)
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for c, v := range a.next[u] {
			f := a.fail[u]
			for f != 0 {
				if _, ok := a.next[f][c]; ok {
					break
				}
				f = a.fail[f]
			}
			if w, ok := a.next[f][c]; ok && w != v {
				a.fail[v] = w
			}
			a.out[v] = append(a.out[v], a.out[a.fail[v]]...)
			queue = append(queue, v)
		}
	}
	return a
}

func (a *mapAutomaton) match(text string, fn func(pat, end int)) {
	state := int32(0)
	for i := 0; i < len(text); i++ {
		state = a.step(state, text[i])
		for _, p := range a.out[state] {
			fn(int(p), i+1)
		}
	}
}

func (a *mapAutomaton) step(state int32, c byte) int32 {
	for {
		if nx, ok := a.next[state][c]; ok {
			return nx
		}
		if state == 0 {
			return 0
		}
		state = a.fail[state]
	}
}

// The automaton in arrays is the one of maps: the same matches in the same
// order, and the same length of what is held back, on any text.
func TestFlatAutomatonIsTheMapOne(t *testing.T) {
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 2))
		alpha := 1 + r.IntN(5)
		str := func(n int) string {
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(r.IntN(alpha))
				if r.IntN(8) == 0 {
					b[i] = byte(r.IntN(256))
				}
			}
			return string(b)
		}
		var pats []string
		seen := map[string]bool{}
		for range r.IntN(60) {
			if p := str(1 + r.IntN(12)); !seen[p] {
				seen[p] = true
				pats = append(pats, p)
			}
		}
		a, b := newAutomaton(pats), newMapAutomaton(pats)
		if len(a.by) != len(b.next) {
			t.Fatalf("seed %d: %d states, want %d", seed, len(a.by), len(b.next))
		}
		if cap(a.by) != len(a.by) || cap(a.out) != len(a.out) {
			t.Fatalf("seed %d: room for %d states, want %d", seed, cap(a.by), len(a.by))
		}
		text := str(3000)
		for i := 0; i+20 < len(text) && len(pats) > 0; i += 40 {
			text = text[:i] + pats[r.IntN(len(pats))] + text[i:]
		}
		sa, sb := int32(0), int32(0)
		for i := 0; i < len(text); i++ {
			sa, sb = a.step(sa, text[i]), b.step(sb, text[i])
			if a.depth[sa] != b.depth[sb] || !slices.Equal(a.out[sa], b.out[sb]) {
				t.Fatalf("seed %d, byte %d: depth %d out %v, want %d %v", seed, i, a.depth[sa], a.out[sa], b.depth[sb], b.out[sb])
			}
		}
	}
}
