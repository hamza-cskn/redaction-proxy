package detect

import (
	"cmp"
	"slices"
	"strings"

	"redactproxy/internal/store"
)

// plainMatcher finds the values of a dictionary the plain way: text is
// searched for every form and every piece of every value, one after the
// other. It has no automaton and nothing of an earlier dictionary, so it is
// what a knownSet is measured by, however that one came about.
type plainMatcher struct {
	pats    []plainPat
	sorted  []string // the patterns, to look up how one starts
	longest int
}

type plainPat struct {
	knownPat
	s  string
	en store.Entry
}

func newPlainMatcher(entries []store.Entry) *plainMatcher {
	entries = slices.Clone(entries)
	slices.SortFunc(entries, func(a, b store.Entry) int {
		return cmp.Or(len(b.Value)-len(a.Value), strings.Compare(a.Value, b.Value))
	})
	m := &plainMatcher{}
	taken := map[string]bool{}
	for i, en := range entries {
		how := howMatched(en)
		if how == matchNowhere {
			continue
		}
		add := func(s string, p knownPat) {
			if s == "" || taken[s] {
				return // the first value's that has it: the longest one's
			}
			taken[s] = true
			p.n = len(s)
			m.pats, m.sorted, m.longest = append(m.pats, plainPat{p, s, en}), append(m.sorted, s), max(m.longest, len(s))
		}
		for j, s := range append([]string{en.Value}, encodedForms(en.Value)...) {
			add(s, knownPat{kind: knownKind(min(j, 1)), token: how == matchToken && len(s) < minKnownLen})
		}
		for off := range 3 {
			if s := b64Embedded(en.Value, off); len(s) >= minB64Embed {
				add(s, knownPat{kind: kindB64})
				add(strings.NewReplacer("+", "-", "/", "_").Replace(s), knownPat{kind: kindB64})
			}
		}
		if len(jsonDocs(entries[i:i+1])) == 0 || !holdsAnother(entries, i) {
			// Which pieces a value has it says alone; that another has
			// the same is what add sees to.
			for _, p := range buildKnown([]store.Entry{en}, 0).pats {
				if p.kind == kindPartial {
					add(en.Value[p.off:p.off+p.n], p)
				}
			}
		}
	}
	slices.Sort(m.sorted)
	return m
}

// holdsAnother reports whether another known value stands in entry d's.
func holdsAnother(entries []store.Entry, d int) bool {
	doc := entries[d].Value
	for i, en := range entries {
		how := howMatched(en)
		if i == d || how == matchNowhere {
			continue
		}
		for _, s := range []string{en.Value, jsonEscape(en.Value, false)} {
			token := how == matchToken && len(s) < minKnownLen
			for from := 0; ; from++ {
				at := strings.Index(doc[from:], s)
				if at < 0 {
					break
				}
				from += at
				if !token || whole(doc, from, from+len(s)) {
					return true
				}
			}
		}
	}
	return false
}

// knownAt is one pattern found in a text.
type knownAt struct {
	id     string
	value  string
	kind   knownKind
	off, n int
	end    int
	token  bool
}

func (m *plainMatcher) find(text string) []knownAt {
	var out []knownAt
	for _, p := range m.pats {
		for from := 0; ; from++ {
			at := strings.Index(text[from:], p.s)
			if at < 0 {
				break
			}
			from += at
			if end := from + p.n; !p.token || whole(text, from, end) {
				out = append(out, knownAt{p.en.ID, p.en.Value, p.kind, p.off, p.n, end, p.token})
			}
		}
	}
	slices.SortFunc(out, func(a, b knownAt) int { return cmp.Or(a.end-b.end, b.n-a.n) })
	return out
}

// started returns how long the end of text is that starts a pattern: what a
// stream may not pass on yet.
func (m *plainMatcher) started(text string) int {
	for n := min(len(text), m.longest); n > 0; n-- {
		tail := text[len(text)-n:]
		if i, _ := slices.BinarySearch(m.sorted, tail); i < len(m.sorted) && strings.HasPrefix(m.sorted[i], tail) {
			return n
		}
	}
	return 0
}
