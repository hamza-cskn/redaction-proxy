package detect

import (
	"sort"
	"strings"
)

// A folded block is one value, or it is a list: a table with one column,
// tokens one below the other. As one marker the sandbox saw neither the
// column's name nor how many rows there are, and the store held a value that
// is none. What is opened here is what is proven to be no part of a value; an
// unknown line stays hidden with what is found beside it.

// blockHead is the top of a block: the words that stand above its value, or are
// the first pieces of it, and the first line that is no word.
type blockHead struct {
	lines []headLine // none without a word
	whole bool       // a value that stands in the text whole starts on the last
}

// headLine is where a line starts in the text and in the joined block, and
// its length.
type headLine struct{ at, joined, n int }

// maxHeadWords is how many words above a value are looked at.
const maxHeadWords = 4

// ownValues returns where the values stand that were found in text from their
// start to their end, in order: by their form, or as a known value. A piece of
// a known value, a run that holds one, what stands behind a name and what only
// looks random in a secret file say nothing about the lines beside them.
func ownValues(text string, found []Finding) []span {
	var out []span
	for _, f := range found {
		if f.cut || f.Rule == "known-value-partial" || f.Rule == "known-value-base64" || byName(f) || looksRandom(f) {
			continue
		}
		s, e := trimSpace(text, f.Start, f.End)
		out = append(out, span{s, e})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

// byName reports whether f was found by the name before it, a setting's or a
// header's. That says where the value starts, not that it ends with its line:
// a passphrase may go on below, and its words read as any others there.
func byName(f Finding) bool {
	switch f.Rule {
	case "assignment", "env-pair", "xml-element", "api-key-header", "authorization-header", "cookie-header":
		return true
	}
	return false
}

// looksRandom reports whether f was found only because a secret file is
// expected to hold secrets: that says neither where the value starts nor
// where it ends.
func looksRandom(f Finding) bool { return strings.HasPrefix(f.Rule, "secret-heavy") }

// read looks at the lines of bl in the text, in which own are the values that
// stand there whole. It sets bl.rows, whether each line is one of them or a
// word, and returns the top of the block. In a diff they stand behind its
// signs.
func (bl *foldBlock) read(text string, own []span) blockHead {
	i := sort.Search(len(own), func(i int) bool { return own[i].s >= bl.s })
	rows := i < len(own) && own[i].s < bl.e
	first := strings.LastIndexByte(text[:bl.s], '\n') + 1
	diff := signed(text[first:bl.e])
	// Behind KEY= or a quote the first line is of a value, never a word.
	named := bl.named || !blank(text[first:bl.s])
	top := !named
	// Before what closes a value every line is of one.
	closed := bl.e < len(text) && !isSpace(text[bl.e])
	var h blockHead
	end, joined := 0, 0 // end: up to where a whole value covers the lines
	for s := bl.s; s < bl.e && (rows || top); {
		e := bl.e
		if j := strings.IndexByte(text[s:e], '\n'); j >= 0 {
			e = s + j
		}
		from, to := trimSpace(text, s, e)
		s = e + 1
		n := to - from
		for i < len(own) && own[i].s < from {
			i++
		}
		if diff && n > 1 && strings.IndexByte("+-", text[from]) >= 0 && (i == len(own) || own[i].s > from) {
			from++ // a phone number has a sign of its own
		}
		starts := false
		for ; i < len(own) && own[i].s == from; i++ {
			starts, end = true, max(end, own[i].e)
		}
		word := !starts && !named && !closed && wordAbove(text[from:to])
		named = false
		rows = rows && (end >= to || word)
		if top {
			h.lines = append(h.lines, headLine{from, joined, n})
			joined += n
			if h.whole, top = starts, word && len(h.lines) <= maxHeadWords; !top && (word || len(h.lines) == 1) {
				h = blockHead{} // too many words, or none
			}
		}
	}
	if top { // nothing but words
		h = blockHead{}
	}
	bl.rows = rows
	return h
}

// start returns where in the text the value of the block starts, if the words
// above it are none of it. They are none when a value starts on the line below
// them: one that stands there whole, or f, which was found in the joined block.
// The first piece of a value reads as a word as well (glpat-, AGE-SECRET-KEY),
// but f starts with it, not below it. In base64 a word is also shorter than
// the line below it: a value is wrapped at one width.
func (h blockHead) start(f Finding) (int, bool) {
	if h.whole {
		return h.lines[len(h.lines)-1].at, true
	}
	widest := 0
	for _, l := range h.lines {
		if f.Rule != "" && l.joined == f.Start {
			return l.at, !looksRandom(f) && (widest < l.n || !strings.HasPrefix(f.Rule, "decoded/"))
		}
		widest = max(widest, l.n)
	}
	return 0, false
}

// wordAbove reports whether line, above a value or between two, is a word as
// below one (wordBelow). A number is none here, nor a single letter: they are
// as well the end of the value above.
func wordAbove(line string) bool {
	return len(line) > 1 && strings.Trim(line, "0123456789") != "" && wordBelow(line)
}

// passphrase reports whether line, words joined by hyphens, reads as a
// generated passphrase: three words or more of three letters or more
// (correct-horse-battery-staple, not x-api-key).
func passphrase(line string) bool {
	n := 0
	for w := range strings.SplitSeq(line, "-") {
		if len(w) >= 3 {
			n++
		}
	}
	return n >= 3
}
