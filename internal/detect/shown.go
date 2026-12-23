package detect

import (
	"maps"
	"slices"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Git prints lines of files as they once were. A few lines alone don't say what
// is in them: which language it is, whether a string or a comment goes on there
// that began above, which name stands over a value or which BEGIN over a line of
// a key. The whole version of the file says it. But there can be thousands of
// versions, and all that the rules cost, they cost by the length of a text. So
// the whole is read into code and strings, documents and blocks, which is quick,
// and by the rules what stands around the lines that somebody sees.

// Nearby is how much text before a value and behind it is read with it. No rule
// looks further (tableWindow, maxApart), but for the blocks that go on over
// lines, which are read whole.
const Nearby = 2 << 10

// Cut is a part of a text, text[Start:End], and what the sandbox gets for it.
type Cut struct {
	Start, End int
	By         string
}

// RedactShown is RedactFile for a file of which only some parts are shown, each
// [start, end) of text, in order. It returns what is hidden that is in one of
// them or reaches into it. What stands elsewhere in the file is not registered:
// nobody sees it. Of a value that stands in one of them more than once, or
// elsewhere too, a rule may find one place alone: who shows them looks for what
// the store has learned.
func (e *Engine) RedactShown(name, text string, shown [][2]int, near int, p Profile, o store.Origin) (_ []Cut, err error) {
	defer caught(&err)
	o.InFile, o.InTexts = true, languageFile(name)
	if len(shown) == 0 {
		return nil, nil
	}
	if key, value := namedByFile(name, text); key != "" {
		if s := strings.Index(text, value); !meets(shown, s, s+len(value)) {
			return nil, nil // a blank line
		}
		res, err := e.redactNamedFile(key, value, text, p, o)
		return res.cuts(0), err
	}
	if res, ok, err := e.redactJSONText(text, p, o, shown); ok {
		return res.cuts(0), err
	}
	var src *source
	if p == ProfileDefault {
		src = readSource(name, text)
	}
	return e.redactAround(text, shown, near, p, o, src)
}

func (e *Engine) redactAround(text string, shown [][2]int, near int, p Profile, o store.Origin, src *source) ([]Cut, error) {
	var out []Cut
	if more := again(text, shown); len(more) > 0 {
		shown = append(more, shown...)
		slices.SortFunc(shown, func(a, b [2]int) int { return a[0] - b[0] })
	}
	keys := keyBlocks(text)
	for _, w := range readFor(text, keys, shown, near) {
		part, in := text[w.s:w.e], src.within(w)
		var lines []Finding // of keys: with code around each, the armor line can be far
		for _, f := range keys {
			if w.s <= f.Start && f.End <= w.e {
				f.Start, f.End = f.Start-w.s, f.End-w.s
				lines = append(lines, f)
			}
		}
		var res Result
		for i := 0; i < 3; i++ { // as redact does
			v := e.store.Version()
			fs := slices.DeleteFunc(e.scanWith(part, p, o, in, lines...), func(f Finding) bool { return !meets(shown, w.s+f.Start, w.s+f.End) })
			var err error
			if res, err = e.apply(part, fs, o); err != nil {
				return nil, err
			}
			if e.store.Version() == v {
				break
			}
		}
		out = append(out, res.cuts(w.s)...)
	}
	return out, nil
}

// RedactUnnamed is RedactShown for a file whose name nobody knows, all of which
// is shown: what is a secret in one of the languages that it can be in is one.
func (e *Engine) RedactUnnamed(text string, o store.Origin) (_ [][]Cut, err error) {
	defer caught(&err)
	all := [][2]int{{0, len(text)}}
	var out [][]Cut
	for _, name := range inEach {
		if src := readSource(name, text); src == nil || len(namedLiterals(text, src)) == 0 {
			continue
		}
		cuts, err := e.RedactShown(name, text, all, Nearby, ProfileDefault, o)
		if err != nil {
			return nil, err
		}
		out = append(out, cuts)
	}
	return out, nil
}

// again returns where else in text a value stands that is in one of the parts
// that are shown, behind a word for a secret: what a line far below gives to a
// call is the password at the top of the file. A plain word is one of the code's
// by far the most often, and is not looked for.
func again(text string, shown [][2]int) [][2]int {
	looked := map[string]int{} // how often, for each piece of them
	for _, p := range shown {
		pieces(text[p[0]:p[1]], func(v string, _ int) {
			if !plainWord("assignment", marker.Password, v) {
				looked[v] = 0
			}
		})
	}
	var out [][2]int
	pieces(text, func(v string, s int) {
		n, ok := looked[v]
		if !ok || n == 4 || meets(shown, s, s+len(v)) {
			return
		}
		if looked[v] = n + 1; containsAny(strings.ToLower(text[max(0, s-formWindow):s]), secretStems) {
			out = append(out, [2]int{s, s + len(v)})
		}
	})
	return out
}

// pieces calls f with each piece of text that can be a value, or a part of one.
func pieces(text string, f func(v string, at int)) {
	s := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && !apart[text[i]] {
			continue
		}
		if i-s >= 6 {
			f(text[s:i], s)
		}
		s = i + 1
	}
}

// apart is what stands between a value and what is around it.
var apart = func() (is [256]bool) {
	for _, c := range []byte(" \t\r\n\"'`,;:=()<>[]{}|&@/\\") {
		is[c] = true
	}
	return is
}()

// inEach is the name of a file in each of the languages.
var inEach = func() []string {
	names, seen := []string{}, map[*language]bool{}
	for _, ext := range slices.Sorted(maps.Keys(languages)) {
		if l := languages[ext]; !seen[l] {
			seen[l], names = true, append(names, "x."+ext)
		}
	}
	return names
}()

// cuts returns the spans of r by where they were in the text that was redacted,
// which starts at offset at of a longer one.
func (r Result) cuts(at int) []Cut {
	var out []Cut
	for _, s := range r.Spans {
		out = append(out, Cut{Start: at + s.Start, End: at + s.Start + len(s.Real), By: r.Text[s.Start:s.End]})
		at += len(s.Real) - (s.End - s.Start)
	}
	return out
}

// meets reports whether text[s:e] and one of the parts of a text, which are in
// order, have something in common.
func meets(parts [][2]int, s, e int) bool {
	i, _ := slices.BinarySearchFunc(parts, s, func(p [2]int, s int) int {
		if p[1] <= s {
			return -1
		}
		return 1
	})
	return i < len(parts) && parts[i][0] < e
}

// readFor returns what of text has to be read for the parts of it that are
// shown, in order: whole lines, and whole blocks, keys among them.
func readFor(text string, keys []Finding, shown [][2]int, near int) []span {
	var ws []span
	add := func(s, e int) {
		s, e = max(s-near, 0), min(e+near, len(text))
		ws = append(ws, span{max(startOfLine(text, s), s-near), min(endOfLine(text, e), e+near)})
	}
	for _, p := range shown {
		add(foldedAbove(text, p[0]), foldedBelow(text, p[1]))
	}
	for _, f := range keys {
		if meets(shown, f.Start, f.End) {
			add(f.Start, f.End)
		}
	}
	slices.SortFunc(ws, func(a, b span) int { return a.s - b.s })
	out := ws[:1]
	for _, w := range ws[1:] {
		if last := &out[len(out)-1]; w.s <= last.e {
			last.e = max(last.e, w.e)
		} else {
			out = append(out, w)
		}
	}
	return out
}

// startOfLine returns where the line starts that has text[i].
func startOfLine(text string, i int) int { return strings.LastIndexByte(text[:i], '\n') + 1 }

// endOfLine returns where the line ends that has text[i], its line break included.
func endOfLine(text string, i int) int {
	if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
		return i + n + 1
	}
	return len(text)
}

// foldedAbove returns where the block of base64 or hex starts that text[i] can be
// in (foldedBlocks), or i.
func foldedAbove(text string, i int) int {
	for s := startOfLine(text, i); s > 0; {
		above := startOfLine(text, s-1)
		if l := strings.TrimSpace(text[above:s]); !blockAlpha(l) {
			return s
		}
		s = above
		i = s
	}
	return i
}

// foldedBelow returns where that block ends.
func foldedBelow(text string, i int) int {
	for e := i; e < len(text); {
		end := endOfLine(text, e)
		if l := strings.TrimSpace(text[e:end]); !blockAlpha(l) {
			return e
		}
		e = end
		i = e
	}
	return i
}

// within returns what c says of text[w.s:w.e], counted from its start. A literal
// that began before has a start below 0.
func (c *source) within(w span) *source {
	if c == nil {
		return nil
	}
	in := &source{}
	for _, l := range c.lits[c.after(w.s):] {
		if l.s >= w.e {
			break
		}
		in.lits = append(in.lits, literal{
			span: span{l.s - w.s, min(l.e, w.e) - w.s},
			in:   span{l.in.s - w.s, min(l.in.e, w.e) - w.s},
		})
	}
	return in
}
