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
// looks further, but for the blocks that go on over lines and the objects that hold
// a name and its value, which are read whole.
const Nearby = tableWindow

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
func (e *Engine) RedactShown(name, text string, shown [][2]int, p Profile, o store.Origin) (_ []Cut, err error) {
	defer caught(&err)
	o = ofFile(name, o)
	if len(shown) == 0 {
		return nil, nil
	}
	if key, value, _ := namedByFile(name, text); key != "" {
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
	return e.redactAround(text, shown, p, o, src)
}

func (e *Engine) redactAround(text string, shown [][2]int, p Profile, o store.Origin, src *source) ([]Cut, error) {
	var out []Cut
	if more := again(text, shown); len(more) > 0 {
		shown = append(more, shown...)
		slices.SortFunc(shown, func(a, b [2]int) int { return a[0] - b[0] })
	}
	for _, w := range windows(text, shown, p, src) {
		var res Result
		for i := 0; i < 3; i++ { // as redact does
			v := e.store.Version()
			fs := slices.DeleteFunc(e.scanWith(w.text, p, o, w.src, w.known...), func(f Finding) bool { return !meets(shown, w.s+f.Start, w.s+f.End) })
			var err error
			if res, err = e.apply(w.text, fs, o); err != nil {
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

// window is a part of a text that is read for what is shown in it.
type window struct {
	span
	text  string
	src   *source
	known []Finding // in it, by what can be far: a key's armor line, the name of a pair
}

func windows(text string, shown [][2]int, p Profile, src *source) []window {
	known := keyBlocks(text)
	ws := readFor(text, known, shown)
	var whole []span
	for _, w := range ws {
		whole = append(whole, valuesAround(text, w, p, src)...)
	}
	ws = readFor(text, known, shown, whole...)
	if slices.ContainsFunc(ws, func(w span) bool { return w.e-w.s < len(text) && saysValue(text[w.s:w.e]) }) {
		known = append(known, pairedInFile(text, p, src)...)
		ws = readFor(text, known, shown, whole...)
	}
	var out []window
	for _, s := range ws {
		w := window{span: s, text: text[s.s:s.e], src: src.within(s)}
		w.known = w.within(known)
		out = append(out, w)
	}
	return out
}

// within returns those of fs that are in w, counted from its start.
func (w window) within(fs []Finding) (in []Finding) {
	for _, f := range fs {
		if w.s <= f.Start && f.End <= w.e {
			f.Start, f.End = f.Start-w.s, f.End-w.s
			in = append(in, f)
		}
	}
	return in
}

// valuesAround returns where the values with several lines stand that can reach into w:
// the name of one can be far above it, and its end far below.
func valuesAround(text string, w span, p Profile, src *source) []span {
	s := span{startOfLine(text, max(0, w.s-maxLines)), endOfLine(text, min(len(text), w.e+maxLines))}
	if w == s {
		return nil // all of the text
	}
	find := func(text string, src *source) []Finding {
		if p == ProfileSecretHeavy {
			return append(namedLines(text, src), secretHeavy(text)...)
		}
		return namedLines(text, src)
	}
	part, src := text[s.s:s.e], src.within(s)
	fs := find(part, src)
	if r := inEnglish(part); r != nil {
		fs = append(fs, r.back(find(r.text, r.source(src)))...)
	}
	vs := namedSpans(fs)
	for i, v := range vs {
		vs[i] = span{v.s + s.s, v.e + s.s}
	}
	return vs
}

// pairedInFile returns what a file's pairs say are secrets: the name of a value may
// stand far above it, or below.
func pairedInFile(text string, p Profile, src *source) []Finding {
	fs := pairedIn(text, src)
	if r := inEnglish(text); r != nil {
		fs = append(fs, slices.DeleteFunc(r.back(pairedIn(r.text, r.source(src))), func(f Finding) bool { return f.isSentence(text) })...)
	}
	if src != nil {
		fs = src.fit(text, fs)
	}
	for i := range fs {
		fs[i].Guess = p != ProfileSecretHeavy && guessed(fs[i].Rule)
	}
	return fs
}

// RedactUnnamed is RedactShown for a file whose name nobody knows, all of which
// is shown: what is a secret in one of the languages that it can be in is one.
func (e *Engine) RedactUnnamed(text string, o store.Origin) (_ [][]Cut, err error) {
	defer caught(&err)
	all := [][2]int{{0, len(text)}}
	var out [][]Cut
	for _, name := range inEach {
		if src := readSource(name, text); src == nil || len(namedInAny(text, src)) == 0 {
			continue
		}
		cuts, err := e.RedactShown(name, text, all, ProfileDefault, o)
		if err != nil {
			return nil, err
		}
		out = append(out, cuts)
	}
	return out, nil
}

// again returns where else in text a value stands that is in one of the parts
// that are shown, behind a word for a secret or as the value of a pair, whose name
// can be anywhere: what a line far below gives to a call is the password at the top
// of the file. A plain word is one of the code's by far the most often, and is not
// looked for.
func again(text string, shown [][2]int) [][2]int {
	looked := map[string]bool{} // for, of the pieces of them
	for _, p := range shown {
		pieces(text[p[0]:p[1]], func(v string, _ int) {
			if _, ok := looked[v]; !ok {
				looked[v] = !plainWord("assignment", marker.Password, v)
			}
		})
	}
	var out [][2]int
	pieces(text, func(v string, s int) {
		if looked[v] && !meets(shown, s, s+len(v)) &&
			(saysValue(text[max(0, s-formWindow):s]) || containsAny(strings.ToLower(EnglishName(text[max(0, s-Nearby/2):s])), secretStems)) {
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
// shown, in order: whole lines, and whole blocks and values, and what is known to be in
// it.
func readFor(text string, known []Finding, shown [][2]int, values ...span) []span {
	var ws []span
	add := func(s, e int) {
		s, e = max(s-Nearby, 0), min(e+Nearby, len(text))
		ws = append(ws, span{s - len(lineBefore(text, s, Nearby)), e + endOfLine(text[e:min(len(text), e+Nearby)], 0)})
	}
	last, lines := [2]int{-1, -1}, lineStarts{text: text}
	for _, p := range shown {
		if p[1] > last[1] { // else it is in the same block as the one before
			last = [2]int{foldedAbove(text, lines.start(p[0]), p[0]), foldedBelow(text, p[1])}
			add(last[0], last[1])
		}
	}
	for _, f := range known {
		if meets(shown, f.Start, f.End) {
			add(f.Start, f.End)
		}
	}
	for _, v := range values {
		if meets(shown, v.s, v.e) {
			add(v.s, v.e)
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

// startOfLine returns where the line starts that has text[i]. A line can be as long as the
// text: for many places in one, there is lineStarts.
func startOfLine(text string, i int) int { return strings.LastIndexByte(text[:i], '\n') + 1 }

// lineStarts finds the lines of places that are in order. It reads the text once.
type lineStarts struct {
	text   string
	at, of int // of: where the line starts that has text[at]
}

func (l *lineStarts) start(i int) int {
	if i < l.of {
		return startOfLine(l.text, i)
	}
	if i > l.at {
		if n := strings.LastIndexByte(l.text[l.at:i], '\n'); n >= 0 {
			l.of = l.at + n + 1
		}
		l.at = i
	}
	return l.of
}

// lineBefore returns what stands before text[i] in its line, at most n bytes of it.
func lineBefore(text string, i, n int) string {
	s := text[max(0, i-n):i]
	return s[strings.LastIndexByte(s, '\n')+1:]
}

// endOfLine returns where the line ends that has text[i], its line break included.
func endOfLine(text string, i int) int {
	if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
		return i + n + 1
	}
	return len(text)
}

// foldedAbove returns where the block of base64 or hex starts that text[i] can be
// in (foldedBlocks), or i. Its line starts at s.
func foldedAbove(text string, s, i int) int {
	for s > 0 {
		above := startOfLine(text, s-1)
		if l := strings.TrimSpace(text[above:s]); !blockAlpha(l) {
			return s
		}
		s = above
		i = s
	}
	return i
}

// foldedBelow returns where that block ends, for text[:i] that ends in a line of it.
func foldedBelow(text string, i int) int {
	for e := endOfLine(text, max(i-1, 0)); e < len(text); {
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
