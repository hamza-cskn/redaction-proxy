package detect

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"path"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/anycase"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// A value that is hidden only where a rule finds it (InPlaceOnly) can be put
// elsewhere, by its marker. The places are in the store (store.Move), and here
// they are found in a text: in the content of a file (RedactFile), and in what
// git prints of files (MovedShown).

// What a place is told by: the letters and digits next to the value on either
// side, no space and no sign, as another tool writes other ones and git puts
// some in front of a line.
const (
	placeSide = 24 // so many are all that is looked at
	placePart = 8  // so many next to it tell the place in any file, when the rest changes
	placeSays = 4  // and so many in the file that holds the value; fewer say nothing
	// How far the line above is looked for.
	placeLines, placeBytes = 64, 4 << 10
)

// gitReads are the files that git reads for itself. What they say comes out of
// it as an author's name or in an error, where no place can be told. A value
// in one of them is hidden everywhere or not at all.
var gitReads = []string{".mailmap", ".gitattributes", ".gitmodules", ".git-blame-ignore-revs"}

// InPlaceOnly reports whether en, an entry of the store, is a value that is
// hidden only where a rule finds it, today's or another's: a plain word, a
// number, a name in the code.
func InPlaceOnly(en store.Entry) bool {
	en.Stale = false
	return !matched(en)
}

// Names of no file, for Hidden. With NoPlaces nothing is hidden by its place, and
// with RulesOnly no value is known either: a store that is empty hides that.
const NoPlaces, RulesOnly = "\x00", "\x00rules"

var noValues = buildKnown(nil, 0)

// HasPlaces reports whether a value can be hidden in file by its place.
func HasPlaces(file string) bool {
	return file != NoPlaces && file != RulesOnly && !anycase.Is(path.Base(file), gitReads...)
}

// PlaceOf returns where text[s:t] is, and how it stands there.
func (e *Engine) PlaceOf(text string, s, t int) (_ store.Place, how store.Matching, err error) {
	defer caught(&err)
	how = store.AsBytes
	if whole(text, s, t) {
		how = store.AsWord
	}
	return e.placeOf(text, s, t, false), how, nil
}

// placeOf is PlaceOf's first. alone: the lines around that of the value are not
// the file's.
//
// "value: admin" or "- admin" is on many a line. One that says so little is told
// by the lines around it, and in its own file by the one above that it belongs
// to by the indent.
func (e *Engine) placeOf(text string, s, t int, alone bool) (at store.Place) {
	parts := func(signs, of string, least int, before, behind string) (out []uint64) {
		if len(before) >= least {
			out = append(out, e.placeSum(signs[0], of, before[max(0, len(before)-placePart):]))
		}
		if len(behind) >= least {
			out = append(out, e.placeSum(signs[1], of, behind[:min(placePart, len(behind))]))
		}
		return out
	}
	i, j := s, t
	for i > 0 && s-i < placeSide && isWordByte(text[i-1]) {
		i--
	}
	for j < len(text) && j-t < placeSide && isWordByte(text[j]) {
		j++
	}
	if i < s {
		at.Glued = append(at.Glued, e.placeSum('+', text[i:s], ""))
	}
	if t < j {
		at.Glued = append(at.Glued, e.placeSum('+', "", text[t:j]))
	}
	above := ""
	if !alone {
		above = lineAbove(text, s)
		at.Near = []uint64{0} // never nil
	}
	before, behind := nextTo(text, s, t, false)
	at.Loose = parts("()", "", placeSays, before, behind)
	if !alone {
		at.Near = append(at.Near, parts("[]", above, placeSays, before, behind)...)
	}
	if len(before)+len(behind) >= placePart {
		at.Exact = e.placeSum('=', before, behind)
		at.Telling = parts("<>", "", placePart, before, behind)
		return at
	}
	from, to := max(0, s-placeSide), min(len(text), t+placeSide)
	line := text[from+strings.LastIndexAny(text[from:s], "\r\n")+1 : s]
	rest, _, _ := strings.Cut(strings.ReplaceAll(text[t:to], "\r", "\n"), "\n")
	line = strings.TrimLeft(line, " \t") + "\x00" + strings.TrimRight(rest, " \t")
	at.Loose = append(at.Loose, e.placeSum('~', "", line))
	if !alone {
		at.Near = append(at.Near, e.placeSum('^', above, line))
		before, behind = nextTo(text, s, t, true)
		at.Exact = e.placeSum('_', before, behind)
		at.Telling = parts("{}", "", placePart, before, behind)
	}
	return at
}

// nextTo returns the letters and digits next to text[s:t], on its line or
// with lines on those around it too. What git writes around the sides of a
// conflict is left out: it is the same in every file.
func nextTo(text string, s, t int, lines bool) (before, behind string) {
	collect := func(i, step int) string {
		var b []byte
		for ; i >= 0 && i < len(text) && len(b) < placeSide && (lines || text[i] != '\n' && text[i] != '\r'); i += step {
			if c := text[i]; isAlnum(c) || c >= utf8.RuneSelf {
				b = append(b, c)
			} else if c == '\n' {
				i += step * len(conflictMark(text, i, step))
			}
		}
		if step < 0 {
			slices.Reverse(b)
		}
		return string(b)
	}
	return collect(s-1, -1), collect(t, 1)
}

// conflictMark returns the line behind the line end text[i], or the one before it
// with step -1, if git wrote it before, between or behind the sides of a
// conflict; "" for any other, and for one that is longer than such a line is.
func conflictMark(text string, i, step int) string {
	const most = 256
	line, whole := "", true
	if step > 0 {
		line, _, whole = strings.Cut(text[i+1:min(len(text), i+1+most)], "\n")
		whole = whole || i+1+most >= len(text)
	} else {
		part := text[max(0, i-most):i]
		at := strings.LastIndexByte(part, '\n')
		line, whole = part[at+1:], at >= 0 || i <= most
	}
	if !whole || !isConflictMark(line) {
		return ""
	}
	return line
}

func isConflictMark(line string) bool {
	return len(line) >= 7 && strings.IndexByte("<|=>", line[0]) >= 0 && strings.Count(line[:7], line[:1]) == 7
}

// lineAbove returns the last letters and digits of the line that the one with
// text[at] belongs to: the next one above it with a smaller indent. An item of a
// list can have that of its key.
func lineAbove(text string, at int) string {
	text = text[max(0, at-placeBytes):at]
	indent := func(line string) int {
		rest := strings.TrimLeft(line, " \t")
		n := 2 * (len(line) - len(rest))
		if strings.HasPrefix(rest, "-") {
			n++
		}
		return n
	}
	own := -1
	for range placeLines {
		start := strings.LastIndexByte(text, '\n') + 1
		line := text[start:]
		if n := indent(line); own < 0 {
			own = n
		} else if n < own && strings.TrimSpace(line) != "" && !isConflictMark(line) {
			before, _ := nextTo(line, len(line), len(line), false)
			return before
		}
		if start == 0 {
			break
		}
		text = text[:start-1]
	}
	return ""
}

// placeSum is a sum that only this store makes. It is never 0.
func (e *Engine) placeSum(sign byte, a, b string) uint64 {
	h := make([]byte, 0, 16+4*placeSide)
	h = binary.LittleEndian.AppendUint64(h, e.store.SumKey())
	h = append(append(append(append(h, sign), a...), 0), b...)
	sum := sha256.Sum256(h)
	return max(1, binary.LittleEndian.Uint64(sum[:]))
}

// movedValues matches the values that were moved, at a version of them.
type movedValues struct {
	known   *knownSet
	version uint64
}

func (e *Engine) movedValues() *movedValues {
	v := e.store.MovedVersion()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.moved == nil || e.moved.version != v {
		entries, v := e.store.Moved()
		e.moved = &movedValues{buildKnown(entries, v), v}
	}
	return e.moved
}

// MovedValue is a value that was moved, where it stands in a text.
type MovedValue struct {
	Start, End int
	ID         string
	Type       marker.Type
	Value      string // must never be logged
	Place      store.Place
	Seen       store.Seen
}

// MovedIn returns where the values that were moved are in text, in order. files
// are those that text may be of, by Origin.Ref; "", it can be of any. alone:
// text has lines of one, but not as they stand there.
func (e *Engine) MovedIn(text string, alone bool, files ...string) (_ []MovedValue, err error) {
	defer caught(&err)
	return e.movedIn(text, everything, alone, files...), nil
}

// everything is all parts of a text, for movedIn.
var everything = [][2]int{{0, math.MaxInt}}

// movedIn is MovedIn for the parts of text that are shown, in order.
func (e *Engine) movedIn(text string, shown [][2]int, alone bool, files ...string) []MovedValue {
	known := e.movedValues().known
	find := func(text string) []Finding {
		return slices.DeleteFunc(known.find(text), func(f Finding) bool { return !meets(shown, f.Start, f.End) })
	}
	fs := find(text)
	if len(fs) == 0 {
		return nil
	}
	if masked, markers := e.maskRegistered(text); len(markers) > 0 {
		fs = find(masked)
	}
	var out []MovedValue
	for _, f := range fs {
		v := MovedValue{Start: f.Start, End: f.End, ID: f.of.ID, Type: f.of.Type, Value: f.of.Value, Place: e.placeOf(text, f.Start, f.End, alone)}
		for _, file := range files {
			if HasPlaces(file) {
				v.Seen = max(v.Seen, e.store.SeenAt(v.ID, file, v.Place))
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Start < b.Start || a.Start == b.Start && (a.End > b.End || a.End == b.End && a.ID < b.ID)
	})
	return out
}

// byPlace is movedIn, but for what stands where no marker can (InStrings).
func (e *Engine) byPlace(text string, shown [][2]int, alone bool, files ...string) []MovedValue {
	at := e.movedIn(text, shown, alone, files...)
	if len(at) == 0 {
		return nil
	}
	in := InStrings(text)
	return slices.DeleteFunc(at, func(v MovedValue) bool { return !in(v.Start, v.End) })
}

// MovedShown is RedactShown for what is hidden by its place (MovedIn), and no rule
// needs to find there.
func (e *Engine) MovedShown(text string, shown [][2]int, alone bool, files ...string) (_ []Cut, err error) {
	defer caught(&err)
	return e.hideMoved(text, Result{Text: text}, e.byPlace(text, shown, alone, files...), store.Origin{Source: store.SourceSandbox}).cuts(0), nil
}

// hideMoved hides those of at, moved values in text, in res too, which is what
// the rules made of text. What they hide a part of is left alone.
func (e *Engine) hideMoved(text string, res Result, at []MovedValue, o store.Origin) Result {
	was, longer := make([][2]int, len(res.Spans)), 0 // where in text they are
	for i, s := range res.Spans {
		was[i] = [2]int{s.Start + longer, s.Start + longer + len(s.Real)}
		longer += len(s.Real) - (s.End - s.Start)
	}
	end, next := 0, 0
	at = slices.DeleteFunc(at, func(v MovedValue) bool {
		for next < len(was) && was[next][1] <= v.Start {
			next++
		}
		if v.Seen == store.InClear || v.Start < end || next < len(was) && was[next][0] < v.End {
			return true
		}
		end = v.End
		return false
	})
	if len(at) == 0 {
		return res
	}
	by, mks := make([]string, len(at)), make([]string, len(at))
	for i, v := range at {
		if mks[i] = marker.Format(v.Type, v.ID); e.dry {
			mks[i] = e.cutOf(v.Value)
		}
		if by[i] = mks[i]; e.dry {
			continue
		}
		e.store.Share(v.ID)
		if text[v.Start:v.End] == v.Value {
			by[i] = e.shown(mks[i], v.Value, o)
		}
	}
	for {
		var b strings.Builder
		var all, mine []Span
		last, next := 0, 0
		put := func(s, t int, by string) {
			b.WriteString(text[last:s])
			all = append(all, Span{Start: b.Len(), End: b.Len() + len(by), Real: text[s:t]})
			b.WriteString(by)
			last = t
		}
		before := func(at int) { // what the rules hide up to there
			for ; next < len(was) && was[next][0] < at; next++ {
				put(was[next][0], was[next][1], res.Text[res.Spans[next].Start:res.Spans[next].End])
			}
		}
		for i, v := range at {
			before(v.Start)
			put(v.Start, v.End, by[i])
			mine = append(mine, all[len(all)-1])
		}
		before(len(text) + 1)
		b.WriteString(text[last:])
		if !e.lost(b.String(), mine, by, mks) {
			res.Text, res.Spans = b.String(), all
			break
		}
	}
	for _, v := range at {
		res.Findings = append(res.Findings, Finding{Start: v.Start, End: v.End, Type: v.Type, Rule: "moved-value", Value: text[v.Start:v.End]})
	}
	return res
}

// InStrings returns whether a part of text is where a marker can stand: not
// outside of the strings of a JSON document, which would be none any more.
func InStrings(text string) func(s, t int) bool {
	if !JSONDocument(text) {
		return func(int, int) bool { return true }
	}
	in := jsonStrings(text)
	return func(s, t int) bool {
		i := sort.Search(len(in), func(i int) bool { return in[i][1] >= t })
		return i < len(in) && in[i][0] <= s
	}
}
