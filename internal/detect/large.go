package detect

import (
	"math/bits"
	"slices"
	"sort"
	"strings"
	"unicode"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Large values. A value over maxStoredLen is no entry of the store, so only
// what stands around it says that it is one: a secret's name, a file's. A
// diff, a blame, a copy or a new file name doesn't say it. So the store keeps
// sums of the value's pieces (store.Large), and its text is known by them:
//
//   - windows of largeWin characters, side by side over each run of the value
//     that has no blank and no quote in it, and one at the run's end. Any
//     2*largeWin-1 characters of a run hold one, so they are found behind a
//     diff's sign, in lines wrapped anew and where the text is cut off;
//   - of a value folded over lines, each line as a whole. It is found where a
//     line of the text ends with it.
//
// A piece that reads as text has no sum: other text has it too.

const (
	largeWin = 32
	// largeGap is how far two windows in a line may be apart and still be of
	// one value: what a changed character or an escape between them hides.
	largeGap = 4 * largeWin
	// codeRun is the length from which a run with a sign of code in it can be
	// told from code: a shorter one has too few pieces.
	codeRun = 1 << 10

	ruleLarge = "known-value-large"
	// What is cut because it is too much to judge: a block folded over
	// lines, a run past the scan's budget.
	ruleFolded, ruleBudget = "folded-cut", "decode-budget"
)

// The low bits of a sum say what it is the sum of.
const (
	sumHead = 1 << iota // a window a run begins with
	sumTail             // a window a run ends with
	sumLine             // a line, no window
	sumBits = iota
)

// sumMod is the prime that sums are taken by: they have 61 bits.
const sumMod = 1<<61 - 1

func mulMod(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	s := (hi<<3 | lo>>61) + lo&sumMod
	if s >= sumMod {
		s -= sumMod
	}
	return s
}

// summer makes the sums: characters are the digits of a number in a base only
// the store knows. So the sum of a window follows from that of the window one
// character before.
type summer struct {
	base uint64
	out  [256]uint64 // what takes a character out that leaves the window
}

func newSummer(key uint64) *summer {
	h := &summer{base: 256 + key%(sumMod-256)}
	top := uint64(1)
	for range largeWin {
		top = mulMod(top, h.base)
	}
	for c := range h.out {
		h.out[c] = (sumMod - mulMod(uint64(c), top)) % sumMod
	}
	return h
}

func (h *summer) roll(sum uint64, in byte, out uint64) uint64 {
	return (mulMod(sum, h.base) + uint64(in) + out) % sumMod
}

func (h *summer) of(s string) uint64 {
	sum := uint64(0)
	for i := range len(s) {
		sum = h.roll(sum, s[i], 0)
	}
	return sum
}

// runByte says which characters a run is made of: all but a blank, what ends
// a string and what begins an escape.
var runByte = func() (t [256]bool) {
	for c := '!'; c <= '~'; c++ {
		t[c] = !strings.ContainsRune("\"'`\\", c)
	}
	return t
}()

const codeSigns = "(){}[]<>;,"

// learnLarge registers v, which rule found and which is cut, as a large value.
// A block nobody judged is none, only its lines are known, and so it is with
// what isn't matched in pieces at any size (secretType): a mail in base64 with
// an address in it. A run past the budget is judged wherever else it stands.
func (e *Engine) learnLarge(v string, t marker.Type, rule string, o store.Origin) {
	unjudged := rule == ruleFolded || !secretType(t)
	if e.dry || rule == ruleBudget || unjudged && !strings.Contains(v, "\n") || !unjudged && len(v) <= maxStoredLen {
		return
	}
	if unjudged && 2*len(e.knownValues().large.find(v, true)) > strings.Count(v, "\n") {
		return // a diff's: its lines are known without their signs
	}
	o.Rule = rule
	e.store.RegisterLarge(v, t, unjudged, o, func() store.Sums {
		sums := e.sums.lines(v)
		if !unjudged {
			sums = e.sums.windows(sums, v, armored(t))
		}
		slices.Sort(sums)
		return slices.Compact(sums)
	})
}

// windows adds the sums of the windows of v to sums. In a key's block only
// base64 counts: one without an END line goes on over the text below it.
func (h *summer) windows(sums store.Sums, v string, key bool) store.Sums {
	folded := false // the run before ended at a line's end: this one may go on with it
	for i := 0; i < len(v); {
		s := i
		for i < len(v) && runByte[v[i]] {
			i++
		}
		if run := v[s:i]; len(run) >= largeWin && (!key || blockAlpha(run)) && opaqueRun(run) {
			ends := i == len(v) || !lineEnd(v[i:])
			for at, last := 0, len(run)-largeWin; ; at = min(at+largeWin, last) {
				if w := run[at : at+largeWin]; !monotone(w) && !readsAsText(w) && !b64OfText(w) {
					n := h.of(w) << sumBits
					if at == 0 && !folded {
						n |= sumHead
					}
					if at == last && ends {
						n |= sumTail
					}
					sums = append(sums, n)
				}
				if at == last {
					break
				}
			}
		}
		if i > s {
			folded = false
		}
		folded = folded || i < len(v) && lineEnd(v[i:])
		for i < len(v) && v[i] == '\\' { // an escape's letter is no part of the next run
			i++
		}
		i++
	}
	return sums
}

// lineEnd reports whether a line ends where s begins, as it is or escaped,
// once or more often.
func lineEnd(s string) bool {
	t := strings.TrimLeft(s, "\\")
	return t != "" && (t[0] == '\n' || t[0] == '\r' || len(t) < len(s) && (t[0] == 'n' || t[0] == 'r'))
}

// lines returns the sums of the lines of v that are base64 or hex and nothing
// else, and of the shorter line that ends them. A value on one line has none.
func (h *summer) lines(v string) store.Sums {
	if !strings.Contains(v, "\n") {
		return nil
	}
	var sums store.Sums
	full := false // the line above is one
	for line := range strings.Lines(v) {
		line = strings.Trim(line, " \t\r\n")
		if !blockAlpha(line) {
			full = false
			continue
		}
		if short := len(line) < largeWin; short && full && !wordBelow(line) || !short && !monotone(line) && opaqueRun(line) {
			sums = append(sums, h.of(line)<<sumBits|sumLine)
		}
		full = len(line) >= largeWin
	}
	return sums
}

// monotone reports whether w says little: it has few characters, or one piece
// over and over. Zeros in base64 are in every binary file.
func monotone(w string) bool {
	var seen [256]bool
	n := 0
	for i := range len(w) {
		if !seen[w[i]] {
			seen[w[i]] = true
			n++
		}
	}
	if n < 8 {
		return true
	}
	for p := n; p <= len(w)/2; p++ {
		if w[p:] == w[:len(w)-p] {
			return true
		}
	}
	return false
}

// opaqueRun reports whether run, which has no blank in it, is a value rather
// than text or code: most of the pieces looked at take more tokens.
func opaqueRun(run string) bool {
	return (len(run) >= codeRun || !strings.ContainsAny(run, codeSigns)) && opaquePieces(run)
}

// opaquePieces reports whether of the pieces of v looked at no more than half
// read as text. Of minified code four of five do.
func opaquePieces(v string) bool {
	const most, size = 16, 64
	if len(v) <= size {
		return !readsAsText(v)
	}
	n, text := min(most, (len(v)+size-1)/size), 0
	for i := range n {
		at := i * (len(v) - size) / (n - 1)
		if readsAsText(v[at : at+size]) {
			text++
		}
	}
	return 2*text <= n
}

// readsAsText reports whether p, a piece of a value, reads as text. Of random
// characters, in base64, hex or any others, no piece of 64 reaches 2.25 bytes
// per token.
func readsAsText(p string) bool {
	return foreignText(p) || strings.IndexFunc(p, unicode.IsLetter) >= 0 && 4*len(p) >= 9*tokenCount(p)
}

// larges finds the large values of the store. It is never changed, a scan
// holds on to the one it began with.
type larges struct {
	h     *summer
	vals  []store.Large // without their sums
	sets  []largeSet
	lines bool // there are sums of lines
}

// largeSet holds the sums of some values. A new value's set is joined with
// those of about its size, so taking in one after the other costs little, and
// there are few sets to look in.
type largeSet struct {
	sums   []uint64 // in order
	of     []int32  // whose each is, in larges.vals
	filter []uint64 // the bits that the first bits of the sums name
	shift  int
}

// with returns l with more values.
func (l *larges) with(h *summer, vals []store.Large) *larges {
	if len(vals) == 0 {
		return l
	}
	n := &larges{h: h}
	if l != nil {
		*n = *l
	}
	n.vals, n.sets = slices.Clip(n.vals), slices.Clone(n.sets) // l stays as it is
	for _, v := range vals {
		s := largeSet{sums: v.Sums, of: slices.Repeat([]int32{int32(len(n.vals))}, len(v.Sums))}
		v.Sums = nil
		n.vals = append(n.vals, v)
		if len(s.sums) == 0 {
			continue
		}
		n.lines = n.lines || slices.ContainsFunc(s.sums, func(sum uint64) bool { return sum&sumLine != 0 })
		for k := len(n.sets) - 1; k >= 0 && len(n.sets[k].sums) < 2*len(s.sums); k-- {
			s, n.sets = joinSets(n.sets[k], s), n.sets[:k]
		}
		// 16 bits for a sum: of 16 windows of other text one is looked up.
		room := bits.Len(uint(16*len(s.sums) - 1))
		s.shift, s.filter = 64-room, make([]uint64, (1<<room+63)/64)
		for _, sum := range s.sums {
			b := sum >> s.shift
			s.filter[b/64] |= 1 << (b % 64)
		}
		n.sets = append(n.sets, s)
	}
	return n
}

func joinSets(a, b largeSet) largeSet {
	n := len(a.sums) + len(b.sums)
	s := largeSet{sums: make([]uint64, 0, n), of: make([]int32, 0, n)}
	for i, j := 0, 0; i < len(a.sums) || j < len(b.sums); {
		if j == len(b.sums) || i < len(a.sums) && a.sums[i] <= b.sums[j] {
			s.sums, s.of = append(s.sums, a.sums[i]), append(s.of, a.of[i])
			i++
		} else {
			s.sums, s.of = append(s.sums, b.sums[j]), append(s.of, b.of[j])
			j++
		}
	}
	return s
}

// lookup returns the value that has a piece with this sum, a line or a window
// (kind), and the sum's flags. A judged value comes before an unjudged one,
// which only counts with all.
func (l *larges) lookup(sum, kind uint64, all bool) (val int32, flags uint64, ok bool) {
	from := sum << sumBits
	for i := range l.sets {
		s := &l.sets[i]
		if b := from >> s.shift; s.filter[b/64]>>(b%64)&1 == 0 {
			continue
		}
		for j := sort.Search(len(s.sums), func(j int) bool { return s.sums[j] >= from }); j < len(s.sums) && s.sums[j]>>sumBits == sum; j++ {
			unjudged := l.vals[s.of[j]].Unjudged
			if s.sums[j]&sumLine != kind || unjudged && !all {
				continue
			}
			if !ok || l.vals[val].Unjudged && !unjudged {
				val = s.of[j]
			}
			flags, ok = flags|s.sums[j], true
		}
	}
	return val, flags, ok
}

// largeHit is text[s:e], a part of the value val.
type largeHit struct {
	s, e int
	val  int32
	// head, tail: a run of the value begins or ends here, what stands beyond
	// is no part of it.
	head, tail bool
}

// find returns the parts of large values in text, each within its line. all:
// those of values nobody judged too.
func (l *larges) find(text string, all bool) []largeHit {
	if l == nil {
		return nil
	}
	var hits []largeHit
	above := false // the line above has one
	for ls := 0; ls < len(text); {
		le := len(text)
		if i := strings.IndexByte(text[ls:], '\n'); i >= 0 {
			le = ls + i
		}
		n := len(hits)
		if hits = l.inLine(hits, text, ls, le, all); len(hits) == n && l.lines {
			hits = l.wholeLine(hits, text, ls, le, above, all)
		}
		above = len(hits) > n
		ls = le + 1
	}
	return hits
}

// inLine adds the parts of large values in text[ls:le], one line, that hold a
// window.
func (l *larges) inLine(hits []largeHit, text string, ls, le int, all bool) []largeHit {
	first := len(hits)
	for i := ls; i+largeWin <= le; {
		// A window is of a run: the last other byte in its place says where
		// the next one can begin.
		j := i + largeWin - 1
		for j >= i && runByte[text[j]] {
			j--
		}
		if j >= i {
			i = j + 1
			continue
		}
		sum := l.h.of(text[i : i+largeWin])
		for i += largeWin; ; i++ {
			if val, flags, ok := l.lookup(sum, 0, all); ok {
				s, tail := i-largeWin, flags&sumTail != 0
				if n := len(hits); n > first && s-hits[n-1].e <= largeGap && (s <= hits[n-1].e || !strings.ContainsAny(text[hits[n-1].e:s], " \t\"'`")) {
					hits[n-1].e, hits[n-1].tail = i, tail
				} else {
					hits = append(hits, largeHit{s, i, val, flags&sumHead != 0, tail})
				}
			}
			if i == le || !runByte[text[i]] {
				break
			}
			sum = l.h.roll(sum, text[i], l.h.out[text[i-largeWin]])
		}
	}
	for i := first; i < len(hits); i++ {
		hits[i].grow(text, ls, le)
	}
	return hits
}

// grow takes to h what may be left of the value where the text was cut off or
// changed: less than two windows, up to what no value goes over.
func (h *largeHit) grow(text string, ls, le int) {
	for n := 0; !h.head && n < 2*largeWin && h.s > ls; n++ {
		c := text[h.s-1]
		if c == '\\' && text[h.s] == '/' { // JSON's slash
			h.s--
			continue
		}
		if !runByte[c] || strings.IndexByte(codeSigns+"=:", c) >= 0 || h.s-1 == ls && (c == '+' || c == '-') ||
			h.s-1 > ls && text[h.s-2] == '\\' && c != '/' {
			break // a name before the value, a diff's sign, an escape
		}
		h.s--
	}
	for n := 0; !h.tail && n < 2*largeWin && h.e < le; n++ {
		if c := text[h.e]; c == '\\' && h.e+1 < le && text[h.e+1] == '/' {
			h.e++
		} else if !runByte[c] || strings.IndexByte(codeSigns, c) >= 0 {
			break
		}
		h.e++
	}
}

// wholeLine adds the line of a large value that text[ls:le], a line, ends
// with. above: the line above is one, so this can be its last, shorter line.
func (l *larges) wholeLine(hits []largeHit, text string, ls, le int, above, all bool) []largeHit {
	line := strings.TrimRight(text[ls:le], " \t\r")
	s := len(strings.TrimRight(line, "="))
	for s > 0 && isB64Char(line[s-1]) {
		s--
	}
	for ; s < len(line) && (above || len(line)-s >= largeWin); s++ {
		if val, _, ok := l.lookup(l.h.of(line[s:]), sumLine, all); ok {
			return append(hits, largeHit{s: ls + s, e: ls + len(line), val: val})
		}
		if c := line[s]; c != '+' && c != '-' { // else a diff's sign, perhaps
			break
		}
	}
	return hits
}

// largeFindings returns the parts of large values in text. Lines right below
// each other, with nothing else before them, are one.
func (k *knownSet) largeFindings(text string) []Finding {
	var out []Finding
	for _, h := range k.large.find(text, true) {
		f := Finding{Start: h.s, End: h.e, Type: k.large.vals[h.val].Type, Rule: ruleLarge, cut: true}
		if k.large.vals[h.val].Unjudged {
			f.Rule = ruleFolded
		}
		if n := len(out) - 1; n >= 0 && out[n].Rule == f.Rule && below(text, out[n].Start, out[n].End, f.Start) {
			out[n].End = f.End
			continue
		}
		out = append(out, f)
	}
	return out
}

// below reports whether text[s:e], from the start of its line, and what
// begins at next, on the line below, have only blanks before and between them.
func below(text string, s, e, next int) bool {
	between := text[e:next]
	return strings.Count(between, "\n") == 1 && blank(between) && blank(text[strings.LastIndexByte(text[:s], '\n')+1:s])
}

// inBlocks fits what largeFindings found in text to its folded blocks. From
// the first part of a large value in one to the last it is one value, a line
// between that nobody knows too. Not in a diff's lines: a sign is a character
// of base64 as well, and what it says is to stay. Of a value nobody judged
// half of the block's lines have to be there: this block was judged, and
// other images begin with the same line.
func inBlocks(text string, fs []Finding, blocks []foldBlock) []Finding {
	lines := func(s, e int) int { return 1 + strings.Count(text[s:e], "\n") }
	var kept []Finding
	for len(fs) > 0 {
		i := sort.Search(len(blocks), func(i int) bool { return blocks[i].e > fs[0].Start })
		if i == len(blocks) || fs[0].End <= blocks[i].s {
			kept, fs = append(kept, fs[0]), fs[1:]
			continue
		}
		bl, n, known := blocks[i], 0, 0
		for ; n < len(fs) && fs[n].Start < bl.e; n++ {
			known += lines(fs[n].Start, fs[n].End)
		}
		in := fs[:n]
		fs = fs[n:]
		if signed(text[strings.LastIndexByte(text[:bl.s], '\n')+1 : bl.e]) {
			kept = append(kept, in...)
		} else if j := slices.IndexFunc(in, func(f Finding) bool { return f.Rule == ruleLarge }); j >= 0 {
			f := in[j]
			f.Start, f.End = in[0].Start, in[n-1].End
			kept = append(kept, f)
		} else if 2*known >= lines(bl.s, bl.e) {
			kept = append(kept, in...)
		}
	}
	return kept
}

// signed reports whether block is of a diff: its lines begin with a sign or a
// blank, and one with a sign. Of the lines of a value one in 64 begins with +.
func signed(block string) bool {
	sign := false
	for line := range strings.Lines(block) {
		if c := line[0]; c == '+' || c == '-' {
			sign = true
		} else if !isSpace(c) {
			return false
		}
	}
	return sign
}

// beside returns what of the pieces ps no finding of fs covers. A value of its
// own in a large one, a password in a file of credentials, keeps its marker.
func beside(text string, ps, fs []Finding) []Finding {
	if len(ps) == 0 {
		return nil
	}
	spans := make([][2]int, len(fs))
	for i, f := range fs {
		spans[i] = [2]int{f.Start, f.End}
	}
	var out []Finding
	for i, p := range outside(text, len(ps), func(i int) (int, int) { return ps[i].Start, ps[i].End }, spans) {
		for _, s := range p {
			f := ps[i]
			f.Start, f.End = s[0], s[1]
			out = append(out, f)
		}
	}
	return out
}

// outside returns for each of n pieces of text, in order of their start, the
// parts of it outside of spans.
func outside(text string, n int, piece func(int) (s, e int), spans [][2]int) [][][2]int {
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	joined := spans[:0]
	for _, s := range spans {
		if k := len(joined); k > 0 && s[0] <= joined[k-1][1] {
			joined[k-1][1] = max(joined[k-1][1], s[1])
			continue
		}
		joined = append(joined, s)
	}
	out := make([][][2]int, n)
	for i := range out {
		s, e := piece(i)
		for len(joined) > 0 && joined[0][1] <= s {
			joined = joined[1:]
		}
		k := 0
		for k < len(joined) && joined[k][0] < e {
			k++
		}
		out[i] = clipSpan(text, s, e, joined[:k])
	}
	return out
}

// largeHits adds the judged large values in text to hits. The lines of one
// are one hit.
func (k *knownSet) largeHits(text string, hits []KnownHit) []KnownHit {
	found := k.large.find(text, false)
	if len(found) == 0 {
		return hits
	}
	joined := found[:0]
	for _, h := range found {
		if n := len(joined); n > 0 && joined[n-1].val == h.val && h.s-joined[n-1].e <= largeGap {
			joined[n-1].e = h.e
			continue
		}
		joined = append(joined, h)
	}
	spans := make([][2]int, len(hits))
	for i, h := range hits {
		spans[i] = [2]int{h.Start, h.End}
	}
	for i, p := range outside(text, len(joined), func(i int) (int, int) { return joined[i].s, joined[i].e }, spans) {
		v := k.large.vals[joined[i].val]
		for _, s := range p {
			hits = append(hits, KnownHit{Start: s[0], End: s[1], ID: v.ID, Type: v.Type, Large: true})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Start < hits[j].Start })
	return hits
}

// largeScan finds the windows of large values in a stream.
type largeScan struct {
	sum  uint64
	run  int // how many bytes of a run came last
	last [largeWin]byte
}

func (s *largeScan) write(l *larges, p []byte) *KnownHit {
	for _, c := range p {
		if !runByte[c] {
			s.run, s.sum = 0, 0
			continue
		}
		at, out := s.run%largeWin, uint64(0)
		if s.run >= largeWin {
			out = l.h.out[s.last[at]]
		}
		s.sum, s.last[at] = l.h.roll(s.sum, c, out), c
		if s.run++; s.run >= largeWin {
			if val, _, ok := l.lookup(s.sum, 0, false); ok {
				return &KnownHit{ID: l.vals[val].ID, Type: l.vals[val].Type, Large: true}
			}
		}
	}
	return nil
}

// held returns how many of the last bytes a window can still make a part of a
// large value. A few don't count: they say nothing yet, and a message can end
// with them.
func (s *largeScan) held() int {
	if s.run < largeWin/4 {
		return 0
	}
	return min(s.run, 2*largeWin-1)
}
