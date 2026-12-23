package detect

import (
	"strings"
	"unicode/utf8"

	"redactproxy/internal/store"
)

// A text that is too long to be read whole, or that has to go on while it still
// comes, is read in pieces. The sandbox often chooses how long a text is, so in
// a long one nothing may show that is hidden in a short one. What makes a value
// a secret can stand far before it, or behind it, and a value can be longer
// than a piece. So
//
//   - each piece is read with the text before it, and with what follows if
//     nobody waits for the text;
//   - a value that isn't at its end yet is held back, or, too long for the
//     store, cut and left out up to its end;
//   - every byte is read a bounded number of times, whatever stays open.
const (
	// streamContext is how much of the text already passed on a piece is read
	// with. A name stands anywhere before its value in the object around both.
	streamContext = 16 << 10
	// nearContext is how much of that all rules read with a small piece that goes
	// on as it comes, such as a line of a log: they take 10 ms for 16 KiB. What
	// finds a value by what stands far from it reads all of it (farSecrets), and
	// takes a tenth of a millisecond.
	nearContext = 256
	// streamPiece is how much of a long text is read at once, and streamAhead
	// how much of it waits for the next piece.
	streamPiece = 128 << 10
	streamAhead = 16 << 10
	// streamHold is the longest value held back: more than the store takes
	// (maxStoredLen) and than a block that is judged has (maxFoldedLen).
	streamHold = 32 << 10
	// streamWait is how much is held back of a line, or of a key's block, that
	// doesn't end.
	streamWait = 64 << 10
	// streamBeside is how much is kept of what stands on each side of a BEGIN line:
	// the lines of a key in a log are told by it.
	streamBeside = 1000
)

// TextStream redacts text that arrives in pieces, such as a streamed response
// (D-55). It never cuts a value in two that the store takes. It is not safe for
// concurrent use.
type TextStream struct {
	// Reads, if set, returns how a text reads whose lines have something before
	// what they say. It is as long as the text, byte for byte.
	Reads func(text string) string
	// Before, if set, is what becomes of a text that goes on before anything
	// else is looked for in it.
	Before func(text string) (string, error)

	e       *Engine
	p       Profile
	o       store.Origin
	pending string // text not yet passed on
	tried   int    // up to where pending was read and held back
	wait    int    // how long a line is before it goes on without its end
	closed  bool   // nothing follows
	sent    string // the original text that was passed on last
	begin   string // the line before sent that opens a key's block, if nothing has closed it
	long    *longValue

	piece, ahead int // streamPiece, streamAhead
}

// longValue is a value that was cut before it ended. What follows of it is left
// out.
type longValue struct {
	Finding
	lines bool                  // it can go on below
	ends  func(text string) int // how much of the text that follows is of it
	text  string                // its end, as far as it has come
	fresh int                   // how much of that isn't learned yet
}

// NewTextStream returns a stream that redacts with profile p and registers
// values with origin o.
func (e *Engine) NewTextStream(p Profile, o store.Origin) *TextStream {
	return &TextStream{e: e, p: p, o: o, piece: streamPiece, ahead: streamAhead, wait: streamWait}
}

// By sets the engine that reads what follows. The one for what a host answers
// changes with what the host got (ForAnswers).
func (s *TextStream) By(e *Engine) *TextStream {
	s.e = e
	return s
}

// Holds reports whether text is held back.
func (s *TextStream) Holds() bool { return s.pending != "" }

// Write adds a part of a long text that nobody reads as it comes, and returns
// the redacted text that can be passed on now.
func (s *TextStream) Write(text string) (string, error) {
	var out strings.Builder
	for text != "" {
		n := min(len(text), max(1, s.piece-len(s.pending)))
		s.pending, text = s.pending+text[:n], text[n:]
		if len(s.pending) < s.piece {
			break
		}
		t, err := s.pass(cutBefore(s.pending, len(s.pending)-s.ahead), streamContext)
		if err != nil {
			return "", err
		}
		out.WriteString(t)
	}
	return out.String(), nil
}

// Lines adds a part of a text that is read as it comes, a log that is followed,
// and returns the lines that have ended. One that is too long is passed on up to
// a blank.
func (s *TextStream) Lines(text string) (string, error) {
	s.pending += text
	cut := strings.LastIndexByte(s.pending, '\n') + 1
	if cut == 0 && len(s.pending) >= s.wait {
		cut = cutBefore(s.pending, len(s.pending)-s.ahead)
	}
	out, err := s.now(cut)
	if cut > 0 {
		s.wait = max(streamWait, len(s.pending)+s.ahead)
	}
	return out, err
}

// Words returns the words of a line that hasn't ended: all but the last, which
// may still go on (values are runs of non-space characters).
func (s *TextStream) Words() (string, error) {
	return s.now(strings.LastIndexAny(s.pending, " \t\r\n") + 1)
}

// Whole adds text that ends where what it says does, such as an event, and
// returns it.
func (s *TextStream) Whole(text string) (string, error) {
	s.pending += text
	return s.now(len(s.pending))
}

// Message returns text, which goes on by itself and can't wait for what follows.
// It is read as the lines below those before it.
func (s *TextStream) Message(text string) (string, error) {
	s.pending, s.closed = text, true
	out, err := s.pass(len(text), nearContext)
	if s.closed = false; !strings.HasSuffix(text, "\n") {
		s.sent += "\n"
	}
	return out, err
}

// Close returns the redacted rest of the text.
func (s *TextStream) Close() (string, error) {
	s.closed = true
	return s.pass(len(s.pending), streamContext)
}

// now passes on the pending text up to cut, but for a key whose END line is yet
// to come.
func (s *TextStream) now(cut int) (string, error) {
	if i := strings.LastIndex(s.pending[:cut], "-----BEGIN"); i >= 0 && len(s.pending)-i < streamWait && !strings.Contains(s.pending[i:cut], "-----END") {
		cut = i
	}
	if cut <= s.tried {
		return "", nil
	}
	return s.pass(cut, nearContext)
}

// pass redacts the pending text up to cut and returns it. It is read with what
// has come behind the cut, and by all rules with the last near bytes before it.
func (s *TextStream) pass(cut, near int) (_ string, err error) {
	defer caught(&err)
	if cut -= s.skip(cut); cut <= 0 || s.long != nil {
		return "", nil
	}
	before := s.Before
	for i := 0; ; i++ {
		v := s.e.store.Version()
		kept, at, long := s.find(cut, near)
		if at > 0 && before != nil {
			text, err := before(s.pending[:at])
			if err != nil {
				return "", err
			}
			if before = nil; text != s.pending[:at] {
				s.pending, cut = text+s.pending[at:], len(text)
				continue
			}
		}
		if at == 0 {
			s.tried = cut
			return "", nil
		}
		res, err := s.e.apply(s.pending[:at], kept, s.o)
		if err != nil {
			return "", err
		}
		if s.e.store.Version() == v || i >= 2 {
			s.keep(at)
			s.tried, s.long = max(0, cut-at), long
			return res.Text, nil
		}
	}
}

// find returns what is found in the pending text up to at, which is cut unless a
// value goes on there. One that can be held back is. Another goes on as far as
// it has come: it is one that is cut in any text, and long if it may go on.
func (s *TextStream) find(cut, context int) (kept []Finding, at int, long *longValue) {
	near, rest := s.sent, s.pending
	if n := max(len(rest)/4, context); n < streamContext {
		near = near[contextFrom(near, n):]
	}
	if n := wholeGroups(near+rest) - len(near); n >= cut && !s.closed {
		rest = rest[:n]
	}
	at = cut
	for _, f := range s.e.scanWith(s.read(near+rest), s.p, s.o, nil, s.far(len(near), rest)...) {
		from, to := max(0, f.Start-len(near)), f.End-len(near)
		if to <= 0 {
			continue // in what was passed on
		}
		if from >= at {
			break
		}
		if to > at && to-from <= streamHold {
			return kept, from, nil
		}
		f.Start, f.End, f.Value = from, to, rest[from:to]
		at = max(at, to)
		// The next line can be of one that has lines, if it hasn't come as a whole. What
		// the store holds of a large value is found again by itself.
		lines := strings.Contains(f.Value, "\n")
		open := to == len(rest) || lines && !strings.Contains(strings.TrimLeft(rest[to:], " \t\r\n"), "\n")
		if open && len(f.Value) > maxStoredLen && f.Rule != ruleLarge && !s.closed {
			at, f.cut = to, true
			long = &longValue{Finding: f, lines: lines, ends: s.endOf(f), text: ending(f.Value, maxStoredLen+1)}
		}
		kept = append(kept, f)
	}
	return kept, at, long
}

func (s *TextStream) read(text string) string {
	if s.Reads == nil {
		return text
	}
	return s.Reads(text)
}

// far returns what is a secret in rest, the pending text, by what stands far before
// it, as findings in the last n bytes sent and rest.
func (s *TextStream) far(n int, rest string) []Finding {
	text := s.begin + s.sent + rest
	if n == len(s.sent) && s.begin == "" && !strings.Contains(text, `"kty"`) {
		return nil // all rules read it
	}
	text = s.read(text)
	first := len(text) - len(rest) - n
	var out []Finding
	for _, f := range farSecrets(text, saysValue(text[first:])) {
		if f.End > first+n && !noSecret(text, f) {
			f.Start, f.End, f.Guess = max(0, f.Start-first), f.End-first, guessed(f.Rule)
			out = append(out, f)
		}
	}
	return out
}

// farSecrets finds the secrets of text that something says which can stand far
// from them: a key's BEGIN line, its type, a name in the same object, which may be
// one that hasn't ended. Only the last takes time.
func farSecrets(text string, pairs bool) []Finding {
	out := append(keyBlocks(text), jwkMembers(text+"}")...)
	if !pairs {
		return out
	}
	out = append(out, pairedSecrets(text, false)...)
	if r := inEnglish(text); r != nil {
		for _, f := range r.back(pairedSecrets(r.text, false)) {
			if !sentence(text[f.Start:f.End]) { // as in scanInEnglish
				out = append(out, f)
			}
		}
	}
	return out
}

// keep takes the first n bytes of the pending text to what was passed on.
func (s *TextStream) keep(n int) {
	text := s.sent + s.pending[:n]
	from := contextFrom(text, streamContext)
	if lines := armorLines(text[:from]); len(lines) > 0 {
		s.begin = ""
		if a := lines[len(lines)-1]; a.opens {
			// Far enough above what follows that this isn't right below it.
			s.begin = text[max(startOfLine(text, a.start), a.start-streamBeside):min(endOfLine(text, a.end), a.end+streamBeside)] +
				"\n" + strings.Repeat(". ", keyGap) + "\n"
		}
	}
	if s.begin != "" && len(armorLines(text[from:])) > 0 {
		s.begin = ""
	}
	s.sent, s.pending = text[from:], s.pending[n:]
}

// skip leaves out what is still of the long value in the pending text up to cut
// and returns how much that is. If nothing else has come, more of it may.
func (s *TextStream) skip(cut int) int {
	l := s.long
	if l == nil {
		return 0
	}
	n := min(cut, l.ends(s.pending[:cut]))
	l.text, l.fresh = l.text+s.pending[:n], l.fresh+n
	over := s.closed || n < cut && !(l.lines && blank(s.pending[n:cut]))
	if l.fresh >= streamPiece || over && l.fresh > 0 {
		s.e.learnLarge(l.text, l.Type, l.Rule, s.o)
		l.text, l.fresh = ending(l.text, maxStoredLen+1), 0
	}
	if over {
		s.long = nil
	}
	s.keep(n)
	s.tried = 0
	return n
}

// endOf returns how to tell where the value ends that f found at the end of the
// pending text: how much of a text that follows it is of it.
func (s *TextStream) endOf(f Finding) func(string) int {
	// below reads what follows with the value's last lines before it.
	below := func(head string, end func(string) int) func(string) int {
		return func(text string) int { return max(0, end(s.read(head+text))-len(head)) }
	}
	last := ending(f.Value, 2*nearContext)
	if i := strings.IndexByte(last, '\n'); i >= 0 {
		last = last[i+1:]
	}
	switch {
	case f.Rule == "private-key" || f.Rule == "certificate" || f.Rule == "public-key":
		if lines := armorLines(s.begin + s.sent + f.Value); len(lines) > 0 && lines[len(lines)-1].opens {
			a := lines[len(lines)-1]
			return below((s.begin + s.sent + f.Value)[a.start:a.end]+"\n"+last, func(text string) int {
				if fs := keyBlocks(text); len(fs) > 0 && fs[0].Start == 0 {
					return fs[0].End
				}
				return 0
			})
		}
	case strings.Contains(f.Value, "\n"):
		return below(last, func(text string) int {
			if blocks := foldedBlocks(text); len(blocks) > 0 && blocks[0].s < len(last) {
				return blocks[0].e
			}
			return 0
		})
	}
	ends := func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'`<>", r) }
	if notB64 := func(r rune) bool { return r >= utf8.RuneSelf || !isB64Char(byte(r)) && r != '=' }; !strings.ContainsFunc(last, notB64) {
		ends = notB64
	}
	return func(text string) int {
		if n := strings.IndexFunc(text, ends); n >= 0 {
			return n
		}
		return len(text)
	}
}

// wholeGroups returns how much of text is read while more of it is to come: up to
// three characters less, as base64 at its end has to be whole groups of four.
func wholeGroups(text string) int {
	run := len(text)
	for run > 0 && isB64Char(text[run-1]) {
		run--
	}
	return run + (len(text)-run)/4*4
}

// ending returns the last n bytes of v, or a few less.
func ending(v string, n int) string {
	if len(v) <= n {
		return v
	}
	v = v[len(v)-n:]
	for i := 0; i < utf8.UTFMax && !utf8.RuneStart(v[0]); i++ {
		v = v[1:]
	}
	return v
}

// cutBefore returns where a piece of text ends that has n bytes at most: with a
// line, else behind a blank, else anywhere.
func cutBefore(text string, n int) int {
	if n <= 0 {
		return 0
	}
	from := max(0, n-streamHold)
	for _, ends := range []string{"\n", " \t\r"} {
		if i := strings.LastIndexAny(text[from:n], ends); i >= 0 {
			return from + i + 1
		}
	}
	for i := 0; i < utf8.UTFMax && n > 1 && !utf8.RuneStart(text[n]); i++ {
		n--
	}
	return n
}

// contextFrom returns where the last n bytes of text begin, or up to as many
// more: with a line, else with an object of JSON, whose strings read as such only
// from outside of them, else behind a blank. Within a run of base64 it is at a
// group of four, if text begins at one: from another character it says something
// else.
func contextFrom(text string, n int) int {
	if len(text) <= n {
		return 0
	}
	to := len(text) - n
	from := max(0, to-n)
	if i := strings.LastIndexByte(text[from:to], '\n'); i >= 0 {
		return from + i + 1
	}
	if from == 0 {
		return 0
	}
	if i := strings.LastIndex(text[from:to], `{"`); i >= 0 {
		return from + i
	}
	if i := strings.LastIndexAny(text[from:to], " \t"); i >= 0 {
		return from + i + 1
	}
	for i := 1; i < utf8.UTFMax && !utf8.RuneStart(text[to]); i++ {
		to--
	}
	return wholeGroups(text[:to])
}
