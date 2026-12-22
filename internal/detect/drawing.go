package detect

import (
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// An SVG's drawing is numbers, and one may start with its point, right behind
// the number before: c0 .275.225.5.5.5h30 draws with .275, .225, .5, .5 and .5.
// The 5.5.5.5 that a test has as an address is none in it. A drawing is the
// path of an attribute d (d="M…"), or the points of a polygon or a polyline,
// when it is whole and on one line: a file's lines can come from anywhere (a
// merge).
//
// So an address in a drawing stays in a file (RedactFile), and is no known
// value in what the sandbox says (SentHits), which reads the file. Everywhere
// else it is one there too, in git's output, in a response, in a file's name:
// the sandbox could have it put between the two ends of a drawing
// (git log --format='d="M%an"'). So the stand-in of one can get into a drawing,
// and is put back there as anywhere (standin.FindAll).
const (
	drawingBytes = "MmZzLlHhVvCcSsQqTtAaEe0123456789.,+- \t"
	// How far before a drawing its attribute is looked for, and the tag of
	// points.
	attrWindow, tagWindow = 32, 1024
)

var (
	// attrBeforeRE is what stands before a drawing. In a string of code or of
	// a JSON document its quotes are escaped, once or more often, and the line's
	// end before the attribute is an escape.
	attrBeforeRE = regexp.MustCompile(`(?:^|[^\w:.@$\-]|\\[nrt])(d|points)=(\\*["'])$`)
	pathRE       = regexp.MustCompile(`^[ \t]*[Mm][ \t]*[-+.0-9]`)
	pointsTagRE  = regexp.MustCompile(`(?i)<[\w:.\-]*poly(?:gon|line)[^\w:.\-<>][^<>]*$`)
)

func inDrawing(c byte) bool { return strings.IndexByte(drawingBytes, c) >= 0 }

// opened reports whether a drawing that holds the number at text[i] began
// before it: where, and the quote that ends it, "" for none.
func opened(text string, i int) (start int, quote string) {
	for i > 0 && inDrawing(text[i-1]) {
		i--
	}
	at := max(0, i-attrWindow)
	m := attrBeforeRE.FindStringSubmatchIndex(text[at:i])
	if m == nil || at > 0 && m[0] == m[2] {
		return i, "" // no attribute, or what may be the end of a longer name
	}
	if text[at+m[2]] == 'd' && pathRE.MatchString(text[i:]) || text[at+m[2]] == 'p' && pointsTagRE.MatchString(text[max(0, i-tagWindow):i]) {
		return i, text[at+m[4] : at+m[5]]
	}
	return i, ""
}

// drawings tells what of a text is a part of a drawing.
type drawings struct {
	text string
	s, e int // the last stretch looked at, of nothing but a drawing's bytes
	is   bool
}

// hold reports whether the number text[s:e] is a part of a drawing.
func (d *drawings) hold(s, e int) bool {
	if s < d.s || e > d.e {
		var quote string
		d.s, quote = opened(d.text, s)
		for d.e = e; d.e < len(d.text) && inDrawing(d.text[d.e]); d.e++ {
		}
		d.is = quote != "" && strings.HasPrefix(d.text[d.e:], quote)
	}
	return d.is
}

// drawnStream tells the same of the bytes of a stream as they come: an address
// in what may be a drawing is held until that ends, as one or not.
type drawnStream struct {
	last  [8 << 10]byte // the latest bytes
	n     int
	held  *store.Entry // the first address in the drawing
	quote string       // what ends it, and how much of that has come
	seen  int
}

// next takes the next byte. It returns the address held when no drawing ends
// here.
func (d *drawnStream) next(c byte) *store.Entry {
	d.last[d.n%len(d.last)] = c
	d.n++
	switch {
	case d.held == nil || d.seen == 0 && inDrawing(c):
	case c != d.quote[d.seen]:
		return d.held
	default:
		if d.seen++; d.seen == len(d.quote) {
			d.held, d.seen = nil, 0
		}
	}
	return nil
}

// hold holds the address en, which ended with the last byte, if it may be a
// part of a drawing.
func (d *drawnStream) hold(en *store.Entry) bool {
	if d.held == nil {
		at := d.n % len(d.last)
		text := string(d.last[:at])
		if d.n > at {
			text = "_" + string(d.last[at:]) + text // what came before is not known
		}
		if _, d.quote = opened(text, len(text)-len(en.Value)); d.quote != "" {
			d.held = en
		}
	}
	return d.held != nil
}

// drawable reports whether the value of en is no more than numbers where it
// stands in a drawing: an IPv4 address, unless it is hidden wherever its bytes
// are, as one that the user declared or that the sandbox put into a drawing
// (canBePiece).
func drawable(en *store.Entry) bool { return canBePiece(en) && dotted(en.Value) }

func dotted(v string) bool { return strings.Trim(v, "0123456789.") == "" }

// undrawn drops the addresses of fs that are a part of a drawing in text.
func (e *Engine) undrawn(text string, fs []Finding) []Finding {
	d := drawings{text: text}
	return slices.DeleteFunc(fs, func(f Finding) bool {
		v := text[f.Start:f.End]
		if f.Type != marker.IP || !dotted(v) || !d.hold(f.Start, f.End) {
			return false
		}
		en, known := e.store.Find(v)
		return !known || drawable(&en)
	})
}
