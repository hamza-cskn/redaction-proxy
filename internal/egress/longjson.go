package egress

import (
	"bytes"
	"errors"
	"slices"
	"sort"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

const (
	// jsonPiece is how much of a long document goes on at once, and jsonBeside
	// how much of the elements before and behind it is read with it.
	jsonPiece, jsonBeside = 128 << 10, 16 << 10
	// jsonKey is how far a key's lines are kept together that stand in several
	// elements, and how long one is that is read again with those behind it.
	jsonKey = 64 << 10
	// jsonDepth is in how many brackets a document is cut at most, and jsonName
	// how long the name before one can be, or a member that is kept with it: every
	// piece is read with them.
	jsonDepth, jsonName = 256, 256
)

// jsonStream redacts a JSON document that is too long to be read whole as
// several short ones: some of its elements each, in the brackets around them.
// Its text alone doesn't tell what the document does: what a string says
// without its escapes, or that an object holds a secret.
//
// It is cut between two elements, as far out as it can be, since a cut further
// in may part a name from its value. Only an element larger than the text buffer
// is cut inside, and what comes then is read with what its objects have said
// before (a list's kind). Only a string of that size is read as text.
type jsonStream struct {
	h      *handler
	o      store.Origin
	buf    []byte             // the elements that went on last, and what hasn't gone on
	sent   int                // how much of buf has
	around *bracket           // the brackets that buf stands in
	inside int                // in how many the string stands that is read as text, or -1
	plain  bool               // all is read as text: it is no JSON
	text   *detect.TextStream // what reads it so
	jsonPlace
}

// jsonPlace is up to where of buf the document was looked at.
type jsonPlace struct {
	seen     int
	str, esc bool     // in a string, behind a backslash
	open     *bracket // the innermost bracket there
	deep     int      // how many more there are than it is cut in
	item     int      // where the element starts
	nested   bool     // it has brackets
	ends     []int    // where the last one ends in no bracket, in one, in two …
	level    int      // in how many it is cut now, -1 in none
	cuts     []jsonEnd
}

// jsonEnd is where an element ends, at its comma, and the brackets it stands in.
type jsonEnd struct {
	at int
	in *bracket
}

// bracket is an open bracket with the name before it, as in `"items": [`, and an
// object's short members behind it, as in `{"kind": "SecretList",`.
type bracket struct {
	text string
	up   *bracket // the one around it
	n    int      // how many they are, and how long their texts
	size int
}

// with returns b with one more in it.
func (b *bracket) with(text string) *bracket {
	in := &bracket{text: text, up: b, n: 1, size: len(text)}
	if b != nil {
		in.n, in.size = in.n+b.n, in.size+b.size
	}
	return in
}

func (b *bracket) count() int {
	if b == nil {
		return 0
	}
	return b.n
}

// opened returns the brackets as they open, closed as they close.
func (b *bracket) opened() string {
	if b == nil {
		return ""
	}
	return b.up.opened() + b.text
}

func (b *bracket) closed() string {
	switch {
	case b == nil:
		return ""
	case strings.HasSuffix(b.text, "["):
		return "]" + b.up.closed()
	}
	return "}" + b.up.closed()
}

var errCutJSON = errors.New("egress: a part of a JSON document that can't be told from what is around it")

func newJSONStream(h *handler, o store.Origin) *jsonStream {
	return &jsonStream{h: h, o: o, inside: -1, jsonPlace: jsonPlace{level: -1}}
}

// Write adds a part of the document and returns redacted elements that go on.
// As long as it returns some, more of them may.
func (s *jsonStream) Write(text string) (string, error) { return s.add(text, false) }

// Lines is Write for what comes slowly: all elements go on that have come, and
// the lines of what is no document, such as one document a line.
func (s *jsonStream) Lines(text string) (string, error) {
	out, err := s.add(text, true)
	if out != "" || err != nil || !s.plain {
		return out, err
	}
	return s.text.Lines("")
}

func (s *jsonStream) add(text string, slow bool) (string, error) {
	s.buf = append(s.buf, text...)
	for {
		out, more, err := s.next(slow)
		if out != "" || !more || err != nil {
			return out, err
		}
	}
}

// Close returns the redacted rest of the document.
func (s *jsonStream) Close() (string, error) {
	if s.text == nil {
		if out, err := s.document(len(s.buf), jsonEnd{len(s.buf), s.open}); err != nil || !s.plain {
			return out, err
		}
	}
	return s.asText(len(s.buf), true)
}

// next redacts a piece of what has come. It reports whether there may be another.
func (s *jsonStream) next(slow bool) (out string, more bool, err error) {
	if !s.plain {
		s.look()
	}
	limit, wait := s.h.e.cfg.BufferLimit, len(s.buf)-s.sent
	switch {
	case wait == 0:
		return "", false, nil
	case s.plain:
		out, err = s.asText(min(wait, jsonPiece), false)
	case s.inside >= 0 && len(s.cuts) > 0: // the element ends that has the long string
		s.around, s.inside = s.cuts[0].in, -1
		out, err = s.asText(s.cuts[0].at, true)
	case wait < min(jsonPiece+jsonBeside, limit) && !slow:
		return "", false, nil
	case s.inside >= 0:
		out, err = s.asText(min(wait, jsonPiece), false)
	default:
		if to, end := s.piece(slow); to.at > s.sent {
			out, err = s.pass(to, end)
			break
		}
		if wait <= limit {
			return "", false, nil // an element that isn't all there
		}
		// It is too long. From here on it is cut inside, or it is a single string.
		n := slices.IndexFunc(s.ends, func(at int) bool { return at > s.sent })
		if n >= 0 {
			s.jsonPlace = jsonPlace{open: s.around, level: n}
			break
		}
		s.drop(s.sent)
		s.inside, s.cuts = s.open.count(), nil
		s.level = s.inside
	}
	return out, true, err
}

// look goes on through what has come, up to where a piece can end.
func (s *jsonStream) look() {
	for ; s.seen < len(s.buf); s.seen++ {
		switch c := s.buf[s.seen]; {
		case s.esc:
			s.esc = false
		case s.str:
			s.esc, s.str = c == '\\', c != '"'
		case c == '"':
			s.str = true
		case c == '{', c == '[':
			if s.deep > 0 || s.open.count() == jsonDepth {
				s.deep++
				continue
			}
			text := strings.TrimSpace(string(s.buf[s.item : s.seen+1]))
			if len(text) > jsonName { // no secret's name
				text = `"":` + string(c)
			}
			s.open, s.item, s.nested = s.open.with(text), s.seen+1, false
		case c == '}', c == ']':
			s.nested = true
			switch {
			case s.deep > 0:
				s.deep--
			case s.open == nil:
				s.plain = true
				s.drop(s.sent)
				return
			default:
				s.open = s.open.up
			}
		case c == ',' && s.deep == 0:
			n := s.open.count()
			if member := s.buf[s.item : s.seen+1]; n > 0 && !s.nested && len(member) <= jsonName &&
				!strings.HasSuffix(s.open.text, "[") && s.open.size+len(member) <= jsonBeside {
				s.open = s.open.up.with(s.open.text + string(member))
			}
			for len(s.ends) <= n {
				s.ends = append(s.ends, 0)
			}
			s.ends[n], s.item, s.nested = s.seen, s.seen+1, false
			if n < s.level && s.seen > s.sent {
				s.level = n // the element is over that was too long
			}
			if n > s.level {
				continue
			}
			s.cuts = append(s.cuts, jsonEnd{s.seen, s.open})
			if s.inside >= 0 || s.seen-s.sent >= jsonPiece+jsonBeside {
				s.seen++
				return
			}
		}
	}
}

// piece returns where the next piece can end, and up to where it is read then. What
// comes slowly doesn't wait for what follows it.
func (s *jsonStream) piece(slow bool) (to, end jsonEnd) {
	end = s.cutBefore(len(s.buf))
	if to = s.cutBefore(end.at - jsonBeside); slow || to.at <= s.sent {
		to = end
	}
	// Each record of a log can have a line of a key: they wait for its end.
	if i := bytes.LastIndex(s.buf[:to.at], []byte("-----BEGIN")); i >= 0 && to.at-i < jsonKey && !bytes.Contains(s.buf[i:to.at], []byte("-----END")) {
		if key := s.cutBefore(i); key.at > s.sent || len(s.buf)-s.sent <= s.h.e.cfg.BufferLimit {
			to = key
		}
	}
	return to, end
}

// cutBefore returns the last cut up to at, or where buf starts.
func (s *jsonStream) cutBefore(at int) jsonEnd {
	if i := sort.Search(len(s.cuts), func(i int) bool { return s.cuts[i].at > at }); i > 0 {
		return s.cuts[i-1]
	}
	return jsonEnd{0, s.around}
}

// pass redacts the elements up to to, and reads them with those up to end.
func (s *jsonStream) pass(to, end jsonEnd) (string, error) {
	out, err := s.document(to.at, end)
	if err != nil || s.plain {
		return "", err
	}
	s.sent = to.at
	from := s.cutBefore(to.at - jsonBeside)
	if to.at-from.at > jsonKey {
		from = to
	}
	s.around = from.in
	s.drop(from.at)
	return out, nil
}

// document redacts the elements up to to that haven't gone on, and reads buf up to
// end. If that is no document, all that hasn't gone on is text.
func (s *jsonStream) document(to int, end jsonEnd) (string, error) {
	before := s.around.opened()
	if bytes.HasPrefix(s.buf, []byte(",")) { // for the elements that aren't there any more
		if !strings.HasSuffix(before, "[") {
			before += `"":`
		}
		before += "0"
	}
	doc := before + string(s.buf[:end.at]) + end.in.closed()
	if !detect.JSONDocument(doc) {
		s.plain = true
		s.drop(s.sent)
		return "", nil
	}
	res, err := s.h.redactWhole(doc, s.o)
	if err != nil {
		return "", err
	}
	// Redacting changes what the strings say, and none of the commas between them.
	was, is := commasOf(doc), commasOf(res)
	if len(was) != len(is) || !strings.HasSuffix(res, end.in.closed()) {
		return "", errCutJSON
	}
	from, upto := 0, len(res)-len(end.in.closed())
	if i, ok := slices.BinarySearch(was, len(before)+s.sent); ok {
		from = is[i]
	}
	if i, ok := slices.BinarySearch(was, len(before)+to); ok {
		upto = is[i]
	}
	return res[from:upto], nil
}

// asText redacts the first n bytes as a part of a long text, its last if over.
func (s *jsonStream) asText(n int, over bool) (string, error) {
	if s.text == nil {
		s.text = s.h.engine().NewTextStream(detect.ProfileDefault, s.o)
	}
	out, err := s.text.By(s.h.engine()).Write(string(s.buf[:n]))
	s.drop(n)
	if err != nil || !over {
		return out, err
	}
	rest, err := s.text.Close()
	s.text = nil
	return out + rest, err
}

// drop takes the first n bytes away.
func (s *jsonStream) drop(n int) {
	s.buf = append(s.buf[:0], s.buf[n:]...)
	s.sent, s.seen, s.item = max(0, s.sent-n), max(0, s.seen-n), max(0, s.item-n)
	for i := range s.ends {
		s.ends[i] -= n
	}
	s.cuts = slices.DeleteFunc(s.cuts, func(c jsonEnd) bool { return c.at <= n })
	for i := range s.cuts {
		s.cuts[i].at -= n
	}
}

// commasOf returns where the commas of a JSON document stand that are in no string.
func commasOf(doc string) (at []int) {
	str, esc := false, false
	for i := range len(doc) {
		switch c := doc[i]; {
		case esc:
			esc = false
		case str:
			esc, str = c == '\\', c != '"'
		case c == '"':
			str = true
		case c == ',':
			at = append(at, i)
		}
	}
	return at
}
