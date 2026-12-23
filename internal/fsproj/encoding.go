package fsproj

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
)

// The rules read text, and a text that isn't UTF-8 is one too. Where Turkish is
// written, old programs and their settings are in Windows-1254 (şifre is 0xfe
// and "ifre"), a .properties file is in Latin-1, PowerShell writes UTF-16, and
// a source file can have a NUL in a string. Taken for a binary file such a text
// would show its passwords. So it is read as what it is. The sandbox gets it in
// the same encoding, with markers and stand-ins, which are ASCII, and what it
// changes comes back in that, with every other byte as it was.

// encoding is how a text stands in a file. What is no character in it stands in
// the text as its bytes, each escaped, and so does a NUL, which the rules don't
// expect. So every file has a text in every encoding, and bytes(text(b)) is b.
type encoding uint8

const (
	encNone encoding = iota // no text: a binary file, a link
	encUTF8
	encTurkish // Windows-1254: a byte per character
	encUTF16LE
	encUTF16BE
	encUTF32LE
	encUTF32BE
)

// escaped is what stands in a text for a byte of the number 0, and the next 255
// characters for the others. They are private ones, at the very end of what
// there is: no text has them, and one that does has their bytes escaped.
const escaped = 0x10f000

// private is what every character near there begins with in UTF-8.
const private = "\xf4\x8f"

// upper has the characters of the bytes from 0x80 on in Windows-1254: that is
// ISO-8859-9 but for the first 32 of them, and Latin-1 but for six Turkish
// letters. Those seven that have none keep their number. In a text with other
// letters, of a Cyrillic or a Japanese encoding, these are the wrong ones. But
// what the rules go by is ASCII there too, and each byte comes back as it was.
var upper = []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008d\u008e\u008f\u0090‘’“”•–—˜™š›œ\u009d\u009eŸ" +
	"\u00a0¡¢£¤¥¦§¨©ª«¬\u00ad®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏĞÑÒÓÔÕÖ×ØÙÚÛÜİŞßàáâãäåæçèéêëìíîïğñòóôõö÷øùúûüışÿ")

var upperByte = func() map[rune]byte {
	of := map[rune]byte{}
	for i, r := range upper {
		of[r] = byte(0x80 + i)
	}
	return of
}()

type byteOrder interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

func (c encoding) order() byteOrder {
	if c == encUTF16BE || c == encUTF32BE {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// offsets returns a function that says where in the file what is at an offset of
// text is, the start of a character. It is quick for one after the other.
func (c encoding) offsets(text string) func(at int) int {
	in, out := 0, 0
	return func(at int) int {
		if at < in {
			in, out = 0, 0
		}
		b, _ := c.bytes(text[in:at])
		in, out = at, out+len(b)
		return out
	}
}

// width is how many bytes a character has at least.
func (c encoding) width() int {
	switch c {
	case encUTF16LE, encUTF16BE:
		return 2
	case encUTF32LE, encUTF32BE:
		return 4
	}
	return 1
}

// next returns the first character of b, which has something in it, and the
// number of its bytes. What is none is -1.
func (c encoding) next(b []byte) (rune, int) {
	switch c {
	case encUTF8:
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n == 1 {
			r = -1
		}
		return r, n
	case encTurkish:
		if b[0] >= 0x80 {
			return upper[b[0]-0x80], 1
		}
		return rune(b[0]), 1
	case encUTF16LE, encUTF16BE:
		if len(b) < 2 {
			return -1, len(b)
		}
		r := rune(c.order().Uint16(b))
		if !utf16.IsSurrogate(r) {
			return r, 2
		}
		if len(b) >= 4 {
			if r = utf16.DecodeRune(r, rune(c.order().Uint16(b[2:]))); r != utf8.RuneError {
				return r, 4
			}
		}
		return -1, 2
	default:
		if len(b) < 4 {
			return -1, len(b)
		}
		if r := c.order().Uint32(b); r <= utf8.MaxRune && utf8.ValidRune(rune(r)) {
			return rune(r), 4
		}
		return -1, 4
	}
}

// escape returns how b, bytes that are no character, stand in a text.
func escape(b []byte) string {
	rs := make([]rune, len(b))
	for i, x := range b {
		rs[i] = escaped + rune(x)
	}
	return string(rs)
}

// text returns the text in b.
func (c encoding) text(b []byte) string {
	if c == encNone || c == encUTF8 && isText(b) && !bytes.Contains(b, []byte(private)) {
		return string(b)
	}
	var s strings.Builder
	s.Grow(len(b))
	for len(b) > 0 {
		r, n := c.next(b)
		if r <= 0 || r >= escaped {
			s.WriteString(escape(b[:n]))
		} else {
			s.WriteRune(r)
		}
		b = b[n:]
	}
	return s.String()
}

// bytes returns the text s as it stands in a file. It reports false when s has a
// character that the encoding doesn't have.
func (c encoding) bytes(s string) ([]byte, bool) {
	if c == encNone || c == encUTF8 && !strings.Contains(s, private) {
		return []byte(s), true
	}
	b := make([]byte, 0, len(s))
	for i, n := 0, 0; i < len(s); i += n {
		var r rune
		r, n = utf8.DecodeRuneInString(s[i:])
		switch {
		case r >= escaped && r < escaped+0x100:
			b = append(b, byte(r-escaped))
		case c == encUTF8:
			b = append(b, s[i:i+n]...)
		case r == utf8.RuneError && n == 1:
			return nil, false // a value that is no text
		case c == encTurkish && r < 0x80:
			b = append(b, byte(r))
		case c == encTurkish:
			x, ok := upperByte[r]
			if !ok {
				return nil, false
			}
			b = append(b, x)
		case c == encUTF32LE || c == encUTF32BE:
			b = c.order().AppendUint32(b, uint32(r))
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			b = c.order().AppendUint16(c.order().AppendUint16(b, uint16(r1)), uint16(r2))
		default:
			b = c.order().AppendUint16(b, uint16(r))
		}
	}
	return b, true
}

// isText reports whether b is what most texts are: UTF-8 with no NUL in it.
func isText(b []byte) bool { return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 }

// pdf begins a PDF. Behind it there are four bytes that no text has, to say that
// this is none, and all the same it may have no control characters.
var pdf = []byte("%PDF-")

// readText returns the text in the file b, and how it stands there. It reports
// false for a file that is none, a photo or a program: that is full of control
// characters, and a text has next to none.
func readText(b []byte) (string, encoding, bool) {
	if isText(b) {
		return encUTF8.text(b), encUTF8, true
	}
	for _, c := range []encoding{encUTF32LE, encUTF32BE, encUTF16LE, encUTF16BE} {
		if c.reads(b) {
			return c.text(b), c, true
		}
	}
	c, most := encUTF8, len(b)/16 // nothing is UTF-8 by chance
	if !utf8.Valid(b) {
		if bytes.IndexByte(b, 0) >= 0 || bytes.HasPrefix(b, pdf) {
			return "", encNone, false
		}
		most = len(b) / 100
	}
	control, ascii := 0, 0
	for _, x := range b {
		if isControl(rune(x)) {
			if control++; control > most+1 {
				return "", encNone, false
			}
		} else if x < 0x80 {
			ascii++
		}
	}
	if !utf8.Valid(b) && !mostlyUTF8(b) {
		if c = encTurkish; ascii < len(b)/8 { // white in a picture is 0xff
			return "", encNone, false
		}
	}
	return c.text(b), c, true
}

// reads reports whether b is a text in c, one with two or four bytes per
// character. Most of it is ASCII, or it has the mark at its start that says so,
// and some: ASCII behind such a mark, a byte per character, reads as Chinese.
func (c encoding) reads(b []byte) bool {
	all, control, ascii := len(b)/c.width(), 0, 0
	mark, _ := c.next(b)
	for len(b) > 0 {
		r, n := c.next(b)
		if isControl(r) {
			if control++; control > all/100+1 {
				return false
			}
		} else if r < 0x80 {
			ascii++
		}
		b = b[n:]
	}
	return 2*ascii > all || mark == '\ufeff' && 100*ascii >= all
}

// mostlyUTF8 reports whether half of what isn't ASCII in b is UTF-8 still: a
// text that somebody cut in the middle of a character, or added a letter to in
// another encoding.
func mostlyUTF8(b []byte) bool {
	good, bad := 0, 0
	for len(b) > 0 {
		r, n := encUTF8.next(b)
		if r < 0 {
			bad++
		} else if n > 1 {
			good++
		}
		b = b[n:]
	}
	return good > 0 && good >= bad
}

// isControl reports whether r is a control character, but for those that a text
// has: the ends of lines and pages, tabs, the start of a color in a terminal,
// the end of a file in DOS. What is no character counts as one.
func isControl(r rune) bool {
	return r < 7 || r > 13 && r < ' ' && r != 0x1a && r != 0x1b || r == 0x7f
}

// file returns a text as it stands in e's files. What isn't theirs in it is
// ASCII: markers, stand-ins, cuts.
func (e *entry) file(text []byte) []byte {
	if e.enc == encUTF8 && !bytes.Contains(text, []byte(private)) {
		return text
	}
	b, _ := e.enc.bytes(string(text))
	return b
}

// textOf returns the text in b, which the sandbox wrote as e, and how it stands
// there. It reports false for what is none. A file that was a text is one still,
// whatever came into it, as long as it has something of ours: that is ASCII, and
// what it stands for can be put back between any bytes.
func (p *Projector) textOf(e *entry, b []byte) (string, encoding, bool) {
	if !isText(b) && p.coverIn(b) {
		return "", encNone, false // a part of a catalogue: what it covers goes back into its bytes (uncover)
	}
	text, enc, ok := readText(b)
	switch {
	case e.r0 == nil, e.enc == encNone, ok && max(enc, e.enc) > encTurkish:
		return text, enc, ok
	case isText(b) && strings.ContainsRune(text, utf8.RuneError) && !isText(e.file(e.p0)):
		return e.unspoiled(text), e.enc, true
	case isText(b):
		return text, enc, true
	}
	// The values go back as they stood in the file. One letter in another encoding
	// is no sign that all of it is in that now: it takes the lines that were there.
	enc, text = e.enc, e.enc.text(b)
	if other := encUTF8 + encTurkish - enc; enc <= encTurkish {
		if t := other.text(b); e.common(t) > e.common(text) {
			enc, text = other, t
		}
	}
	return text, enc, ok || p.ours(text) > 0
}

// common returns how many lines of text that aren't all ASCII e has as well.
func (e *entry) common(text string) int {
	has := map[string]bool{}
	for _, l := range splitLines(string(e.p0)) {
		has[l] = true
	}
	n := 0
	for _, l := range splitLines(text) {
		if has[l] && strings.ContainsFunc(l, func(r rune) bool { return r >= 0x80 }) {
			n++
		}
	}
	return n
}

// unspoiled returns text, e's in the sandbox now, with the letters that it had.
// A program that reads any file as UTF-8, as an agent's tools do, gets U+FFFD
// for each byte that is none there, and writes that back, also in the lines that
// it didn't touch. Where it changed something itself its own bytes stay.
func (e *entry) unspoiled(text string) string {
	old, lines := splitLines(string(e.p0)), splitLines(text)
	spoiled := make([]string, len(old))
	for i, l := range old {
		spoiled[i] = string([]rune(string(e.file([]byte(l)))))
	}
	from := match(spoiled, lines, 4096)
	for i, j := range from {
		if j >= 0 {
			lines[i] = old[j]
		}
	}
	for _, h := range hunks(from, len(old)) {
		for ; h.i < h.ni && h.j < h.nj; h.i, h.j = h.i+1, h.j+1 {
			is, was, had := []rune(lines[h.i]), []rune(spoiled[h.j]), []rune(old[h.j])
			if len(was) != len(had) {
				continue
			}
			for i := 0; i < min(len(is), len(was)) && is[i] == was[i]; i++ {
				is[i] = had[i]
			}
			for i := 1; i <= min(len(is), len(was)) && is[len(is)-i] == was[len(was)-i]; i++ {
				is[len(is)-i] = had[len(had)-i]
			}
			lines[h.i] = string(is)
		}
	}
	var out strings.Builder
	for _, r := range strings.Join(lines, "") {
		if _, ok := e.enc.bytes(string(r)); !ok {
			out.WriteString(escape([]byte(string(r))))
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

// coverIn reports whether a cover is in b, or a piece of one.
func (p *Projector) coverIn(b []byte) bool {
	return p.piece(b, nil) || slices.ContainsFunc(readings, func(r reading) bool {
		found, whole := p.covers(r.of(b))
		return len(found) > 0 || !whole
	})
}

// ours returns how many markers, stand-ins and cuts are in text: what stands
// there for something that only the real file has.
func (p *Projector) ours(text string) int {
	return len(standin.FindAll(p.cfg.Store, text)) + len(detect.CutPattern.FindAllStringIndex(text, -1))
}

// oursIn is ours for any bytes, also between those of UTF-16 and UTF-32.
func (p *Projector) oursIn(b []byte) int {
	return p.ours(string(bytes.ReplaceAll(b, []byte{0}, nil)))
}

// mixedText is why a file is withheld that has a value where its encoding isn't
// the one of the file.
const mixedText = "a text in more than one encoding, with a value in it that can't be hidden"

// inTheOpen reports whether b, the projection of the file real with the text p0
// in it, shows something that has to be hidden to somebody who reads each line as
// it was written. PowerShell adds one in UTF-16 to a file, and a shell on Linux
// one in ASCII, whatever the others are in.
func (p *Projector) inTheOpen(real string, b, p0 []byte) (bool, error) {
	there, err := p.cfg.Engine.Hidden(real, string(p0), p.profile(real))
	for _, odd := range []bool{false, true} {
		text, _ := lineByLine(b, odd)
		open, e := p.cfg.Engine.Hidden(real, text, p.profile(real))
		if err = errors.Join(err, e); err != nil || len(open) > len(there) {
			return true, err
		}
	}
	return false, nil
}

// mixed is inTheOpen for a file that is a text in no encoding, as so many of its
// lines are in another one. In a binary file nothing is looked for.
func (p *Projector) mixed(real string, b []byte) (bool, error) {
	if bytes.IndexByte(b, 0) < 0 || bytes.HasPrefix(b, pdf) {
		return false, nil
	}
	for _, odd := range []bool{false, true} {
		text, whole := lineByLine(b, odd)
		if !whole {
			continue
		}
		if hidden, err := p.cfg.Engine.Hidden(real, text, p.profile(real)); err != nil || len(hidden) > 0 {
			return true, err
		}
	}
	return false, nil
}

// lineByLine returns the text in b with each character read as what it is most
// likely, whatever the one before was: of two bytes, if one of them is a NUL or
// if it is a letter behind such a one, or UTF-8, or else Windows-1254. A NUL
// between two letters belongs to the first one, or if odd to the second: nothing
// says which. It reports false if b has something in it that no text has.
func lineByLine(b []byte, odd bool) (string, bool) {
	ascii := func(x byte) bool { return x < 0x80 && !isControl(rune(x)) }
	var s strings.Builder
	whole := true
	c := encUTF8
	for len(b) > 0 {
		switch {
		case len(b) == 1, ascii(b[0]) && ascii(b[1]), ascii(b[0]) && b[1] == 0 && odd:
			c = encUTF8
		case ascii(b[0]) && b[1] == 0, bytes.HasPrefix(b, []byte("\xff\xfe")):
			c = encUTF16LE
		case b[0] == 0 && ascii(b[1]), bytes.HasPrefix(b, []byte("\xfe\xff")):
			c = encUTF16BE
		}
		r, n := c.next(b)
		if r < 0 && c == encUTF8 {
			r, n = encTurkish.next(b)
		}
		if r != 0 { // a half of a character in UTF-32
			whole = whole && !isControl(r)
			s.WriteRune(r)
		}
		b = b[n:]
	}
	return s.String(), whole
}
