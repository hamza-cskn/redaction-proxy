package fsproj

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/detect"
)

// Version is a file's content at some time, read as the projection reads the
// files: git prints what they were before it.
type Version struct {
	Text  string // what the rules read
	enc   encoding
	raw   []byte
	lines []int // where each line starts in raw
	in    []int // and in Text; nil if that is the same
}

// ReadVersion reads b. It reports false for what is no text.
func ReadVersion(b []byte) (*Version, bool) {
	text, enc, ok := readText(b)
	if !ok {
		return nil, false
	}
	v := &Version{Text: text, enc: enc, raw: b, lines: []int{0}}
	if enc != encUTF8 || len(text) != len(b) {
		v.in = []int{0}
	}
	if v.in == nil {
		for i := 0; ; {
			n := bytes.IndexByte(b[i:], '\n')
			if n < 0 {
				return v, true
			}
			i += n + 1
			v.lines = append(v.lines, i)
		}
	}
	at := 0 // in Text
	for i := 0; i < len(b); {
		_, n := enc.next(b[i:])
		size := len(enc.text(b[i : i+n]))
		for j := i; j < i+n; j++ {
			if b[j] == '\n' {
				v.lines, v.in = append(v.lines, j+1), append(v.in, at+size)
			}
		}
		i, at = i+n, at+size
	}
	return v, true
}

// Encoding names how the text stands in the file, "" for UTF-8.
func (v *Version) Encoding() string {
	return map[encoding]string{encTurkish: "Windows-1254", encUTF16LE: "UTF-16", encUTF16BE: "UTF-16", encUTF32LE: "UTF-32", encUTF32BE: "UTF-32"}[v.enc]
}

// Lines returns how many lines the file has, as git counts them: each ends with
// the byte of a line break, in UTF-16 too, where that is half of a character.
func (v *Version) Lines() int { return len(v.lines) }

// Line returns the n-th line, from 0, without its end: as it stands in the file,
// and where it is in Text.
func (v *Version) Line(n int) (raw []byte, start, end int) {
	in := v.in
	if in == nil {
		in = v.lines
	}
	raw, start, end = v.raw[v.lines[n]:], in[n], len(v.Text)
	if n+1 < len(v.lines) {
		raw, end = v.raw[v.lines[n]:v.lines[n+1]-1], in[n+1]
	}
	end = start + len(strings.TrimSuffix(v.Text[start:end], "\n"))
	if cut, ok := bytes.CutSuffix(raw, []byte("\r")); ok {
		raw, end = cut, start+len(strings.TrimSuffix(v.Text[start:end], "\r"))
	}
	return raw, start, end
}

// Begins reports whether the line n begins with raw, or does behind blanks, and
// where that is in Text.
func (v *Version) Begins(n int, raw []byte) (start, end int, ok bool) {
	line, start, end := v.Line(n)
	w := v.enc.width()
	if !bytes.HasPrefix(line, raw) {
		blanks := len(line) - len(bytes.TrimLeft(line, " \t"))
		if w > 1 || !bytes.HasPrefix(line[blanks:], raw) {
			return 0, 0, false
		}
		start += blanks
	}
	from := min((w-v.lines[n]%w)%w, len(raw)) // behind what is left of the line break above
	size := len(raw) - from
	return start, min(start+len(v.enc.text(raw[from:from+size-size%w])), end), true
}

// InTheOpen reports whether text, lines of v with what is hidden in them, shows
// a value all the same to somebody who reads each of them as it was written
// (inTheOpen). ref is the file's Origin.Ref.
func (v *Version) InTheOpen(e *detect.Engine, name, text string, p detect.Profile, ref string) (bool, error) {
	if v.enc == encUTF8 {
		return false, nil
	}
	b, _ := v.enc.bytes(text)
	return inTheOpen(b, text, func(s string) ([][2]int, error) { return e.Hidden(name, s, p, ref) })
}

// Readable returns text for somebody who only sees it: with the byte that is
// escaped in it, or a sign for one that is no character.
func Readable(text string) string {
	if !strings.Contains(text, private) {
		return text
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r < escaped || r >= escaped+0x100:
			return r
		case r < escaped+utf8.RuneSelf:
			return r - escaped
		}
		return utf8.RuneError
	}, text)
}

// ReadLines returns lines that git prints of no file, as UTF-8: a message, a
// name. One that isn't, somebody wrote in Windows-1254.
func ReadLines(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	for i, l := range lines {
		if !utf8.Valid(l) {
			lines[i] = []byte(Readable(encTurkish.text(l)))
		}
	}
	return string(bytes.Join(lines, nil))
}

// inTheOpen reports whether b, a file with the text p0 in it, shows something
// that has to be hidden to somebody who reads each line as it was written.
// PowerShell adds one in UTF-16 to a file, and a shell on Linux one in ASCII,
// whatever the others are in.
func inTheOpen(b []byte, p0 string, hidden func(text string) ([][2]int, error)) (bool, error) {
	there, err := hidden(p0)
	for _, odd := range []bool{false, true} {
		text, _ := lineByLine(b, odd)
		open, e := hidden(text)
		if err = errors.Join(err, e); err != nil || len(open) > len(there) {
			return true, err
		}
	}
	return false, nil
}
