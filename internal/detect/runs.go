package detect

import (
	"regexp"
	"strings"
)

// quickRE is a regular expression with a loop over the bytes that finds the
// same. The expression says what is meant; the loop is what runs. The ones
// for encoded runs (decode.go) are asked for all text there is, and were
// four fifths of what a look for known values cost.
type quickRE struct {
	*regexp.Regexp
	all  func(text string) [][]int // FindAllStringIndex
	line func(line string) []int   // FindStringIndex
}

func (q quickRE) FindAllStringIndex(text string, _ int) [][]int { return q.all(text) }
func (q quickRE) FindStringIndex(line string) []int             { return q.line(line) }

const minRun = 20 // shortest encoded run worth decoding

// bytesOf is a set of ASCII letters, digits and the characters of more.
func bytesOf(more string) *[256]bool {
	var in [256]bool
	for c := range in {
		in[c] = isAlnum(byte(c)) || strings.IndexByte(more, byte(c)) >= 0
	}
	return &in
}

// runs calls fn with each longest run of bytes in the set, minRun or more of
// them. fn returns where to go on. One byte in minRun is looked at first:
// each run has one of those.
func runs(text string, in *[256]bool, fn func(s, e int) int) {
	for from, i := 0, minRun-1; i < len(text); {
		if !in[text[i]] {
			i += minRun
			continue
		}
		s, e := i, i+1
		for s > from && in[text[s-1]] {
			s--
		}
		for e < len(text) && in[text[e]] {
			e++
		}
		from = e
		if e-s >= minRun {
			from = fn(s, e)
		}
		i = from + minRun - 1
	}
}

// b64Runs finds [set]{20,}={0,2}.
func b64Runs(in *[256]bool) func(string) [][]int {
	return func(text string) (out [][]int) {
		runs(text, in, func(s, e int) int {
			for n := 0; n < 2 && e < len(text) && text[e] == '='; n++ {
				e++
			}
			out = append(out, []int{s, e})
			return e
		})
		return out
	}
}

var wordBytes = bytesOf("_")

// hexRuns finds words that are ten or more pairs of hex digits.
func hexRuns(text string) (out [][]int) {
	runs(text, wordBytes, func(s, e int) int {
		if (e-s)%2 == 0 && hexAt(text, s, e-s) {
			out = append(out, []int{s, e})
		}
		return e
	})
	return out
}

// hexAt reports whether n hex digits stand at text[i:].
func hexAt(text string, i, n int) bool {
	if i+n > len(text) {
		return false
	}
	for _, c := range []byte(text[i : i+n]) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// pctRuns finds the stretches without a blank, a quote or an angle bracket
// that have two %XX in them.
func pctRuns(text string) (out [][]int) {
	ends := func(c byte) bool { return strings.IndexByte("\t\n\f\r \"'<>", c) >= 0 }
	for from := 0; from < len(text); {
		i := strings.IndexByte(text[from:], '%')
		if i < 0 {
			break
		}
		s, e, n := from+i, from+i, 0
		for s > from && !ends(text[s-1]) {
			s--
		}
		for ; e < len(text) && !ends(text[e]); e++ {
			if text[e] == '%' && hexAt(text, e+1, 2) {
				n++
			}
		}
		if n >= 2 {
			out = append(out, []int{s, e})
		}
		from = e
	}
	return out
}

// escRuns finds four or more of \uXXXX and \xXX in a row.
func escRuns(text string) (out [][]int) {
	for from := 0; from < len(text); {
		i := strings.IndexByte(text[from:], '\\')
		if i < 0 {
			break
		}
		s := from + i
		e, n := s, 0
		for ; strings.HasPrefix(text[e:], `\u`) && hexAt(text, e+2, 4) || strings.HasPrefix(text[e:], `\x`) && hexAt(text, e+2, 2); n++ {
			e += 4
			if text[e-3] == 'u' {
				e += 2
			}
		}
		if n >= 4 {
			out = append(out, []int{s, e})
		}
		from = max(e, s+1)
	}
	return out
}

// opens is blockOpen: what a value's name, a list's dash or a tag takes up
// at the start of line, and a quote after it.
func opens(line string) []int {
	n := 0
	blanks := func(i int) int {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		return i
	}
	i := 0
	for i < len(line) && (isAlnum(line[i]) || line[i] == '_' || line[i] == '.' || line[i] == '-') {
		i++
	}
	if j := blanks(i); i > 0 && j < len(line) && (line[j] == ':' || line[j] == '=') {
		n = blanks(j + 1)
	} else if j := blanks(1); strings.HasPrefix(line, "-") && j > 1 {
		n = j
	} else if strings.HasPrefix(line, "<") {
		if j := strings.IndexAny(line[1:], "<>"); j >= 0 && line[1+j] == '>' {
			n = j + 2
		}
	}
	if n < len(line) && (line[n] == '"' || line[n] == '\'') {
		n++
	}
	return []int{0, n}
}

// closes is blockClose: the quote or the closing tag that ends line.
func closes(line string) []int {
	n := len(line)
	switch {
	case n == 0:
	case line[n-1] == '"' || line[n-1] == '\'':
		return []int{n - 1, n}
	case line[n-1] == '>':
		if i := strings.LastIndexAny(line[:n-1], "<>"); i >= 0 && strings.HasPrefix(line[i:], "</") {
			return []int{i, n}
		}
	}
	return nil
}
