package detect

import (
	"sort"
	"strings"
)

// A program writes several lines as one string: "GET / HTTP/1.1\r\nCookie: sid=…\r\n". The
// letter of the line break stands right in front of the next line there, and to a rule that
// asks where a word begins it is a part of that: nCookie, nAKIA…. So what stands behind a line
// break or a tab that is written is read once more, on a line of its own.

// lineBreak is what stands behind the backslash of a line break or a tab that is written.
const lineBreak = `(?:[nrt]|x0[aAdD9]|u000[aAdD9]|01[125])`

var (
	lineBreakAtRE = re(`^\\` + lineBreak)
	// lineBreaksRE is one or more of them. In a string in a string each has more backslashes.
	lineBreaksRE = re(`(?:\\+` + lineBreak + `)+`)
	// headerEndRE is the line break that ends a header's line. One sign alone can be a part
	// of a value (user=CORP\nick), but not before the next header or the end of the string.
	headerEndRE = re(`(?:\\+` + lineBreak + `){2}|\\+` + lineBreak + `(?:[A-Za-z][A-Za-z0-9\-]*:|$)`)
)

// writtenBreak returns where the line break or the tab ends that is written at i of text,
// and i if there is none.
func writtenBreak(text string, i int) int {
	if i >= 0 && i < len(text) && text[i] == '\\' {
		if m := lineBreakAtRE.FindStringIndex(text[i:min(len(text), i+len(`\u000a`))]); m != nil {
			return i + m[1]
		}
	}
	return i
}

// behindBreak reports whether a line break or a tab that is written ends at i of text.
func behindBreak(text string, i int) bool {
	return writtenBreak(text, i-len(`\n`)) == i || writtenBreak(text, i-len(`\x0a`)) == i || writtenBreak(text, i-len(`\u000a`)) == i
}

// headerLine returns m, a match of a header's rule, up to where the header's line ends in
// the string it is in: "Cookie: sid=…\r\nHost: x".
func headerLine(text string, m []int) []int {
	if i := headerEndRE.FindStringIndex(text[m[2]:m[3]]); i != nil {
		return []int{m[0], m[2] + i[0], m[2], m[2] + i[0]}
	}
	return m
}

// maxWritten is how much is read behind a written line break: what begins there ends in it.
const maxWritten = 16 << 10

// writtenLines returns what stands behind the written line breaks of text, each on a line,
// and where each starts, in lines and in text.
func writtenLines(text string) (lines string, at [][2]int) {
	var b strings.Builder
	breaks := lineBreaksRE.FindAllStringIndex(text, -1)
	for i, br := range breaks {
		s, e := br[1], len(text)
		if i+1 < len(breaks) {
			e = breaks[i+1][0]
		}
		e = min(e, s+maxWritten)
		if n := strings.IndexByte(text[s:e], '\n'); n >= 0 {
			e = s + n
		}
		if s < e && (isAlnum(text[s]) || text[s] == '+') { // of any other sign the letter is no part
			at = append(at, [2]int{b.Len(), s})
			b.WriteString(text[s:e])
			b.WriteByte('\n')
		}
	}
	return b.String(), at
}

// behindBreaks returns what the rules find behind the written line breaks of text, beside
// what they find in text itself. What a setting's name stands for is found there already
// (keyAt): its value can have a backslash and an n of its own.
func (e *Engine) behindBreaks(text string, p Profile) []Finding {
	lines, at := writtenLines(text)
	if lines == "" {
		return nil
	}
	lower := strings.ToLower(lines)
	var out []Finding
	for i := range e.rules {
		if r := &e.rules[i]; r.find == nil && r.name != "xml-element" {
			out = r.apply(lines, lower, p, nil, out)
		}
	}
	kept := out[:0]
	for _, f := range out {
		i := sort.Search(len(at), func(i int) bool { return at[i][0] > f.Start }) - 1
		if i+1 < len(at) && f.End >= at[i+1][0] {
			continue // of two lines that stand next to each other only here
		}
		by := at[i][1] - at[i][0]
		f.Start, f.End = f.Start+by, f.End+by
		kept = append(kept, f)
	}
	return kept
}

// withoutLetters returns fs without what begins in the letter of a written line break, if
// more has the same from behind it: \njo@example.com is no address of njo's. Two backslashes
// are one of the text, in front of a word: \\nas01.
func withoutLetters(text string, fs, more []Finding) []Finding {
	type place struct {
		rule string
		end  int
	}
	behind := map[place]int{}
	for _, f := range more {
		behind[place{f.Rule, f.End}] = f.Start
	}
	kept := fs[:0]
	for _, f := range fs {
		s, ok := behind[place{f.Rule, f.End}]
		if ok && f.of == nil && f.Start < s && writtenBreak(text, f.Start-1) == s && !strings.HasSuffix(text[:f.Start], `\\`) {
			continue
		}
		kept = append(kept, f)
	}
	return kept
}
