package detect

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"redactproxy/internal/marker"
)

// A value can have several lines: a block of YAML's, a string with line breaks in
// it, a here-document. The name in front of it says of all of them what it says of
// a value on its own line, and they are judged together, as if they were on one. A
// line break inside a value ended it, and the rest was in clear.
//
// Each line is hidden by itself. So the text keeps its lines and their indents, and
// whatever reads it puts the lines together as its language says: YAML puts a blank
// for a line break, or nothing for one behind a "\", and takes the indent of a block
// away. A program in the sandbox does that with the markers, and the request that it
// sends has the value then that the real program sends. The value as a program reads
// it is known as well (valueLine.whole): that is how it stands in another text, in
// the output of printenv or in a document of JSON.

// valueLine is what of such a value stands on one line, text[s:e].
type valueLine struct {
	span
	then  string // what a program reads between it and the next line
	n     int    // which of the lines it is
	whole string // of the first of several: the value, as a program reads it
	said  bool   // the value is a sentence
	open  bool   // the value goes on where the text ends
}

// maxLines is how much text a value over several lines may be. More is a file's, or
// base64, which is found by its form (foldedBlocks).
const maxLines = 1 << 14

// maxBeforeSet is how much text can stand before the name of a variable, setRE.
const maxBeforeSet = 64

// lineReader reads the values of a text that have several lines, or stand on another
// line than their name.
type lineReader struct {
	text string
	src  *source // of a file with code: there only a string is a value
	diff bool    // git's, whose lines start with a sign
}

func newLineReader(text string, src *source) *lineReader {
	return &lineReader{text: text, src: src, diff: isDiff(text)}
}

// isDiff reports whether text is git's, whose lines start with a sign.
func isDiff(text string) bool {
	return strings.HasPrefix(text, "@@ -") || strings.Contains(text, "\n@@ -")
}

// namedLines finds the secrets of text that have several lines, where their name
// stands before a "=" or a ":", before a here-document, or around them.
func namedLines(text string, src *source) (out []Finding) {
	if src == nil && strings.IndexByte(text, '\n') < 0 {
		return nil
	}
	r := newLineReader(text, src)
	read := func(i, v int, colon bool) {
		ks, ke, ok := keyAt(text, 0, i)
		if !ok || strings.HasSuffix(text[:ks], "${") { // ${DB_PASSWORD:-…}
			return
		}
		name := text[ks:ke]
		ls, bare := r.read(ks, skipHSpace(text, v), colon, seedNameRE.MatchString(name))
		out = append(out, r.judge(name, ls, setting(bare), Finding{Rule: "assignment", prio: 60})...)
	}
	for i := 0; i < len(text); i++ {
		n := strings.IndexAny(text[i:], "=:")
		if n < 0 {
			break
		}
		i += n
		v := i + 1
		if op := byteAt(text, v); text[i] == '=' && op == '>' || text[i] == ':' && op == '=' {
			v++
		}
		read(i, v, text[i] == ':')
	}
	if src != nil {
		return out
	}
	for i := 0; ; i += 2 { // read -r -d '' DB_PASSWORD <<EOF, and a variable's lines in GitHub's $GITHUB_ENV
		n := strings.Index(text[min(i, len(text)):], "<<")
		if n < 0 {
			break
		}
		i += n
		read(i, i, false)
	}
	for _, re := range elementLinesREs {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			ls := r.kept(text, m[len(m)-2], m[len(m)-1], 0, false)
			if m[2] < 0 {
				m = m[2:] // the name is in the element before
			}
			out = append(out, r.judge(text[m[2]:m[3]], ls, setting(false), Finding{Rule: "xml-element", prio: 60})...)
		}
	}
	return out
}

// elementLinesREs find what xmlElementRE and namedElementRE do, on several lines.
var elementLinesREs = []*regexp.Regexp{
	re(`(?i)<([A-Za-z0-9_.:\-]*` + secretKeyWord + `)(?:\s[^<>]*)?>\s*(?:<!\[CDATA\[)?([^<>]*?\n[^<>]*?)(?:\]\]>)?\s*</[A-Za-z0-9_.:\-]+\s*>`),
	re(strings.Replace(namedElementRE.String(), `([^<>\s]+)`, `([^<>\s]+(?:\s*\n\s*[^<>\s]+)+)`, 1)),
}

// read returns the lines of the value at v, whose name starts at k and has a ":"
// behind it if colon is set, and whether it has no quotes. With rest all of a line
// without quotes is the value's, as in YAML's value: …, and else one word. A value
// that ends on the line it starts on is not returned: other rules read it. They do not
// if the text ends before its quotes do.
func (r *lineReader) read(k, v int, colon, rest bool) (ls []valueLine, bare bool) {
	text, from := r.text, 0
	if r.src != nil {
		n := r.src.after(v)
		if n == len(r.src.lits) || r.src.lits[n].s > v && !prefixRE.MatchString(text[v:r.src.lits[n].s]) {
			return nil, false // code
		}
		if l := r.src.lits[n]; l.s < v { // a text in a string, or in a comment
			text, from = text[:max(v, l.in.e)], l.in.s
		} else if l.in.s > l.s {
			if ls = r.literals(n, k); len(ls) == 1 && r.oneLiner(k, ls) && (strings.IndexByte("\"'`", text[v]) >= 0 || patternRE.MatchString(text[l.in.s:l.in.e])) {
				ls = nil
			}
			return ls, false
		}
	}
	line := text[min(v, len(text)):min(len(text), v+maxSpanLine)]
	if first, _, _ := strings.Cut(line, "\n"); strings.Contains(first, "<<") {
		if m := documentRE.FindStringSubmatchIndex(line); m != nil {
			return r.document(text, v, m), false
		}
	}
	col, first := column(text, from, k)
	if colon {
		v += len(yamlTagRE.FindString(line))
	} else if n := len(openRE.FindString(line)); n > 0 {
		v += n - 1
	}
	if v >= len(text) {
		return nil, false
	}
	switch c := text[v]; {
	case strings.HasPrefix(text[v:], `"""`), strings.HasPrefix(text[v:], "'''"):
		return r.quoted(text, v, 3, -1, r.src == nil), false
	case c == '`' || c == '"' || c == '\'':
		if c == '`' || !colon {
			col = -1
		}
		return r.quoted(text, v, 1, col, r.src == nil && (first || setRE.MatchString(text[max(0, k-maxBeforeSet):k]))), false
	case !first:
		return nil, false
	case !colon:
		return r.continued(text, v), true
	}
	if m := blockRE.FindStringSubmatchIndex(text[v:min(len(text), v+maxSpanLine)]); m != nil {
		return r.block(text, v+m[1], col, text[v] == '>'), false
	}
	if ls := r.continued(text, v); ls != nil {
		return ls, true
	}
	return r.plain(text, v, col, rest)
}

var (
	// yamlTagRE is what says in YAML of a value that it is a string, or gives it a name.
	yamlTagRE = re(`^(?:(?:!!?[\w:.\-]*|&[^\s,\[\]{}]+)[ \t]+)+`)

	// blockRE is YAML's sign for a text on the lines below.
	blockRE = re(`^[|>][-+0-9]{0,2}[ \t]*(?:#[^\n]*)?\r?\n`)

	// documentRE is what stands before the lines of a here-document: HCL's <<-EOT,
	// maybe in a call, and a shell's "$(cat <<'EOF'. Its groups are the sign for an
	// indent and the word that ends it.
	documentRE = re("^(?:[\"']?(?:\\$\\(|`)[^()`\\n]*?|\\w+\\(\\s*)?<<([-~]?)[ \\t]*[\"'\\\\]?([A-Za-z_]\\w*)[\"']?(?:[ \\t);|&][^\\n]*)?\\r?\\n")

	// openRE opens a string of PowerShell's, @", or one of Python's in a text, r".
	openRE = re(`^(?:@|[A-Za-z]{1,2})["']`)

	// setRE is before the name of a variable that is set: export, ENV, const char, "$".
	setRE = re(`(?:^|\n)[ \t]*(?:\w+[ \t]+){1,2}\$?$|(?:^|\n)[ \t]*\$$`)

	// prefixRE is what a string in code can have before its quotes.
	prefixRE = re(`^[A-Za-z]{1,3}$`)

	// patternRE is in a pattern, which code writes as a string with a prefix: r"[a-z]{24}".
	patternRE = re(`\(\?[:=!<]|\[\^?(?:\w-\w|\\\w)[^\]]*\]`)

	// ownNameRE begins a line with the name of a setting or of a document's member.
	ownNameRE = re(`^(?:export\s+|- )?["']?[A-Za-z_][\w.\-]*["']?\s*(?:=\s*[^=\s]|:\s|:$)`)

	// nextNameRE begins a line with a setting of its own.
	nextNameRE = re(`^[A-Za-z_][\w.\-]*=[^=]`)

	// joinedByRE stands between two strings that are one, and nothing between them
	// if they are only beside each other.
	joinedByRE = re(`^\s*(\\\r?\n|[+.&~]|<>)?\s*$`)
)

// column returns where on its line the name at k of text starts, or for one behind
// other text how far in the line is. first says that there is only the sign of a
// list, a quote or git's sign before it, on its line or in the string that starts at
// from.
func column(text string, from, k int) (col int, first bool) {
	s := max(0, k-maxSpanLine)
	line := text[s:k]
	if n := strings.LastIndexByte(line, '\n'); n >= 0 {
		s += n + 1
		line = text[s:k]
	} else if s > 0 {
		return 0, false
	}
	if name := strings.TrimRight(line[max(0, min(from-s, len(line))):], `"'`); strings.Trim(name, " \t+-") == "" {
		return len(name), true
	}
	return len(line) - len(strings.TrimLeft(line, " \t")), false
}

// line returns where the line at i of text ends, and where its text starts without
// its indent and ends without the blanks behind it. Git's sign is a part of the
// indent.
func (r *lineReader) line(text string, i int) (s, e, end int) {
	end = len(text)
	if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
		end = i + n
	}
	s = i
	if r.diff && s < end && (text[s] == '+' || text[s] == '-') {
		s++
	}
	s = min(skipHSpace(text, s), end)
	e = end
	for e > s && isSpace(text[e-1]) {
		e--
	}
	return s, e, end
}

// block reads a block of YAML's whose first line starts at i of text, under a name
// at the column col. folded puts a blank for a line break.
func (r *lineReader) block(text string, i, col int, folded bool) (ls []valueLine) {
	indent, breaks := 0, 0
	for from := i; i < len(text); {
		s, e, end := r.line(text, i)
		in := s - i
		i = end + 1
		if s == e {
			breaks++
			continue
		}
		if in <= col {
			break
		}
		if i-from > maxLines {
			return nil
		}
		if n := len(ls); n == 0 {
			indent = in
		} else if folded {
			ls[n-1].then = foldedBy(breaks)
		} else {
			ls[n-1].then = strings.Repeat("\n", breaks+1) + text[s-max(0, in-indent):s]
		}
		ls, breaks = append(ls, valueLine{span: span{s, e}}), 0
	}
	return ls
}

// foldedBy returns what YAML puts between two lines that it folds, with breaks empty
// ones between them.
func foldedBy(breaks int) string {
	if breaks == 0 {
		return " "
	}
	return strings.Repeat("\n", breaks)
}

// plain reads a value of YAML's without quotes that goes on below, or starts there:
// all lines further in than its name, at the column col.
func (r *lineReader) plain(text string, i, col int, rest bool) (ls []valueLine, bare bool) {
	breaks, below := 0, false
	for from := i; i < len(text); {
		s, e, end := r.line(text, i)
		if i == from { // behind the name
			s = min(skipHSpace(text, i), end)
		} else if s < e && s-i <= col {
			break
		}
		if n := strings.Index(text[i:max(i, e)], " #"); n >= 0 {
			e = i + len(strings.TrimRight(text[i:i+n], " \t"))
		} else if s < e && text[s] == '#' {
			e = s
		}
		if s >= e {
			below = below || i == from
			breaks++
			i = end + 1
			continue
		}
		if i-from > maxLines || !isPlain(text[s:e], rest) {
			return nil, true
		}
		if c := text[s]; len(ls) == 0 && (c == '"' || c == '\'') {
			if ls = r.quoted(text, s, 1, col, r.src == nil); ls == nil && rest { // on this line alone
				if e, n := quoteEnd(text, s+1, c, true); n > 0 && blank(text[e+1:end]) {
					ls = []valueLine{{span: span{s + 1, e}}}
				}
			}
			return ls, false
		}
		if n := len(ls); n > 0 {
			ls[n-1].then = foldedBy(breaks)
		}
		ls, breaks = append(ls, valueLine{span: span{s, e}}), 0
		i = end + 1
	}
	if len(ls) == 1 && !(below && rest) {
		return nil, true
	}
	return ls, true
}

// isPlain reports whether line can be one of a value of YAML's without quotes: no
// item of a list, no name of another value.
func isPlain(line string, rest bool) bool {
	return strings.IndexByte("*&!|>{}[]%@`", line[0]) < 0 && !strings.HasPrefix(line, "- ") && line != "-" &&
		!strings.HasSuffix(line, ":") && !strings.Contains(line, ": ") && (rest || line[0] == '"' || line[0] == '\'' || !strings.ContainsAny(line, " \t"))
}

// continued reads a value without quotes that goes on behind a "\" at the end of its
// line, as in a file of properties or a shell's.
func (r *lineReader) continued(text string, i int) (ls []valueLine) {
	for from := i; i < len(text) && i-from < maxLines; {
		s, e, end := r.line(text, i)
		if i == from {
			s = i
		}
		i = end + 1
		more := e > s && text[e-1] == '\\'
		if more {
			e--
		}
		if s >= e || strings.ContainsAny(text[s:e], " \t\"'`\\") || len(ls) > 0 && (text[s] == '-' || nextNameRE.MatchString(text[s:e])) {
			break
		}
		if ls = append(ls, valueLine{span: span{s, e}}); !more {
			break
		}
	}
	if len(ls) < 2 {
		return nil
	}
	return ls
}

// quoted reads the string at i of text that n quotes open. One of YAML's stands under
// a name at the column col, is further in than that, and has blanks for its line
// breaks. Else col is -1, and it is kept as it stands. With cut the text may end before
// the string does.
func (r *lineReader) quoted(text string, i, n, col int, cut bool) []valueLine {
	q := text[i : i+n]
	s, lines := i+n, false
	for e := s; e-s <= maxLines; e++ {
		if e >= len(text) {
			if cut {
				return r.unended(text, s, col)
			}
			break
		}
		switch c := text[e]; {
		case c == '\n':
			lines = true
		case c == '\\' && q[0] != '\'' && byteAt(text, e+1) != '\n':
			e++
		case c != q[0] || !strings.HasPrefix(text[e:], q):
		case col >= 0 && c == '\'' && byteAt(text, e+1) == '\'':
			e++
		case !lines || opensText(byteAt(text, e+n)) && !(i > 0 && text[i-1] == '@' && text[e+n] == '@'): // @"…"@ is PowerShell's
			return nil
		case col >= 0:
			return r.folded(text, s, e, col)
		default:
			return r.kept(text, s, e, r.indentOf(text, s, e), n == 3)
		}
	}
	return nil
}

// unended returns the lines of the value that starts at s of text and has no end there:
// that is the head of a file, or what has come of an answer. For all that can be told it
// goes on up to another setting, or in YAML to a line that is no further in than its
// name, at the column col.
func (r *lineReader) unended(text string, s, col int) (ls []valueLine) {
	e := len(text)
	for i := s; i < len(text); {
		from, to, end := r.line(text, i)
		if i > s && from < to && (from-i <= col || col < 0 && ownNameRE.MatchString(text[from:to])) {
			e = i - 1
			break
		}
		i = end + 1
	}
	if col >= 0 {
		ls = r.folded(text, s, e, col)
	} else {
		ls = r.kept(text, s, e, 0, false)
	}
	if len(ls) > 0 {
		ls[len(ls)-1].open = true
	}
	return ls
}

// opensText reports whether a value starts with c. What stands before it is no quote
// that ends one then, but one that opens it, or the apostrophe of don't.
func opensText(c byte) bool { return isAlnum(c) || strings.IndexByte("$%@!*^-_~([{?=", c) >= 0 }

// kept returns the lines of text[s:e], which a program reads as they stand, but for
// indent characters at the start of each. A "\" at the end of a line takes the line
// break away, and with trims the blanks behind it.
func (r *lineReader) kept(text string, s, e, indent int, trims bool) (ls []valueLine) {
	between := ""
	for i := s; i <= e; {
		from, to, end := r.line(text[:e], i)
		in := text[i:from]
		if i == s && s > 0 && text[s-1] != '\n' { // behind a quote, where a sign is the value's
			from = min(skipHSpace(text, s), end)
			to = max(to, from)
		} else if r.diff && in != "" {
			in = in[1:]
		}
		in = in[min(len(in), indent):]
		i = end + 1
		then := "\n"
		if n := to - from; n > 0 && text[to-1] == '\\' && (n < 2 || text[to-2] != '\\') && end < e {
			then = text[from+len(strings.TrimRight(text[from:to-1], " \t")) : to-1]
			to -= 1 + len(then)
			for trims && i < e && isSpace(text[i]) {
				i++
			}
		}
		if n := len(ls); from == to {
			between += in
		} else {
			if n > 0 {
				ls[n-1].then = between + in
			}
			ls, between = append(ls, valueLine{span: span{from, to}}), ""
		}
		between += then
	}
	return ls
}

// indentOf returns the indent that all lines of the string text[s:e] have if it starts
// below its first line, behind three quotes or the head of a here-document. Most
// languages take it away, or a call around the string does.
func (r *lineReader) indentOf(text string, s, e int) int {
	first, rest, _ := strings.Cut(text[s:e], "\n")
	switch {
	case s > 0 && text[s-1] == '\n':
		rest = text[s:e]
	case s < 3 || text[s-2] != text[s-1] || text[s-3] != text[s-1] || !blank(strings.Replace(first, `\`, "", 1)):
		return 0
	}
	indent := -1
	for i := 0; i < len(rest); {
		s, e, end := r.line(rest, i)
		in := s - i
		if r.diff && in > 0 {
			in--
		}
		if s < e && (indent < 0 || in < indent) {
			indent = in
		}
		i = end + 1
	}
	return max(indent, 0)
}

// folded returns the lines of text[s:e], what stands between two quotes of YAML's
// under a name at the column col, or nil if a line is not further in.
func (r *lineReader) folded(text string, s, e, col int) (ls []valueLine) {
	breaks, joined := 0, false
	for i := s; i <= e; {
		from, to, end := r.line(text[:e], i)
		if i == s {
			from, to = s, max(to, s)
		} else if from < to && from-i <= col {
			return nil
		}
		i = end + 1
		if from == to {
			breaks++
			continue
		}
		if n := len(ls); n > 0 && !joined {
			ls[n-1].then = foldedBy(breaks)
		}
		if joined = text[to-1] == '\\' && (to-from < 2 || text[to-2] != '\\') && end < e; joined {
			to--
		}
		if breaks = 0; from < to {
			ls = append(ls, valueLine{span: span{from, to}})
		}
	}
	return ls
}

// document reads the here-document whose head documentRE found at v of text, m.
func (r *lineReader) document(text string, v int, m []int) []valueLine {
	word := text[v+m[4] : v+m[5]]
	s := v + m[1]
	for i := s; i < len(text) && i-s <= maxLines; {
		from, to, end := r.line(text, i)
		if rest, ok := strings.CutPrefix(text[from:to], word); ok && strings.Trim(rest, ";,)\"'`") == "" {
			indent := 0
			if m[3] > m[2] { // <<-
				indent = r.indentOf(text, s, i)
			}
			return r.kept(text, s, max(s, i-1), indent, false)
		}
		i = end + 1
	}
	if r.src == nil && len(text)-s <= maxLines && word == strings.ToUpper(word) { // and no C++: cout << token << endl
		return r.unended(text, s, -1)
	}
	return nil
}

// literals returns the lines of the string that is the literal n of a source file and
// belongs to the name at k, with the strings that the code puts behind it, "…" + "…",
// or nil if an expression stands in one of them. Quotes open it, or the first line of a
// here-document: no expression for a pattern, and no list of words, %w[a b].
func (r *lineReader) literals(n, k int) (ls []valueLine) {
	lits, line := r.src.lits, func(i int) int { return strings.LastIndexByte(r.text[:i], '\n') }
	for first := n; ; {
		l := lits[n]
		if l.in.s == l.s || strings.IndexByte("\"'`\n", r.text[l.in.s-1]) < 0 || l.opens(r.text) || l.in.e-lits[first].in.s > maxLines {
			return nil
		}
		ls = append(ls, r.kept(r.text, l.in.s, l.in.e, r.indentOf(r.text, l.in.s, l.in.e), false)...)
		if n := len(ls) - 1; n >= 0 && r.text[l.in.s-1] != '`' && strings.HasSuffix(r.text[ls[n].s:l.in.e], `\n`) { // "…\n" + "…"
			ls[n].e, ls[n].then = l.in.e-2, "\n"
		}
		if n++; n == len(lits) {
			break
		}
		m := joinedByRE.FindStringSubmatchIndex(r.text[l.e:lits[n].s])
		if m == nil {
			break
		}
		// "…" "…", but not what is said about a name in Python, a string below it.
		if m[2] < 0 && line(lits[n].s) != line(l.s) && lits[n].s-line(lits[n].s) <= firstIn(r.text, line(k)+1)-line(k) {
			break
		}
	}
	return ls
}

// oneLiner reports whether all of ls stands on the line of the name at k.
func (r *lineReader) oneLiner(k int, ls []valueLine) bool {
	return strings.IndexByte(r.text[k:ls[len(ls)-1].s], '\n') < 0
}

// firstIn returns where the text of the line starts that starts at i.
func firstIn(text string, i int) int { return min(skipHSpace(text, i), len(text)) }

// onOneLine returns the value whose lines are ls as it would be on one: without the
// line breaks if each line is a word, and else with blanks for them.
func (r *lineReader) onOneLine(ls []valueLine) string {
	words := make([]string, len(ls))
	for i, l := range ls {
		words[i] = unmasked(r.text[l.s:l.e])
	}
	if v := strings.Join(words, ""); !strings.ContainsAny(v, " \t") {
		return v
	}
	return strings.Join(words, " ")
}

// setting returns what judges a value with its name as on one line. bare says that it
// has no quotes.
func setting(bare bool) func(name, v string) (marker.Type, bool) {
	return func(name, v string) (marker.Type, bool) {
		t, ok := typeOf(name, v)
		return t, ok && !longText(v) && keyedValueOK(name, v, !bare, t)
	}
}

// file reports whether most of ls are settings or members: they are a file then, a
// document of JSON or the credentials of a cloud. A program has to read it, and what is
// secret in it has a name there.
func (r *lineReader) file(ls []valueLine) bool {
	named, lines := 0, 0
	for _, l := range ls {
		line := r.text[l.s:l.e]
		if ownNameRE.MatchString(line) {
			named++
		}
		if strings.IndexFunc(line, unicode.IsLetter) >= 0 {
			lines++
		}
	}
	return 2*named > lines && len(ls) > 1
}

// judge returns f for each of the lines ls of the value called name, if is says that
// it is a secret. Several lines with words in them are a text, and none under the
// name of a key or a token.
func (r *lineReader) judge(name string, ls []valueLine, is func(name, v string) (marker.Type, bool), f Finding) []Finding {
	if len(ls) == 0 {
		return nil
	}
	v := r.onOneLine(ls)
	t, ok := is(name, v)
	if !ok || len(ls) > 1 && t != marker.Password && strings.ContainsAny(v, " \t") && !seedNamed(name, v) && !opaquePieces(v) {
		return nil
	}
	f.Type = t
	return r.each(ls, v, f)
}

// each returns f for each of the lines ls of the value v, but none for a file, or for a
// key with its armor, which is found by that.
func (r *lineReader) each(ls []valueLine, v string, f Finding) []Finding {
	if r.file(ls) || strings.Contains(v, "-----BEGIN ") {
		return nil
	}
	out, said, open := make([]Finding, len(ls)), sentence(v), ls[len(ls)-1].open
	for i := range ls {
		l := &ls[i]
		l.n, l.said = i, said
		out[i] = f
		out[i].Start, out[i].End, out[i].line = l.s, l.e, l
		out[i].weak = (len(ls) > 1 || open) && !secretAlone(unmasked(r.text[l.s:l.e]))
	}
	if whole := asRead(r.text, ls); len(ls) > 1 && !open && !r.diff && strings.IndexByte(whole, 0) < 0 { // no two values in one, and no marker
		ls[0].whole = whole
	}
	return out
}

// heavy returns what secretHeavy finds in the value whose lines are ls as if it was on
// one: the value, or the password in an address or in a connection string.
func (r *lineReader) heavy(key string, ls []valueLine) (out []Finding) {
	v := r.onOneLine(ls)
	line := key + `="` + v + `"`
	for _, f := range secretHeavy(line) {
		if line[f.Start:f.End] == v {
			return r.each(ls, v, f)
		}
		if strings.IndexByte(r.text[ls[0].s:ls[len(ls)-1].e], 0) >= 0 {
			return nil // a marker stands in it, and not in v
		}
		for i, at := 0, len(key)+2; i < len(ls); i++ {
			g, l := f, ls[i].span
			g.Start, g.End = l.s+max(f.Start-at, 0), min(l.s+f.End-at, l.e)
			if g.Start < g.End {
				out = append(out, g)
			}
			if at += l.e - l.s; strings.HasPrefix(line[min(at, len(line)):], " ") {
				at++
			}
		}
	}
	return out
}

// asRead returns the value of text whose lines are ls, as a program reads it.
func asRead(text string, ls []valueLine) string {
	var b strings.Builder
	for i, l := range ls {
		b.WriteString(text[l.s:l.e])
		if i+1 < len(ls) {
			b.WriteString(l.then)
		}
	}
	return b.String()
}

// SettingLines returns the value of a setting in a .env file that has several lines, in
// quotes, and starts behind the "=" before at, and where the quote is that ends it; if
// it has only one, no value and 0.
func SettingLines(text string, at int) (value string, end int) {
	r := lineReader{text: text}
	at = skipHSpace(text, at)
	c := byteAt(text, at)
	if c != '"' && c != '\'' {
		return "", 0
	}
	ls := r.quoted(text, at, 1, -1, false)
	if len(ls) == 0 {
		return "", 0
	}
	end = ls[len(ls)-1].e
	end += strings.IndexByte(text[end:], c)
	if behind, _, _ := strings.Cut(text[end+1:], "\n"); !blank(behind) && strings.TrimLeft(behind, " \t")[0] != '#' {
		return "", 0 // the quote opens another value
	}
	return asRead(text, ls), end
}

// secretAlone reports whether v, a line of a secret, is one by itself, and known
// wherever it stands. The others are hidden where they were found.
func secretAlone(v string) bool {
	if strings.ContainsAny(v, " \t") {
		return false
	}
	return Random(v) || strongPassword(v) || len(v) >= 8 && !textLike(v) &&
		strings.IndexFunc(v, unicode.IsLetter) >= 0 && strings.IndexFunc(v, unicode.IsDigit) >= 0 &&
		strings.IndexFunc(v, func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) }) < 0
}

// namedSpans returns where the values stand in the text whose lines are in fs, each
// from its first line to its last, in order.
func namedSpans(fs []Finding) (out []span) {
	for _, f := range fs {
		if f.line == nil {
			continue
		}
		if n := len(out); f.line.n > 0 && n > 0 {
			out[n-1].e = f.End
		} else {
			out = append(out, span{f.Start, f.End})
		}
	}
	slices.SortFunc(out, func(a, b span) int { return a.s - b.s })
	return out
}

// spansOf returns where fs are, in order, as one where they meet.
func spansOf(fs []Finding) (out []span) {
	for _, f := range fs {
		out = append(out, span{f.Start, f.End})
	}
	slices.SortFunc(out, func(a, b span) int { return a.s - b.s })
	n := 0
	for _, sp := range out {
		if n > 0 && sp.s < out[n-1].e {
			out[n-1].e = max(out[n-1].e, sp.e)
			continue
		}
		out[n] = sp
		n++
	}
	return out[:n]
}

// inSpan reports whether text[s:e] is in one of spans, which are in order.
func inSpan(spans []span, s, e int) bool {
	n, _ := slices.BinarySearchFunc(spans, e, func(a span, e int) int { return a.e - e })
	return n < len(spans) && spans[n].s <= s
}

// inTheirLines leaves out of fs the known values that have a line break in them and
// stand in a value whose lines were found: that value as a whole. As one marker it
// would take the lines away.
func inTheirLines(text string, fs []Finding) []Finding {
	spans := namedSpans(fs)
	if len(spans) == 0 {
		return fs
	}
	return slices.DeleteFunc(fs, func(f Finding) bool {
		return f.of != nil && strings.IndexByte(text[f.Start:f.End], '\n') >= 0 && inSpan(spans, f.Start, f.End)
	})
}
