package detect

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/marker"
)

// armorRE finds the lines that open and close a private key, a certificate
// or a public key (the last two are secrets too, D-02), and the first line
// of a PuTTY key file, with its key type. That file has no closing line.
var armorRE = regexp.MustCompile(`-----(BEGIN|END) (?:` +
	`((?:[A-Z0-9]+ )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)|` +
	`((?:TRUSTED |X509 |NEW )?CERTIFICATE(?: REQUEST)?)|` +
	`(?:RSA |EC |DSA |PGP )?PUBLIC KEY(?: BLOCK)?)-----|` +
	`\bPuTTY-User-Key-File-\d+:(?:[ \t]*(?:ssh|ecdsa)-[a-z0-9-]+)?`)

// armorLine is one match of armorRE.
type armorLine struct {
	start, end int
	opens      bool
	typ        marker.Type
	rule       string
}

func armorLines(text string) []armorLine {
	if !strings.Contains(text, "-----BEGIN ") && !strings.Contains(text, "-----END ") && !strings.Contains(text, "PuTTY-User-Key-File-") {
		return nil
	}
	var out []armorLine
	for _, m := range armorRE.FindAllStringSubmatchIndex(text, -1) {
		a := armorLine{start: m[0], end: m[1], opens: m[2] < 0 || text[m[2]:m[3]] == "BEGIN", typ: marker.PublicKey, rule: "public-key"}
		switch {
		case m[2] < 0 || m[4] >= 0:
			a.typ, a.rule = marker.PrivateKey, "private-key"
		case m[6] >= 0:
			a.typ, a.rule = marker.Certificate, "certificate"
		}
		out = append(out, a)
	}
	return out
}

const (
	// keyGap is how far from an armor line, or from the last line of the
	// key, the next line of a key can be when code stands between them, if
	// nothing but its look tells that it is one (linesOf). As far from two
	// lines is compared what stands beside them (sameBeside).
	keyGap = 200
	// longGap is how far a line may be that is longer than programs wrap a key's, if
	// neither its beginning nor the lines before it say that it is a key (keyStart). A
	// log's record has as much beside a line, a program's other data is further away.
	longGap = 4 << 10
	// keyLineLen is the shortest run of base64 characters that is a line of
	// a key with code around it. PEM wraps at 64, OpenSSH at 70 characters.
	keyLineLen = 40
	// minKeyRun is the shortest run that is key material by its look (keyRun). A
	// shorter one, the last line of a key, is hidden where it stands.
	minKeyRun = 16
)

// keyWidths are how many characters programs put in a line of a key: OpenPGP.js 60,
// PEM 64, OpenSSH 70, MIME 76. A longer line is a key that is not wrapped, or none.
var keyWidths = []int{60, 64, 70, 76}

// unwrapped follows the lines of a text that are longer than programs wrap a key's: one
// begins a key, and a log may cut it in pieces.
type unwrapped struct{ left int }

// width reports whether run, a line of a key by its look, is as long as programs make
// one, or longer and a key by its beginning, or a piece of the one that began before.
// long says that it is longer. The base64 of an armor has no "-" and no "_".
func (u *unwrapped) width(run string) (wide, long bool) {
	run = b64EscapedRE.ReplaceAllString(run, "+")
	switch {
	case strings.ContainsAny(run, "-_"):
		return false, false
	case len(run) <= keyWidths[len(keyWidths)-1]:
		return slices.Contains(keyWidths, len(run)), false
	}
	n, begins := keyStart(run)
	if begins {
		u.left = n
	}
	wide = begins || u.left > 0
	u.left -= len(run)
	return wide, true
}

// keyStart reports whether run, a run of base64, begins as a key or a certificate does,
// and how many characters a DER one has: a sequence that says how long it is, with a
// number or a sequence first (30 82 04 a2 02 …). The others are OpenSSH's, with its name
// at the start, and OpenPGP's packet of a key, with its version behind its length.
func keyStart(run string) (n int, ok bool) {
	b, err := base64.StdEncoding.DecodeString(run[:24])
	switch {
	case err != nil:
		return 0, false
	case strings.HasPrefix(string(b), "openssh-key-v1"):
		return 0, true
	case b[0] == 0x30:
		size, head := int(b[1]), 2
		if k := size - 0x80; k > 0 && k < 4 {
			size, head = 0, 2+k
			for _, c := range b[2:head] {
				size = size<<8 | int(c)
			}
		} else if k >= 0 {
			return 0, false
		}
		return (head + size + 2) / 3 * 4, b[head] == 0x02 || b[head] == 0x30
	case b[0] == 0xc5 || b[0] == 0xc6: // the new form: one byte for a length below 192, two, or five
		at := 2
		if b[1] == 0xff {
			at = 6
		} else if b[1] >= 0xc0 {
			at = 3
		}
		return 0, pgpVersion(b[at])
	case b[0]&0xfc == 0x94 || b[0]&0xfc == 0x98: // the old one: one byte, two or four
		at, sized := map[byte]int{0: 2, 1: 3, 2: 5}[b[0]&3]
		return 0, sized && pgpVersion(b[at])
	}
	return 0, false
}

func pgpVersion(b byte) bool { return b >= 3 && b <= 6 }

// keyBlocks finds keys and certificates by their armor. A block is one
// value, from its BEGIN to its END line (D-75). An armor line alone is no
// secret: code, tests, error messages and documents name it. So a line
// without its other half takes the key material next to it (keyTexts) and
// nothing else. A key that is cut short is hidden as far as it goes, and
// the code after a BEGIN line in an error message stays. As a part of a
// "key" that code would be a known value too, and markers everywhere.
//
// A log says more than the key in each of its lines, as much as it likes and
// each time something else. So a line as long as programs make a key's is one
// up to the other half of the armor, whatever stands around it (linesOf).
func keyBlocks(text string) []Finding {
	lines := armorLines(text)
	var out []Finding
	for i := 0; i < len(lines); {
		a := lines[i]
		add := func(start, end, prio int) {
			out = append(out, Finding{Start: start, End: end, Type: a.typ, Rule: a.rule, prio: prio})
		}
		addLines := func(ls [][2]int) {
			for _, l := range ls {
				add(l[0], l[1], 50)
				out[len(out)-1].weak = l[1]-l[0] < minKeyRun
			}
		}
		if !a.opens {
			// An END without a BEGIN: the tail of a block.
			from := 0
			if i > 0 {
				from = lines[i-1].end
			}
			ts, tail := keyTexts(text, from, a.start, linePrefix(text, a.start), false, true)
			end := [2]int{a.start, a.end}
			if tail {
				end[0] = ts[len(ts)-1].start
				add(end[0], a.end, 100)
				ts = ts[:len(ts)-1]
			}
			slices.Reverse(ts)
			key := linesOf(text, end, ts)
			for j, t := range key {
				add(t.start, t.end, 50)
				if j == 0 && !tail {
					t.same = key[len(key)-1].same
					addLines(lastLine(text, t, a.start, true))
				}
			}
			i++
			continue
		}
		for end := 0; ; { // end: of the block's key material, 0 for none
			from, to, closes, opens := lines[i].end, len(text), false, false
			prefix := linePrefix(text, lines[i].start)
			if i++; i < len(lines) {
				to, opens = lines[i].start, lines[i].opens
				closes = !opens
			}
			ts, tail := keyTexts(text, from, to, prefix, true, closes)
			if closes && holdsKey(text[from:to], ts, tail) {
				add(a.start, lines[i].end, 100)
				i++
				break
			}
			if len(ts) > 0 && ts[0].head {
				end, ts = ts[0].end, ts[1:]
				if len(ts) == 0 && tail && opens {
					continue // a second BEGIN inside the block
				}
			}
			if end > 0 {
				add(a.start, end, 100)
			}
			// Code stands between the armor line and the key: each stretch
			// of the key is a value of its own, and the code stays.
			if n := len(ts) - 1; tail && closes {
				add(ts[n].start, lines[i].end, 100)
				ts = ts[:n]
			}
			key := linesOf(text, [2]int{a.start, max(end, from)}, ts)
			for j, t := range key {
				add(t.start, t.end, 50)
				if j < len(key)-1 {
					addLines(lastLine(text, t, key[j+1].start, false))
				} else {
					addLines(lastLine(text, t, to, closes))
				}
			}
			if closes {
				i++
			}
			break
		}
	}
	return out
}

// linesOf returns those of ts that are lines of the key whose armor line is at last:
// they are as long as programs make a key's lines, or a key by their beginning, or long
// enough and near the one before, or with the same beside them. ts are in the order away
// from there. A program has other data in base64, and far from a constant with an armor
// line it is no key: Yarn has the patches that it applies.
func linesOf(text string, last [2]int, ts []keyText) (out []keyText) {
	same := [2]int{allBeside, allBeside}
	for _, t := range ts {
		if !t.line {
			continue
		}
		at := [2]int{t.start, t.end}
		with := sameBeside(text, last, at)
		gap := max(at[0]-last[1], last[0]-at[1])
		if !t.wide && gap > keyGap && !(t.long && gap <= longGap) && with != [2]int{allBeside, allBeside} {
			continue
		}
		if len(out) > 0 { // last is a line of the key
			same = [2]int{min(same[0], with[0]), min(same[1], with[1])}
		}
		t.same = same
		out, last = append(out, t), at
	}
	return out
}

// lastLine returns the last line of a key with code around each line, where t is the
// one above it: it is shorter, as a rule, and by itself no key material. But it has
// beside it what all lines of the key have. It is on the next line of text[:to], or
// further down if closes says that the END line is at to: others can write to a log
// too. A word is none, but for one on the next line with the END line below.
func lastLine(text string, t keyText, to int, closes bool) (out [][2]int) {
	next := t.end + 1 + strings.IndexByte(text[t.end:to], '\n')
	if next == t.end || t.same == [2]int{} {
		return nil
	}
	after := to
	if i := strings.IndexByte(text[next:to], '\n'); i >= 0 {
		after = next + i
	}
	if !closes {
		to = after
	}
	for _, m := range keyRunRE.FindAllStringIndex(text[next:to], -1) {
		l := [2]int{next + m[0], next + m[1]}
		if l[1]-l[0] < 4 || wordy(text[l[0]:l[1]]) && !(closes && l[0] < after) {
			continue
		}
		if same := sameBeside(text, [2]int{t.start, t.end}, l); same[0] >= t.same[0] && same[1] >= t.same[1] {
			out = append(out, l)
		}
	}
	return out
}

// keyLines returns the lines of the key text[from:to], a block of keyBlocks, each
// by itself: for a key whose lines are strings of a document. The armor, a field of
// a header and the code around a line are none.
func keyLines(text string, from, to int) (out [][2]int) {
	next := from
	for _, a := range append(armorLines(text[from:to]), armorLine{start: to - from}) { // what stands before each, and behind the last
		s := keyScanner{text: text[:from+a.start], pos: next, broken: true}
		next = from + a.end
		found := len(out)
		for {
			clean := s.glue()
			if s.pos == len(s.text) {
				break
			}
			if !clean {
				s.skip(s.pos + 1)
				continue
			}
			start, end := s.pos, s.run()
			if run := text[start:end]; run[0] != '=' && (keyRun(run) || s.broken && s.alone(end)) {
				out = append(out, [2]int{start, end})
			}
			s.skip(end)
		}
		if n := len(out); n > found {
			t := keyText{start: out[n-1][0], end: out[n-1][1], same: [2]int{allBeside, allBeside}}
			out = append(out, lastLine(text, t, len(s.text), true)...)
		}
	}
	return out
}

// alone reports whether nothing but the end of a string literal follows on the line
// at i. The code before an END line is not such a line.
func (s *keyScanner) alone(i int) bool {
	rest, _, more := strings.Cut(s.text[i:], "\n")
	return rest == "" || more && strings.Trim(strings.NewReplacer(`\n`, "", `\r`, "").Replace(rest), " \t\r,;+"+quotes) == ""
}

// keyRunRE is a run of base64 characters. Its padding is escaped by Gson.
var keyRunRE = re(`(?:[A-Za-z0-9+/_\-]|` + b64Escaped + `)+(?:=|\\+u003[dD]){0,2}`)

// allBeside is what sameBeside says when all of it is the same.
const allBeside = keyGap + 1

// sameBeside returns how much stands beside both a and b, two lines of a key, on their
// lines of text: how many words and signs next to them are the same, before them
// and behind them, as far as keyGap. The lines of a log or a listing differ in their
// numbers, times and ids.
func sameBeside(text string, a, b [2]int) (same [2]int) {
	for k, step := range [2]int{-1, 1} {
		i, j := a[k]+min(step, 0), b[k]+min(step, 0)
		for from := i; ; same[k]++ {
			var x, y string
			x, i = besideAt(text, i, step)
			y, j = besideAt(text, j, step)
			if x != y {
				break
			}
			if x == "" || (i-from)*step > keyGap {
				same[k] = allBeside
				break
			}
		}
	}
	return same
}

// besideAt returns the word or the sign at i on a line of text, and where the next one
// is, read forwards or, with -1 for step, backwards. Blanks are none, a word with a
// digit in it is "0", and the end of the line "".
func besideAt(text string, i, step int) (string, int) {
	at := func(i int) byte {
		if i < 0 || i >= len(text) {
			return '\n'
		}
		return text[i]
	}
	for at(i) == ' ' || at(i) == '\t' || at(i) == '\r' {
		i += step
	}
	from, digit := i, false
	for c := at(i); (isAlnum(c) || c == '_' || c == '-') && (i-from)*step <= keyGap; c = at(i) {
		digit = digit || isDigit(c)
		i += step
	}
	switch {
	case digit:
		return "0", i
	case i == from && at(i) == '\n':
		return "", i
	case i == from:
		i += step
	}
	return text[min(from, i-step) : max(from, i-step)+1], i
}

// holdsKey reports whether region, all that stands between a BEGIN and an
// END line, is a key: nothing but key material, or key material for the
// most part. The rest is a damaged character, or the code that puts the
// lines together. With less it is code that holds the two armor lines.
func holdsKey(region string, ts []keyText, tail bool) bool {
	if len(ts) == 1 && ts[0].head && tail {
		return true
	}
	size, all := 0, 0
	for _, t := range ts {
		size += t.size
	}
	for i := 0; i < len(region); i++ {
		if !isSpace(region[i]) {
			all++
		}
	}
	return size >= keyLineLen && 2*size >= all
}

// keyText is a stretch of key material: lines of base64 with nothing
// between them but what a file, a tool's output or a string literal in
// code puts there (keyScanner.glue).
type keyText struct {
	start, end int
	head       bool   // it follows the BEGIN line the same way
	line       bool   // it has a line as long as a key's
	wide       bool   // it has one as long as programs make them, or a key's by its beginning (unwrapped)
	long       bool   // it has one that is longer
	same       [2]int // how much it and the lines before it have beside them alike (sameBeside)
	size       int    // of its lines that no word is as long and random as
}

// keyTexts returns the key material of text[from:to], which ends at an
// armor line or at the end of the text. opens says that it starts at a
// BEGIN line, closes that it ends at an END line, and prefix is what may
// stand before each line of the key. tail reports whether the last stretch
// reaches the end.
func keyTexts(text string, from, to int, prefix string, opens, closes bool) (ts []keyText, tail bool) {
	for from < to && text[from] == '-' { // six dashes
		from++
	}
	for to > from && text[to-1] == '-' {
		to--
	}
	s := keyScanner{text: text[:to], pos: from, prefix: prefix, broken: from == 0}
	glued := opens // nothing but glue since the BEGIN line or the last of ts
	short := false // the last of ts ends in a short line, as a key does
	var one unwrapped
	for {
		clean := s.glue()
		glued = glued && clean && !s.code
		if s.pos == to {
			return ts, glued && len(ts) > 0
		}
		if !clean {
			s.skip(s.pos + 1)
			continue
		}
		start, end := s.pos, s.run()
		run := text[start:end]
		strong := keyRun(run)
		sum := run[0] == '='
		// A short run alone on its line is the last line of a key, or a word.
		last := s.broken && s.lineEnds(end) && !sum && !wordy(run)
		switch {
		case glued && len(ts) > 0 && (strong || last && !short || sum || blank(text[end:to])):
			if t := &ts[len(ts)-1]; strong && t.size == 0 && !t.head {
				t.start = start
			}
		case strong, last && closes, last && glued && !s.quoted && len(ts) == 0:
			ts = append(ts, keyText{start: start, head: glued && len(ts) == 0})
		default:
			s.skip(end)
			glued = false
			continue
		}
		t := &ts[len(ts)-1]
		t.end = end
		if strong {
			t.size += len(run)
			if len(run) >= keyLineLen && !textLike(run) && strings.Trim(run, "0123456789abcdefABCDEF") != "" {
				wide, long := one.width(run)
				t.line, t.wide, t.long = true, t.wide || wide, t.long || long
			}
		}
		s.skip(end)
		glued, short = true, !strong
	}
}

// keyRun reports whether s, a run of base64 characters, is key material by
// its look: longer than a word, and nothing that reads as text. A line of a
// key that holds a long run of one character reads as text too, but is as
// long as a line and has digits or signs.
func keyRun(s string) bool {
	return len(s) >= minKeyRun && (!textLike(s) || len(s) >= keyLineLen && strings.ContainsAny(s, "0123456789+/"))
}

// wordy reports whether s, a short run of base64 characters, reads as a
// word or a number: not as the last line of a key.
func wordy(s string) bool {
	switch {
	case strings.ContainsAny(s, "+/="):
		return false
	case len(s) < 4 || strings.Trim(s, "0123456789") == "":
		return true
	case strings.ContainsAny(s, "0123456789"):
		return false
	}
	return strings.ToLower(s) == s || strings.ToUpper(s) == s || textLike(s)
}

func blank(s string) bool { return strings.TrimLeft(s, " \t\r\n") == "" }

// keyScanner reads the lines of a key.
type keyScanner struct {
	text   string
	pos    int
	prefix string

	// What stands between the last run and pos.
	broken bool // a line break
	quoted bool // a quote
	code   bool // the end of the string literal the last run is in
}

// skip goes on at i, behind a run or something that is no key.
func (s *keyScanner) skip(i int) { s.pos, s.broken, s.quoted, s.code = i, false, false, false }

// keyFieldRE is a field of a PEM, PGP or PuTTY key: its name alone where
// the value is key material too.
var keyFieldRE = re(`^(?:Private-(?:MAC|Hash):|` +
	`(?:Proc-Type|DEK-Info|Version|Comment|MessageID|Hash|Charset|Encryption|Key-Derivation|Argon2-[A-Za-z]+|Public-Lines|Private-Lines):[^\r\n\\]*)`)

// glue moves over what may stand between two lines of a key: white space,
// line breaks, written as \n too, colours, a repeated line prefix, the key's own
// fields, and in code the end of a string literal, an operator and the
// start of the next literal. It reports whether it stopped at a run of
// base64 characters or at the end, and not at something else.
func (s *keyScanner) glue() bool {
	quote := func() { s.code, s.quoted = !s.code, true }
	for s.pos < len(s.text) {
		rest := s.text[s.pos:]
		switch c := rest[0]; {
		case c == '\n':
			n := samePrefix(rest[1:], s.prefix)
			if n > 0 && strings.ContainsAny(s.prefix, quotes) {
				quote()
			}
			s.broken = true
			s.pos += 1 + n
		case isSpace(c), s.code && strings.IndexByte("+.&|<>", c) >= 0 && !plusLineRE.MatchString(rest):
			s.pos++
		case strings.IndexByte(quotes, c) >= 0:
			quote()
			s.pos++
		case s.code && literalStartRE.MatchString(rest):
			s.pos++
		case b64Escape(rest) > 0:
			return true // a line that begins with a slash or a plus
		case c == '\\':
			i := backslashes(rest)
			switch next := byteAt(rest, i); {
			case next == 'n' || next == 'r':
				s.broken = true
				i++
			case next == 't':
				i++
			case next != '\r' && next != '\n' && strings.IndexByte(quotes, next) < 0:
				return false
			}
			s.pos += i
		case c == '\x1b' && colourRE.MatchString(rest):
			s.pos += len(colourRE.FindString(rest))
		case s.broken && c >= 'A' && c <= 'Z' && keyFieldRE.MatchString(rest):
			s.pos += len(keyFieldRE.FindString(rest))
		case c == '=':
			return s.checksum()
		default:
			return isStdB64(c) || c == '_'
		}
	}
	return true
}

const quotes = "\"'`"

// b64Escaped is a character of base64 that a JSON encoder escapes: PHP's the slash,
// .NET's the plus. In a string in a string it has more backslashes.
const b64Escaped = `\\+(?:/|u002[bBfF])`

var (
	b64EscapedRE = re(b64Escaped)
	// plusLineRE is a line of a key that begins with a plus. Behind a quote that ends a
	// string literal a plus is an operator, and what follows it a quote or a name.
	plusLineRE = re(`^\+(?:[A-Za-z0-9+/]|` + b64Escaped + `){39}`)
)

// b64Escape returns the length of such a character at the start of s, or 0.
func b64Escape(s string) int {
	n := backslashes(s)
	for _, x := range [3]string{"/", "u002b", "u002f"} {
		if n > 0 && len(s) >= n+len(x) && strings.EqualFold(s[n:n+len(x)], x) {
			return n + len(x)
		}
	}
	return 0
}

// backslashes returns how many s begins with, up to those of a string that is in
// five others.
func backslashes(s string) int {
	s = s[:min(len(s), 63)]
	return len(s) - len(strings.TrimLeft(s, `\`))
}

// colourRE is how a program colours what it prints to a terminal.
var colourRE = re(`^\x1b\[[0-9;]*[A-Za-z]`)

// literalStartRE is the letter before a string literal: b"...", r'...'.
var literalStartRE = re(`^[bBfFrRuU]["']`)

// run returns the end of the run of base64 characters at pos, with its
// padding: standard base64, as JSON escapes it too (b64Escape), or URL-safe.
func (s *keyScanner) run() int {
	i := s.pos
	if s.text[i] == '=' {
		return i + checksumLen
	}
	for ; i < len(s.text); i++ {
		if n := b64Escape(s.text[i:]); n > 0 {
			i += n - 1
		} else if c := s.text[i]; !isStdB64(c) && c != '_' && !(c == '-' && isAlnum(byteAt(s.text, i+1))) {
			break
		}
	}
	for n := 0; n < 3 && byteAt(s.text, i) == '='; n++ {
		i++
	}
	return i
}

// checksumLen is the length of the checksum that ends PGP armor: "=" and
// four base64 characters, on a line of their own.
const checksumLen = 5

func (s *keyScanner) checksum() bool {
	i := s.pos + checksumLen
	return s.broken && i <= len(s.text) && strings.IndexFunc(s.text[s.pos+1:i], func(r rune) bool { return r > 0x7f || !isStdB64(byte(r)) }) < 0 && s.lineEnds(i)
}

// lineEnds reports whether the line, or the string literal, ends at i.
func (s *keyScanner) lineEnds(i int) bool {
	i = skipHSpace(s.text, i)
	i += len(colourRE.FindString(s.text[i:]))
	return i == len(s.text) || strings.IndexByte("\r\n\\"+quotes, s.text[i]) >= 0
}

// maxLinePrefix is the longest line prefix looked for.
const maxLinePrefix = 200

var (
	// commentedLiteralRE is a line prefix in code: the start of a string literal.
	commentedLiteralRE = re("^[ \t#*/+>-]*[bBfFrRuU]?[\"'`]$")
	longRunRE          = re(`[A-Za-z0-9+/_-]{16,}`)
)

// linePrefix returns what stands before the armor line at i on its own
// line, when the lines after it can start the same way: a quote's >, a
// comment's #, a diff's sign, the path and number of grep -n, and in code
// the quote that starts the literal. The key itself, on one line with its
// END line, is none.
func linePrefix(text string, i int) string {
	p := text[max(0, i-maxLinePrefix):i]
	nl := strings.LastIndexByte(p, '\n')
	if nl < 0 && i > maxLinePrefix {
		return ""
	}
	p = p[nl+1:]
	if blank(p) || isAlnum(p[len(p)-1]) || strings.ContainsAny(p, quotes) && !commentedLiteralRE.MatchString(p) ||
		slices.ContainsFunc(longRunRE.FindAllString(p, -1), keyRun) {
		return ""
	}
	return p
}

// samePrefix returns the length of the start of s that repeats prefix. Its
// numbers may differ, and the space before them: line numbers count up.
func samePrefix(s, prefix string) int {
	count := func(s, set string) int { return len(s) - len(strings.TrimLeft(s, set)) }
	i := 0
	for j := 0; j < len(prefix); {
		switch c := prefix[j]; {
		case c == ' ':
			i += count(s[i:], " ")
			j += count(prefix[j:], " ")
		case isDigit(c):
			n := count(s[i:], "0123456789")
			if n == 0 {
				return 0
			}
			i += n
			j += count(prefix[j:], "0123456789")
		case i < len(s) && s[i] == c:
			i++
			j++
		default:
			return 0
		}
	}
	return i
}
