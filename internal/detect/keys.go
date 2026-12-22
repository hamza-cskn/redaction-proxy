package detect

import (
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
	// key, the next line of a key can be when code stands between them.
	keyGap = 200
	// keyLineLen is the shortest run of base64 characters that is a line of
	// a key with code around it. PEM wraps at 64, OpenSSH at 70 characters.
	keyLineLen = 40
)

// keyBlocks finds keys and certificates by their armor. A block is one
// value, from its BEGIN to its END line (D-75). An armor line alone is no
// secret: code, tests, error messages and documents name it. So a line
// without its other half takes the key material next to it (keyTexts) and
// nothing else. A key that is cut short is hidden as far as it goes, and
// the code after a BEGIN line in an error message stays. As a part of a
// "key" that code would be a known value too, and markers everywhere.
func keyBlocks(text string) []Finding {
	lines := armorLines(text)
	var out []Finding
	for i := 0; i < len(lines); {
		a := lines[i]
		add := func(start, end, prio int) {
			out = append(out, Finding{Start: start, End: end, Type: a.typ, Rule: a.rule, prio: prio})
		}
		if !a.opens {
			// An END without a BEGIN: the tail of a block.
			from := 0
			if i > 0 {
				from = lines[i-1].end
			}
			if ts, tail := keyTexts(text, from, a.start, linePrefix(text, a.start), false, true); tail {
				add(ts[len(ts)-1].start, a.end, 100)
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
			edge := max(end, from)
			for j, t := range ts {
				switch {
				case j == len(ts)-1 && tail && closes:
					add(t.start, lines[i].end, 100)
				case t.line && t.start-edge <= keyGap:
					add(t.start, t.end, 50)
					edge = t.end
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
	head       bool // it follows the BEGIN line the same way
	line       bool // it has a line as long as a key's
	size       int  // of its lines that no word is as long and random as
}

// keyTexts returns the key material of text[from:to], which ends at an
// armor line or at the end of the text. opens says that it starts at a
// BEGIN line, closes that it ends at an END line, and prefix is what may
// stand before each line of the key. tail reports whether the last stretch
// reaches the end. Without an END line nothing is looked for further than
// keyGap from the BEGIN line and the last line of a key.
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
	for edge := from; closes || s.pos <= edge+keyGap; {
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
			t.line = t.line || len(run) >= keyLineLen && !textLike(run) && strings.Trim(run, "0123456789abcdefABCDEF") != ""
		}
		if t.head || t.line {
			edge = end
		}
		s.skip(end)
		glued, short = true, !strong
	}
	return ts, false
}

// keyRun reports whether s, a run of base64 characters, is key material by
// its look: longer than a word, and nothing that reads as text. A line of a
// key that holds a long run of one character reads as text too, but is as
// long as a line and has digits or signs.
func keyRun(s string) bool {
	return len(s) >= 16 && (!textLike(s) || len(s) >= keyLineLen && strings.ContainsAny(s, "0123456789+/"))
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
// line breaks, written as \n too, a repeated line prefix, the key's own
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
		case isSpace(c), s.code && strings.IndexByte("+.&|<>", c) >= 0:
			s.pos++
		case strings.IndexByte(quotes, c) >= 0:
			quote()
			s.pos++
		case s.code && literalStartRE.MatchString(rest):
			s.pos++
		case c == '\\':
			i := len(rest) - len(strings.TrimLeft(rest, `\`))
			switch next := byteAt(rest, i); {
			case next == '/' && i == 1:
				return true // a line that begins with an escaped slash
			case next == 'n' || next == 'r':
				s.broken = true
				i++
			case next == 't':
				i++
			case next != '\r' && next != '\n' && strings.IndexByte(quotes, next) < 0:
				return false
			}
			s.pos += i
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

// literalStartRE is the letter before a string literal: b"...", r'...'.
var literalStartRE = re(`^[bBfFrRuU]["']`)

// run returns the end of the run of base64 characters at pos, with its
// padding: standard base64, with "/" written as \/ too, or URL-safe.
func (s *keyScanner) run() int {
	i := s.pos
	if s.text[i] == '=' {
		return i + checksumLen
	}
	for ; i < len(s.text); i++ {
		c, next := s.text[i], byteAt(s.text, i+1)
		if !isStdB64(c) && c != '_' && !(c == '-' && isAlnum(next)) && !(c == '\\' && next == '/') {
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
