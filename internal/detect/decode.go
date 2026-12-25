package detect

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Decoding before detection (D-79): encoded runs are decoded up to
// maxDecodeDepth levels and scanned. If the decoded text holds a sensitive
// value, the whole encoded run is redacted.

const (
	maxDecodeDepth  = 2
	maxDecodedBytes = 1 << 20 // per scan, to bound the work on many small runs
	// longRun is the length from which a run is judged whatever the budget
	// says: its work is no more than that of the text it stands in.
	longRun       = 1 << 16
	printCheckLen = 1024
)

// maxFoldedLen bounds a folded run judged as one value: a key, a
// certificate chain. A larger one is cut whole.
const maxFoldedLen = 16 << 10

var (
	b64Cand    = quickRE{re(`[A-Za-z0-9+/]{20,}={0,2}`), b64Runs(bytesOf("+/")), nil}
	b64URLCand = quickRE{re(`[A-Za-z0-9_\-]{20,}={0,2}`), b64Runs(bytesOf("_-")), nil}
	hexCand    = quickRE{re(`\b(?:[0-9a-fA-F]{2}){10,}\b`), hexRuns, nil}
	pctCand    = quickRE{re(`[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*`), pctRuns, nil}
	escCand    = quickRE{re(`(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){4,}`), escRuns, nil}
	// folded blocks: what opens a value on a block's first line (key:,
	// KEY=, "- ", <cert>, a quote) and what closes it on its last.
	blockOpen  = quickRE{re(`^(?:[A-Za-z0-9_.\-]+[ \t]*[:=][ \t]*|-[ \t]+|<[^<>]*>)?["']?`), nil, opens}
	blockClose = quickRE{re(`(?:["']|</[^<>]*>)$`), nil, closes}
	// signedRE is the address of a file in Azure's store, good for some minutes: the
	// login is its signature, and what stands beside that is the store's own: until when,
	// and the file's name. With all of it for one secret, a feed's redirect to a package
	// made pieces of that name secrets in every lock file.
	signedRE = re(`^["']?https?://[^\s/?#@]+/[^\s?#]*\?(?:[^\s#]*&)?sig=[A-Za-z0-9%+/_\-]{32}`)
	emptyRE  = re(`^[A-Za-z_][A-Za-z0-9_\-]{0,63}=$`) // a line that can be a setting without a value
	wordRE   = re(`^(?:[A-Z]?[a-z]+|[A-Z]+)(?:[_-](?:[A-Z]?[a-z]+|[A-Z]+))*$`)
	brokenRE = re(`(?:^|[_-])[A-Z]?[a-z]+[0-9]*-$`) // a word with a hyphen: text is broken behind it
)

func (e *Engine) decoded(text string, p Profile, depth int, found []Finding) ([]Finding, []foldBlock) {
	budget := maxDecodedBytes
	var out []Finding
	plain := spansOf(found) // what is hidden without decoding
	sure := spansOf(slices.DeleteFunc(slices.Clone(found), func(f Finding) bool { return f.spared || f.open || f.weak }))
	// escaped says that dec is text[s:end] with its percent signs read.
	try := func(s, end int, dec []byte, escaped bool) {
		if len(dec) < 8 || !printable(dec) {
			return
		}
		if end-s < longRun {
			if budget <= 0 {
				// Past the budget a value isn't judged: it is cut, not let by.
				out = append(out, Finding{Start: s, End: end, Type: marker.Token, Rule: ruleBudget, cut: true})
				return
			}
			budget -= len(dec)
		}
		// A marker in it is no finding, as in text (clipExempt): a value
		// the sandbox encoded around a marker isn't redacted again.
		inner, exempt := e.maskRegistered(string(dec))
		fs := clipExempt(string(dec), noneOpen(e.scan(inner, p, depth+1, nil)), exempt)
		if len(fs) == 0 {
			return
		}
		if escaped && !e.paranoid && signedRE.MatchString(text[s:end]) && !slices.ContainsFunc(fs, func(f Finding) bool {
			from, to := escapedSpan(text[s:end], f.Start, f.End)
			return !inSpan(sure, s+from, s+to)
		}) {
			return // the rules have found all of it as it is
		}
		if in, ok := inLogins(text[s:end], fs, func(from, to int) bool { return inSpan(plain, s+from, s+to) }); escaped && ok {
			for _, f := range in {
				f.Start, f.End = s+f.Start, s+f.End
				out = append(out, f)
			}
			return
		}
		best := strongest(fs)
		out = append(out, Finding{Start: s, End: end, Type: best.Type, Rule: "decoded/" + best.Rule, prio: best.prio, spared: best.spared})
	}
	// A block folded over lines is one value: judged joined, and one
	// marker, or one cut when it can't be judged within the bounds of the
	// scan. Never a part of it.
	var blocks []foldBlock
	own, named := ownValues(text, found), namedSpans(found)
	for _, bl := range foldedBlocks(text) {
		h := bl.read(text, own)
		bl.rows = bl.rows || e.paranoid && !bl.lone && wordList(text[bl.s:bl.e])
		switch {
		case bl.lone && bl.rows:
			continue // a value without the word below it
		case bl.lone: // not from the budget: what is behind it would be let by
		case bl.rows:
			blocks = append(blocks, bl)
			continue
		case bl.n > maxFoldedLen || bl.n*3/4 > budget:
			out = append(out, Finding{Start: bl.s, End: bl.e, Type: marker.Token, Rule: ruleFolded, cut: true})
			blocks = append(blocks, bl)
			continue
		default:
			budget -= bl.n * 3 / 4
		}
		f, ok := e.foldedValue(bl, h, p, depth)
		if !ok && bl.lone {
			continue
		}
		if (!ok || looksRandom(f) && bl.heads[0] < wrapWidth) && inSpan(named, bl.s, bl.e) { // each of its lines is hidden (namedLines)
			bl.rows = true
			blocks = append(blocks, bl)
			continue
		}
		if s, ok := h.start(f); ok {
			bl.s = s
		}
		if ok && f.End > len(bl.joined) {
			bl.e = bl.below[1]
		}
		if ok {
			out = append(out, Finding{Start: bl.s, End: bl.e, Type: f.Type, Rule: f.Rule, prio: f.prio, spared: f.spared})
		}
		blocks = append(blocks, bl)
	}
	for _, m := range b64Cand.FindAllStringIndex(text, -1) {
		if dec, ok := decodeB64(text[m[0]:m[1]], base64.RawStdEncoding); ok {
			try(m[0], m[1], dec, false)
		}
	}
	for _, m := range b64URLCand.FindAllStringIndex(text, -1) {
		c := text[m[0]:m[1]]
		if !strings.ContainsAny(c, "-_") {
			continue // already tried as standard base64
		}
		if dec, ok := decodeB64(c, base64.RawURLEncoding); ok {
			try(m[0], m[1], dec, false)
		}
	}
	for _, m := range hexCand.FindAllStringIndex(text, -1) {
		if dec, err := hex.DecodeString(text[m[0]:m[1]]); err == nil {
			try(m[0], m[1], dec, false)
		}
	}
	for _, m := range pctCand.FindAllStringIndex(text, -1) {
		// Decoded leniently: a stray % stays, so broken encoding can't hide a
		// value. The legacy proxy rejected such requests instead, which locks
		// the conversation if the text stays in the history.
		c := text[m[0]:m[1]]
		if dec := lenientUnescape(c); dec != c {
			try(m[0], m[1], []byte(dec), true)
		}
	}
	for _, m := range escCand.FindAllStringIndex(text, -1) {
		if dec, ok := unescape(text[m[0]:m[1]]); ok {
			try(m[0], m[1], []byte(dec), false)
		}
	}
	return out, blocks
}

// wrapWidth is the least width that programs wrap base64 at: PEM's 64, MIME's 76, 60 of
// GNU's. A value of such lines was one, and is again when a program has read it.
const wrapWidth = 60

// foldBlock is a value folded over lines: text[s:e], n characters of base64
// or hex alphabet, joined (up to maxFoldedLen).
type foldBlock struct {
	s, e, n int
	joined  string
	heads   [2]int // where its second and third lines start in joined
	last    int    // where its last line starts in joined
	named   bool   // joined starts with an empty setting, the line above s
	setting bool   // its first line is a setting's value, after KEY=
	word    string // the word right below it, which can be its last piece
	below   [2]int // where that stands in the text
	lone    bool   // one line above a word: a value only with that as its end
	rows    bool   // a list, no value: each line is a value or a word (read)
}

// foldedBlocks returns the blocks of text: two or more lines in a row
// that hold base64 or hex alphabet only, indented or not; the first may
// follow what opens a value, the last end in what closes it. No widths,
// no lengths: a word line above one is in it, until it is judged whether it
// is of the value (blockHead). Words below it are not (EOF, a list that
// follows), unless what closes the value is behind them, the value is broken
// at a hyphen above them, or it is found with the first only (foldedValue);
// for that one line above a word is a block too. A block of nothing but words
// is one. A setting without a value (emptySetting) is in none: it ends the one
// above it, and what stands below it is judged under its name, as after KEY=
// on one line.
func foldedBlocks(text string) []foldBlock {
	var out []foldBlock
	var cur foldBlock
	var b strings.Builder
	var spans [][2]int   // the lines of cur in text
	lines, width := 0, 0 // of cur; width: its last line's
	flush := func() {
		if cur.lone = lines == 1 && cur.word != ""; lines >= 2 || cur.lone {
			cur.joined = b.String()
			out = append(out, cur)
		}
		lines, spans = 0, spans[:0]
		b.Reset()
	}
	line := func(i int) string { return text[spans[i][0]:spans[i][1]] }
	words := func() {
		value := lines
		for value > 0 && wordForm(line(value-1)) {
			value--
		}
		if value == 0 || value == 1 && cur.named { // nothing but words
			return
		}
		k, n := lines, cur.n
		for ; k > value && wordBelow(line(k-1)); k-- {
			n -= len(line(k - 1))
		}
		if k == value && k < lines && brokenRE.MatchString(line(k-1)) {
			n += len(line(k))
			k++ // correct-horse-, and battery-staple below it
		}
		if k == lines {
			return
		}
		head := 0 // the name joined starts with
		if cur.named {
			head = spans[0][1] - spans[0][0]
		}
		cur.below, cur.word = spans[k], line(k)
		l := spans[k-1]
		lines, cur.n, cur.e, cur.last = k, n, l[1], head+n-(l[1]-l[0])
		joined := b.String()[:min(b.Len(), head+n)]
		b.Reset()
		b.WriteString(joined)
	}
	for i := 0; i < len(text); {
		j := strings.IndexByte(text[i:], '\n')
		if j < 0 {
			j = len(text)
		} else {
			j += i
		}
		line := text[i:j]
		s := i + len(line) - len(strings.TrimLeft(line, " \t"))
		e := max(s, i+len(strings.TrimRight(line, " \t\r")))
		i = j + 1
		closed := false
		if m := blockClose.FindStringIndex(text[s:e]); m != nil {
			e, closed = s+m[0], true
		}
		open := ""
		if !blockAlpha(text[s:e]) {
			words()
			flush()
			m := blockOpen.FindStringIndex(text[s:e])
			if m[1] == 0 || !blockAlpha(text[s+m[1]:e]) {
				continue
			}
			open = strings.TrimRight(text[s:s+m[1]], " \t")
			s += m[1]
		}
		if open == "" && !closed && emptySetting(text[s:e], cur, lines, width) {
			words()
			flush()
			cur = foldBlock{named: true}
			b.WriteString(text[s:e])
			lines, width, spans = 1, 0, append(spans, [2]int{s, e})
			continue
		}
		if lines == 0 {
			cur = foldBlock{s: s, setting: strings.HasSuffix(open, "=")}
		} else if lines == 1 && cur.named {
			cur.s = s
		}
		if b.Len() <= maxFoldedLen {
			cur.last = b.Len()
			if lines == 1 || lines == 2 {
				cur.heads[lines-1] = b.Len()
			}
			b.WriteString(text[s:e])
		}
		cur.e, cur.n = e, cur.n+e-s
		lines, width, spans = lines+1, e-s, append(spans, [2]int{s, e})
		if closed {
			flush()
		}
	}
	words()
	flush()
	return out
}

// emptySetting reports whether line, of base64 alphabet, is a setting
// without a value (API_KEY=): it reads as a name, in one case or of words
// (CapabilityBoundingSet=), and is not the padded end of the value above
// it, lines lines of bl with width characters in the last. That can read as
// a name too (dIA=), but it is no longer than the line before it and fills
// the value to whole groups of four. A setting's value that starts after its
// KEY= doesn't go on below it, so one line of it has no such end.
func emptySetting(line string, bl foldBlock, lines, width int) bool {
	if !emptyRE.MatchString(line) {
		return false
	}
	alone := lines == 0 || lines == 1 && (bl.named || bl.setting)
	if !alone && len(line) <= width && (bl.n+len(line))%4 == 0 {
		return false
	}
	name := strings.TrimSuffix(line, "=")
	return name == strings.ToUpper(name) || name == strings.ToLower(name) || textLike(name)
}

// wordForm reports whether line can be a word or a number by its form: letters
// as words have them, or a short run without a digit among them. A line drawn
// is none of a value either (---, between two documents of YAML).
func wordForm(line string) bool {
	return len(line) < 8 && wordy(line) || wordRE.MatchString(line) || drawn(line)
}

func drawn(line string) bool { return strings.Trim(line, "-_") == "" }

// wordBelow reports whether line, the last of a block, is a word or a number
// rather than the end of its value. A random end of four characters or more
// seldom has the form of one, one of two or three as often as not. Letters
// that read as no text can be a value of their own (an app password), and so
// can a passphrase.
func wordBelow(line string) bool {
	switch {
	case !wordForm(line):
		return false
	case drawn(line):
		return true
	case len(line) < 4:
		return wordRE.MatchString(line) || strings.Trim(line, "0123456789") == ""
	}
	return len(line) < 8 || !passphrase(line) && (textLike(line) || longPartsReadAsText(line))
}

// longPartsReadAsText is textLike for a name of short parts (repl-mptcp), which
// are often no text by themselves: a run of eight letters or more has to be.
func longPartsReadAsText(line string) bool {
	for w := range strings.FieldsFuncSeq(line, func(r rune) bool { return r == '-' || r == '_' }) {
		if len(w) >= 8 && !textLike(w) {
			return false
		}
	}
	return true
}

func blockAlpha(s string) bool {
	t := strings.TrimRight(s, "=")
	for i := 0; i < len(t); i++ {
		if c := t[i]; !isAlnum(c) && c != '+' && c != '/' && c != '-' && c != '_' {
			return false
		}
	}
	return t != "" && !strings.Contains(t, "__redacted_") // a marker is no block's line
}

// wrapEnd is where a wrapped base64 run ends after one of its
// continuation lines: end in the text, n in the joined run.
type wrapEnd struct{ end, n int }

// wrappedB64 returns the base64 run that starts at text[s:e] and goes on
// over the lines below, joined, when text[s:e] ends its line and each
// line below is base64 and nothing else, indented or not: a YAML block
// or wrapped plain value, the output of base64. ends has an entry for
// each continuation line. The lines are wrapped at one width: none is
// longer than the first (than the second, when the first starts after
// its key), and a shorter one below the first, or a padded one, is the
// last. Values of their own, one per line, rarely
// read so.
func wrappedB64(text string, s, e int) (ends []wrapEnd, joined string) {
	var b strings.Builder
	b.WriteString(text[s:e])
	width, last := e-s, false
	for i := e; !last && !strings.HasSuffix(b.String(), "=") && b.Len() <= longRun; {
		// The rest of this line is blank, and the next line is base64.
		for i < len(text) && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r') {
			i++
		}
		if i >= len(text) || text[i] != '\n' {
			break
		}
		i++
		for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		j := i
		for j < len(text) && (isAlnum(text[j]) || text[j] == '+' || text[j] == '/') {
			j++
		}
		k := j
		for k < len(text) && k < j+2 && text[k] == '=' {
			k++
		}
		if rest := strings.TrimLeft(text[k:], " \t\r"); j == i || rest != "" && rest[0] != '\n' {
			break
		}
		if len(ends) == 0 && k-i > width {
			// Only a first line that starts after other text (its key)
			// is shorter than the rest.
			if strings.TrimLeft(text[strings.LastIndexByte(text[:s], '\n')+1:s], " \t") == "" {
				break
			}
			width = k - i
		}
		if k-i > width {
			break
		}
		last = k-i < width
		b.WriteString(text[i:k])
		ends = append(ends, wrapEnd{k, b.Len()})
		i = k
	}
	return ends, b.String()
}

// decodeB64 decodes a base64 candidate, checking a prefix first so large
// binary blobs (images) are rejected cheaply.
func decodeB64(c string, enc *base64.Encoding) ([]byte, bool) {
	c = strings.TrimRight(c, "=")
	if len(c)%4 == 1 {
		return nil, false
	}
	if len(c) > printCheckLen {
		head, err := enc.DecodeString(c[:printCheckLen])
		if err != nil || !printable(head) {
			return nil, false
		}
	}
	dec, err := enc.DecodeString(c)
	return dec, err == nil
}

// printable reports whether b is UTF-8 text that is at least 90% printable.
func printable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	total, ok := 0, 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			ok++
		}
	}
	return total > 0 && ok*10 >= total*9
}

// folded judges v, a base64 run joined from the lines it was folded over,
// as the value it is: what the rules find in it, the text it decodes to
// included, and under the secret-heavy profile base64 data at all
// (jsonB64), as a value on one line under its key is. The finding of the
// highest priority speaks for it, from the start of the first to the end of
// the last.
func (e *Engine) folded(v string, p Profile, depth int) (Finding, bool) {
	if len(v) < 20 {
		return Finding{}, false
	}
	// A known value is matched in the text as it stands, lines and all.
	fs := slices.DeleteFunc(noneOpen(e.scan(v, p, depth, nil)), func(f Finding) bool { return strings.HasPrefix(f.Rule, "known-value") })
	if len(fs) == 0 {
		if p == ProfileSecretHeavy && jsonB64(v) {
			return Finding{End: len(v), Type: marker.Token, Rule: "secret-heavy-folded", prio: 65}, true
		}
		return Finding{}, false
	}
	best := strongest(fs)
	for _, f := range fs {
		best.Start, best.End = min(best.Start, f.Start), max(best.End, f.End)
	}
	return best, true
}

// noneOpen leaves out of fs what is no value inside an encoded text either.
func noneOpen(fs []Finding) []Finding {
	return slices.DeleteFunc(fs, func(f Finding) bool { return f.open })
}

// strongest returns the finding of fs with the highest priority, which speaks
// for an encoded text that holds them all. That is none in a file only when
// all of them are (Finding.spared).
func strongest(fs []Finding) Finding {
	best, spared := fs[0], true
	for _, f := range fs {
		if f.prio > best.prio {
			best = f
		}
		spared = spared && f.spared
	}
	best.spared = spared
	return best
}

// foldedValue judges bl joined; Start and End are in bl.joined. Where nothing
// is found it is tried without the words at its top, h: an expression that asks
// for the edge of a word finds nothing right behind one (an IBAN, an access key
// ID). And with the word below it, which can be the last piece of a value: one
// of a fixed length is found with it only, and End is behind bl.joined.
func (e *Engine) foldedValue(bl foldBlock, h blockHead, p Profile, depth int) (Finding, bool) {
	from := []int{0}
	for _, l := range h.lines[min(1, len(h.lines)):] {
		from = append(from, l.joined)
	}
	if !bl.lone {
		if f, ok := e.folded(bl.joined, p, depth); ok {
			return f, true
		}
		if f, ok := e.foldedAligned(bl, p, depth); ok {
			return f, true
		}
		for _, n := range from[1:] {
			if f, ok := e.folded(bl.joined[n:], p, depth); ok {
				f.Start, f.End = f.Start+n, f.End+n
				return f, true
			}
		}
	}
	if bl.word == "" {
		return Finding{}, false
	}
	for _, n := range from {
		f, ok := e.folded(bl.joined[n:]+bl.word, p, depth)
		f.Start, f.End = f.Start+n, f.End+n
		// One line of a secret file that only looks random is judged by other
		// rules.
		if ok && f.End > len(bl.joined) && !(bl.lone && looksRandom(f)) {
			return f, true
		}
	}
	return Finding{}, false
}

// foldedAligned judges bl as base64 that starts after up to two word
// lines above it (a here-document's head) or a few characters off: the
// start whose head decodes to text is judged, with or without its last
// line (a word below it). Each start costs the decoding of a head only.
func (e *Engine) foldedAligned(bl foldBlock, p Profile, depth int) (Finding, bool) {
	v := bl.joined
	for _, h := range []int{0, bl.heads[0], bl.heads[1]} {
		for off := h; off < h+4 && off < bl.last; off++ {
			head, _, _ := strings.Cut(v[off:min(len(v), off+printCheckLen)], "=")
			head = head[:len(head)-len(head)%4]
			dec, err := base64.RawStdEncoding.DecodeString(head)
			if err != nil {
				dec, err = base64.RawURLEncoding.DecodeString(head)
			}
			// Its first bytes too: a word line above shifts only those.
			if err != nil || len(dec) < 8 || !printable(dec[:3]) || !printable(dec) {
				continue
			}
			for _, w := range []string{v[off:], v[off:bl.last]} {
				if w = strings.TrimRight(w, "="); len(w)%4 == 1 {
					w = w[:len(w)-1]
				}
				if f, ok := e.folded(w, p, depth); ok {
					f.Start, f.End = f.Start+off, f.End+off
					return f, true
				}
			}
		}
	}
	return Finding{}, false
}

// inLogins returns fs, found in s with its percent signs read, where they are in s, if
// all of them are passwords of URLs: of s itself, postgres://app:Zq7%2FkP2m@db, or of one
// that is escaped as a whole, ?next=https%3A%2F%2Fapp%3AZq7kP2m%40host. Such a password
// has a start and an end, and a program goes on reading the host and the path around its
// marker, and around the host's. Hidden says what is found in s as it is: the host, and
// often the password too. Any other value takes all of s: what stands beside it, a PIN,
// may be a secret that no rule knows.
func inLogins(s string, fs []Finding, hidden func(from, to int) bool) ([]Finding, bool) {
	var out []Finding
	login, host := loginSpan(s)
	for _, f := range fs {
		if from, to := escapedSpan(s, f.Start, f.End); host[0] <= from && to <= host[1] && hidden(from, to) {
			continue
		}
		g := Finding{Type: f.Type, Rule: store.Escaped + f.Rule, prio: f.prio, spared: f.spared, weak: f.weak}
		if g.Start, g.End = escapedSpan(s, f.Start, f.End); login[0] <= g.Start && g.Start < login[1] {
			g.Rule, g.End = f.Rule, min(g.End, login[1])
		} else if !slices.ContainsFunc(fs, func(l Finding) bool {
			return loginRules[l.Rule[strings.LastIndexByte(l.Rule, '/')+1:]] && l.Start <= f.Start && f.End <= l.End
		}) {
			return nil, false
		}
		out = append(out, g)
	}
	password := login[0] + strings.IndexByte(s[login[0]:login[1]], ':') + 1
	return out, len(out) > 0 || login[1] > 0 && hidden(password, login[1])
}

// loginRules find the password of a URL or of a data source name, and no more than it.
var loginRules = words("url-password mysql-dsn secret-heavy-url")

// loginSpan returns where the last URL of s has its user and its password, and where its
// host, all zero if it has no login.
func loginSpan(s string) (login, host [2]int) {
	i := strings.LastIndex(s, "://")
	if i < 0 {
		return login, host
	}
	i += len("://")
	at := s[i:]
	if n := strings.IndexAny(at, "/?#"); n >= 0 {
		at = at[:n]
	}
	if n := strings.LastIndexByte(at, '@'); n > 0 {
		login, host = [2]int{i, i + n}, [2]int{i + n + 1, i + len(at)}
	}
	return login, host
}

// escapedSpan returns the part of s that [from:to] of lenientUnescape(s) stands for.
func escapedSpan(s string, from, to int) (start, end int) {
	for i, n := 0, 0; ; n++ {
		if n == from {
			start = i
		}
		if n == to || i >= len(s) {
			return start, i
		}
		if i++; s[i-1] == '%' && i+1 < len(s) && hexAt(s, i, 2) {
			i += 2
		}
	}
}

// lenientUnescape decodes valid %XX escapes and keeps everything else.
func lenientUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// unescape decodes a run of \uXXXX and \xXX escapes.
func unescape(s string) (string, bool) {
	var b strings.Builder
	var pending rune // high surrogate waiting for its pair
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			return "", false
		}
		var n int
		switch s[i+1] {
		case 'u':
			n = 4
		case 'x':
			n = 2
		default:
			return "", false
		}
		if i+2+n > len(s) {
			return "", false
		}
		v, err := strconv.ParseUint(s[i+2:i+2+n], 16, 32)
		if err != nil {
			return "", false
		}
		r := rune(v)
		switch {
		case r >= 0xd800 && r < 0xdc00:
			pending = r
		case r >= 0xdc00 && r < 0xe000 && pending != 0:
			b.WriteRune(0x10000 + (pending-0xd800)<<10 + (r - 0xdc00))
			pending = 0
		default:
			b.WriteRune(r)
		}
		i += 2 + n
	}
	return b.String(), true
}
