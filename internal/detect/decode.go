package detect

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Encoded runs are decoded up to maxDecodeDepth levels and scanned (D-79). With a
// sensitive value in it, the whole run is redacted.

const (
	maxDecodeDepth  = 2
	maxDecodedBytes = 1 << 20 // per scan, to bound the work on many small runs
	// longRun is the length from which a run is judged whatever the budget says.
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
	// signedRE is a signed address in Azure's store: only its signature is a secret.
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
		// A marker in it is no finding, as in text (clipExempt).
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
		has := slices.ContainsFunc(fs, func(f Finding) bool { return f.of != nil || f.has })
		out = append(out, Finding{Start: s, End: end, Type: best.Type, Rule: "decoded/" + best.Rule, prio: best.prio, spared: best.spared, has: has})
	}
	// A block folded over lines is one value: one marker, or one cut past the budget.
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
	for _, enc := range encodings {
		for _, m := range enc.runs(text) {
			if dec, ok := enc.decode(text[m[0]:m[1]]); ok {
				try(m[0], m[1], dec, enc.escaped)
			}
		}
	}
	return out, blocks
}

// encodings are those a run of text can be in.
var encodings = []struct {
	runs    func(text string) [][]int
	decode  func(run string) ([]byte, bool)
	escaped bool // with percent signs
}{
	{runs: b64Cand.all, decode: func(c string) ([]byte, bool) { return decodeB64(c, base64.RawStdEncoding) }},
	{runs: b64URLCand.all, decode: func(c string) ([]byte, bool) {
		if !strings.ContainsAny(c, "-_") {
			return nil, false // already tried as standard base64
		}
		return decodeB64(c, base64.RawURLEncoding)
	}},
	{runs: hexCand.all, decode: func(c string) ([]byte, bool) { dec, err := hex.DecodeString(c); return dec, err == nil }},
	// Leniently: a stray % stays, so broken encoding can't hide a value.
	{runs: pctCand.all, escaped: true, decode: func(c string) ([]byte, bool) { dec := lenientUnescape(c); return []byte(dec), dec != c }},
	{runs: escCand.all, decode: func(c string) ([]byte, bool) { dec, ok := unescape(c); return []byte(dec), ok }},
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

// foldedBlocks returns the blocks of text: two or more lines in a row of base64 or hex
// alphabet only, whatever their width. The first may follow what opens a value, the last
// end in what closes it. A word above is in the block (blockHead judges it), words below
// only if the value is closed behind them, is broken at a hyphen above them, or is found
// with the first alone (foldedValue). Nothing but words is no block, and an empty setting
// ends the block above it and names the one below.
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

// emptySetting reports whether line, of base64 alphabet, is a setting without a value
// (API_KEY=): it reads as a name, and is not the padded end of the value above it, which
// is no longer than the line before and fills the value to whole groups of four.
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

// wordForm reports whether line can be a word or a number by its form, or is one drawn (---).
func wordForm(line string) bool {
	return len(line) < 8 && wordy(line) || wordRE.MatchString(line) || drawn(line)
}

func drawn(line string) bool { return strings.Trim(line, "-_") == "" }

// wordBelow reports whether line, the last of a block, is a word or a number rather than
// the end of its value. Letters that read as no text can be a value (an app password), and
// so can a passphrase.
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

// longPartsReadAsText is textLike for a name of short parts (repl-mptcp): only a run of
// eight letters or more has to be text.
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

// wrappedB64 returns the base64 run that starts at text[s:e] and goes on over the lines
// below, joined, with an entry in ends for each of them. The lines are wrapped at one
// width: none is longer than the first (than the second, if the first starts behind its
// key), and a shorter or a padded one is the last.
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
			if strings.TrimLeft(text[startOfLine(text, s):s], " \t") == "" {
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

// decodeB64 decodes c, a prefix first: a large binary (an image) is rejected cheaply.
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

// folded judges v, a base64 run joined from its lines, by what the rules find in it and in
// what it decodes to, and in the secret-heavy profile as base64 at all (jsonB64). The
// strongest finding speaks for it, from the start of the first to the end of the last.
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

// strongest returns the finding of fs with the highest priority. It is spared only if all
// of them are (Finding.spared).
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

// foldedValue judges bl joined; Start and End are in bl.joined. Then without the words at
// its top, h, since \b finds nothing right behind one, and with the word below it, which can
// be the last piece of a value: then End is behind bl.joined.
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

// foldedAligned judges bl as base64 that starts after up to two word lines or a few
// characters off: where the head decodes to text, with or without its last line.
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

// inLogins returns fs, found in s with its percent signs read, where they are in s, if all
// of them are passwords of URLs, escaped alone or with the whole URL: a program goes on
// reading the host and the path around the marker. hidden says what is found in s as it is.
// Any other value takes all of s: what stands beside it may be a secret that no rule knows.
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

// loginSpan returns where the last URL of s has its login and its host, zero without a login.
func loginSpan(s string) (login, host [2]int) {
	i := strings.LastIndex(s, "://")
	if i < 0 {
		return login, host
	}
	i += len("://")
	if n, end := hostPart(s[i:]); n > 0 {
		login, host = [2]int{i, i + n}, [2]int{i + n + 1, i + end}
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
			b.WriteRune(utf16.DecodeRune(pending, r))
			pending = 0
		default:
			b.WriteRune(r)
		}
		i += 2 + n
	}
	return b.String(), true
}
