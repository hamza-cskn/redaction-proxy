package detect

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Known-value matching (D-79): every value in the store is matched exactly,
// together with its encoded forms and fixed-length pieces.

type knownKind uint8

const (
	kindRaw     knownKind = iota
	kindEncoded           // JSON-escaped, URL-encoded, hex, standalone base64
	kindB64               // base64 of the value inside a larger base64 blob
	kindPartial           // a fixed-length piece of a long value
)

const (
	minKnownLen  = 6  // shorter values would match everywhere
	minB64Embed  = 12 // shortest base64 piece worth matching
	partialMin   = 24 // values at least this long are also matched in part
	partialChunk = 16
	partialStep  = 8
	// A piece must hold partialStep bytes outside any run v repeats: its
	// first and last partialEdge bytes occur once in v.
	partialEdge = partialChunk - partialStep + 1
)

type knownPat struct {
	entry int
	kind  knownKind
	off   int // kindPartial: where the piece starts in the value
	n     int // pattern length
}

type knownSet struct {
	version uint64
	entries []store.Entry
	pats    []knownPat
	ac      *automaton
}

// knownValues returns the matcher for the store's current contents,
// rebuilding it when the store version changed.
func (e *Engine) knownValues() *knownSet {
	v := e.store.Version()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.known == nil || e.known.version != v {
		e.known = buildKnown(e.store.Entries(), v)
	}
	return e.known
}

func buildKnown(entries []store.Entry, version uint64) *knownSet {
	// The store's order is a map's. A piece two values share goes to the
	// first: longer values first, then by value, so the matcher is the same
	// on every build.
	sort.Slice(entries, func(i, j int) bool {
		if len(entries[i].Value) != len(entries[j].Value) {
			return len(entries[i].Value) > len(entries[j].Value)
		}
		return entries[i].Value < entries[j].Value
	})
	k := &knownSet{version: version, entries: entries}
	seen := map[string]bool{}
	var strs []string
	add := func(s string, p knownPat) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		p.n = len(s)
		k.pats = append(k.pats, p)
		strs = append(strs, s)
	}
	wrappers := wrapperDocs(entries)
	for i, en := range entries {
		v := en.Value
		if !matched(en) {
			continue
		}
		add(v, knownPat{entry: i, kind: kindRaw})
		for _, f := range encodedForms(v) {
			add(f, knownPat{entry: i, kind: kindEncoded})
		}
		for off := 0; off < 3; off++ {
			if s := b64Embedded(v, off); len(s) >= minB64Embed {
				add(s, knownPat{entry: i, kind: kindB64})
				add(strings.NewReplacer("+", "-", "/", "_").Replace(s), knownPat{entry: i, kind: kindB64})
			}
		}
		if len(v) >= partialMin && secretType(en.Type) && !wrappers[i] {
			lo, hi := unarmored(v)
			if en.Type == marker.JWT {
				// The header and payload are base64 of JSON that other
				// JSON shares; the signature alone is this token's.
				lo = max(lo, strings.LastIndexByte(v, '.')+1)
			}
			for off := lo; off+partialChunk <= hi; off += partialStep {
				piece := v[off : off+partialChunk]
				if repeated(v, piece) {
					continue // its place in v is ambiguous, so a match can't be extended
				}
				if b64OfText(piece) {
					continue // any base64 of the same words holds it
				}
				// Mostly a run v repeats (a prefix on every line of a
				// key printed by grep -n): it would match that run in
				// other text, after any character it happens to follow.
				// What this costs: pieces across a line break of an
				// indented or prefixed key are skipped. Every 40-byte
				// window of a key line still holds a piece, so it
				// matches; a fragment around a line break can go
				// unmatched up to about 46 bytes (measured on RSA PEM,
				// plain, indented and grep-prefixed).
				if repeated(v, piece[:partialEdge]) || repeated(v, piece[partialChunk-partialEdge:]) {
					continue
				}
				add(piece, knownPat{entry: i, kind: kindPartial, off: off})
			}
		}
	}
	k.ac = newAutomaton(strs)
	return k
}

// matched reports whether en is matched wherever it occurs.
func matched(en store.Entry) bool {
	if en.Unmatched {
		return false // hidden where it was found, an ordinary word elsewhere
	}
	if store.NonSecret(en.Value) && en.Type != marker.Declared && !en.Declared {
		return false // every machine's: a store from before may hold one
	}
	// Declared entries are matched however short (D-64); other short
	// values would match everywhere.
	return len(en.Value) >= minKnownLen || (en.Type == marker.Declared || en.Declared) && len(en.Value) >= 2
}

// wrapperDocs returns the entries that are a JSON document holding
// another known value (a pull secret's config, known with its password):
// what is secret in it is matched on its own, and the rest, its keys and
// its registry's name, is in every document of its kind. Such an entry is
// matched whole, not in pieces.
func wrapperDocs(entries []store.Entry) map[int]bool {
	var docs []int
	for i, en := range entries {
		if v := en.Value; len(v) >= partialMin && (v[0] == '{' || v[0] == '[') && matched(en) && json.Valid([]byte(v)) {
			docs = append(docs, i)
		}
	}
	if len(docs) == 0 {
		return nil
	}
	var strs []string
	var owner []int
	for i, en := range entries {
		if !matched(en) {
			continue
		}
		strs, owner = append(strs, en.Value), append(owner, i)
		if esc := jsonEscape(en.Value, false); esc != en.Value {
			strs, owner = append(strs, esc), append(owner, i)
		}
	}
	ac := newAutomaton(strs)
	out := map[int]bool{}
	for _, d := range docs {
		ac.match(entries[d].Value, func(pi, _ int) {
			if owner[pi] != d {
				out[d] = true
			}
		})
	}
	return out
}

// b64OfText reports whether piece is base64, at any of its four
// alignments, of plain ASCII text with punctuation or a space in it: a
// piece of encoded JSON, of a URL, of "user:password". A piece of a random
// value almost never is.
func b64OfText(piece string) bool {
	for off := 0; off < 4; off++ {
		s := piece[off:]
		dec, err := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(s[:len(s)/4*4]))
		if err != nil {
			return false // not base64 at all
		}
		text, punct := len(dec) > 0, false
		for _, c := range dec {
			if c < 0x20 || c > 0x7e {
				text = false
				break
			}
			punct = punct || !isAlnum(c) && strings.IndexByte("+/=-_", c) < 0
		}
		if text && punct {
			return true
		}
	}
	return false
}

// repeated reports whether s occurs more than once in v.
func repeated(v, s string) bool { return strings.Index(v, s) != strings.LastIndex(v, s) }

// unarmored returns the part of v that is secret material: a PEM block's
// BEGIN and END lines are the same in every key, so pieces of them say
// nothing about this value.
func unarmored(v string) (lo, hi int) {
	lo, hi = 0, len(v)
	if strings.HasPrefix(v, "-----BEGIN ") {
		if i := strings.Index(v[len("-----BEGIN "):], "-----"); i >= 0 {
			lo = len("-----BEGIN ") + i + len("-----")
		}
	}
	if i := strings.LastIndex(v, "-----END "); i >= lo {
		hi = i
	}
	return lo, hi
}

func (k *knownSet) find(text string) []Finding {
	if len(k.pats) == 0 {
		return nil
	}
	var out []Finding
	k.ac.match(text, func(pi, end int) {
		p := k.pats[pi]
		en := &k.entries[p.entry]
		f := Finding{Start: end - p.n, End: end, Type: en.Type, Rule: "known-value", prio: 95}
		switch p.kind {
		case kindEncoded:
			f.Rule = "known-value-encoded"
		case kindB64:
			// The whole blob contains the value, so the whole blob is redacted.
			f.Start, f.End = expandB64(text, f.Start, f.End)
			f.Rule = "known-value-base64"
		case kindPartial:
			f.Start, f.End = extendPartial(text, f.Start, f.End, en.Value, p.off)
			// A piece is weaker evidence than a rule that names the type.
			f.Rule, f.prio = "known-value-partial", 55
		}
		out = append(out, f)
	})
	return out
}

func secretType(t marker.Type) bool {
	return !t.Personal() && t != marker.IP && t != marker.Hostname
}

// encodedForms returns the forms a value commonly takes in other text.
func encodedForms(v string) []string {
	var out []string
	add := func(s string) {
		if s != "" && s != v {
			out = append(out, s)
		}
	}
	add(jsonEscape(v, false))
	add(jsonEscape(v, true))
	add(url.QueryEscape(v))
	add(url.PathEscape(v))
	h := hex.EncodeToString([]byte(v))
	add(h)
	add(strings.ToUpper(h))
	add(base64.StdEncoding.EncodeToString([]byte(v)))
	add(base64.URLEncoding.EncodeToString([]byte(v)))
	return out
}

// jsonEscape returns v as it appears inside a JSON string. With ascii set,
// non-ASCII and HTML-sensitive characters are \u-escaped, as Python's
// json.dumps and Go's json.Marshal do.
func jsonEscape(v string, ascii bool) string {
	var b strings.Builder
	for _, r := range v {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case ascii && (r > 0x7e || r == '<' || r == '>' || r == '&'):
			if r > 0xffff {
				r1, r2 := utf16Pair(r)
				fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func utf16Pair(r rune) (rune, rune) {
	r -= 0x10000
	return 0xd800 + (r>>10)&0x3ff, 0xdc00 + r&0x3ff
}

// b64Embedded returns the characters of the standard base64 encoding of v
// that don't depend on neighbouring bytes, when v starts at byte offset off
// (0, 1 or 2) of a 3-byte group inside a larger blob.
func b64Embedded(v string, off int) string {
	buf := append(make([]byte, off), v...)
	enc := base64.RawStdEncoding.EncodeToString(buf)
	n := len(buf)
	start := [3]int{0, 2, 3}[off]
	end := 4*(n/3) + [3]int{0, 1, 2}[n%3]
	if end > len(enc) {
		end = len(enc)
	}
	if start >= end {
		return ""
	}
	return enc[start:end]
}

func isB64Char(c byte) bool { return isAlnum(c) || c == '+' || c == '/' || c == '-' || c == '_' }

func expandB64(text string, s, e int) (int, int) {
	for s > 0 && isB64Char(text[s-1]) {
		s--
	}
	for e < len(text) && isB64Char(text[e]) {
		e++
	}
	for i := 0; i < 2 && e < len(text) && text[e] == '='; i++ {
		e++
	}
	return s, e
}

// extendPartial grows a matched piece of v to the longest stretch of text
// that agrees with v around it.
func extendPartial(text string, s, e int, v string, off int) (int, int) {
	vi := off
	for s > 0 && vi > 0 && text[s-1] == v[vi-1] {
		s--
		vi--
	}
	vj := vi + (e - s) // text[s:e] now equals v[vi:vj]
	for e < len(text) && vj < len(v) && text[e] == v[vj] {
		e++
		vj++
	}
	// Don't end in the middle of a UTF-8 sequence.
	for e < len(text) && !utf8.RuneStart(text[e]) {
		e++
	}
	for s > 0 && !utf8.RuneStart(text[s]) {
		s--
	}
	return s, e
}

// automaton is an Aho-Corasick matcher over bytes.
type automaton struct {
	next  []map[byte]int32
	fail  []int32
	out   [][]int32
	depth []int32 // length of the pattern prefix a state stands for
}

func newAutomaton(pats []string) *automaton {
	a := &automaton{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int32{nil}, depth: []int32{0}}
	for i, p := range pats {
		cur := int32(0)
		for j := 0; j < len(p); j++ {
			nx, ok := a.next[cur][p[j]]
			if !ok {
				nx = int32(len(a.next))
				a.next = append(a.next, map[byte]int32{})
				a.fail = append(a.fail, 0)
				a.out = append(a.out, nil)
				a.depth = append(a.depth, a.depth[cur]+1)
				a.next[cur][p[j]] = nx
			}
			cur = nx
		}
		a.out[cur] = append(a.out[cur], int32(i))
	}
	queue := make([]int32, 0, len(a.next))
	for _, v := range a.next[0] {
		queue = append(queue, v)
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for c, v := range a.next[u] {
			f := a.fail[u]
			for f != 0 {
				if _, ok := a.next[f][c]; ok {
					break
				}
				f = a.fail[f]
			}
			if w, ok := a.next[f][c]; ok && w != v {
				a.fail[v] = w
			}
			a.out[v] = append(a.out[v], a.out[a.fail[v]]...)
			queue = append(queue, v)
		}
	}
	return a
}

func (a *automaton) match(text string, fn func(pat, end int)) {
	state := int32(0)
	for i := 0; i < len(text); i++ {
		state = a.step(state, text[i])
		for _, p := range a.out[state] {
			fn(int(p), i+1)
		}
	}
}

func (a *automaton) step(state int32, c byte) int32 {
	for {
		if nx, ok := a.next[state][c]; ok {
			return nx
		}
		if state == 0 {
			return 0
		}
		state = a.fail[state]
	}
}

// KnownHit is a known value found in a request or a byte stream. It never
// holds the value.
type KnownHit struct {
	Start, End int // in the scanned text; unset for streams
	ID         string
	Type       marker.Type
}

// KnownHits returns every known value in text, in any of its forms (D-79):
// the gateway blocks requests that carry one (§3.3).
func (e *Engine) KnownHits(text string) []KnownHit {
	k := e.knownValues()
	if len(k.pats) == 0 {
		return nil
	}
	var out []KnownHit
	k.ac.match(text, func(pi, end int) {
		p := k.pats[pi]
		en := &k.entries[p.entry]
		out = append(out, KnownHit{Start: end - p.n, End: end, ID: en.ID, Type: en.Type})
	})
	// A value matches whole and in pieces: one hit per occurrence.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].End > out[j].End
	})
	merged := out[:0]
	for _, h := range out {
		if n := len(merged); n > 0 && merged[n-1].ID == h.ID && h.Start < merged[n-1].End {
			merged[n-1].End = max(merged[n-1].End, h.End)
			continue
		}
		merged = append(merged, h)
	}
	return merged
}

// MaskKnown replaces every known value in text, in any of its forms, with
// its marker, and returns what it replaced. Markers already in text are
// left alone: a marker never counts as the value it stands for.
func (e *Engine) MaskKnown(text string) (string, []KnownHit) {
	if text == "" {
		return text, nil
	}
	masked := []byte(text)
	ms := standin.FindAll(e.store, text)
	for _, m := range ms {
		for i := m.Start; i < m.End; i++ {
			masked[i] = 0
		}
	}
	hits := e.KnownHits(string(masked))
	if len(hits) == 0 {
		return text, nil
	}
	var b strings.Builder
	var done []KnownHit
	last := 0
	for _, h := range hits {
		if h.Start < last {
			continue // overlaps the one replaced before
		}
		b.WriteString(text[last:h.Start])
		b.WriteString(marker.Format(h.Type, h.ID))
		last = h.End
		done = append(done, h)
	}
	b.WriteString(text[last:])
	return b.String(), done
}

// KnownScanner finds known values in a byte stream, such as a binary
// response, without buffering it. It is not safe for concurrent use.
type KnownScanner struct {
	k     *knownSet
	state int32
	n     int64
}

// NewKnownScanner returns a scanner over the values known now.
func (e *Engine) NewKnownScanner() *KnownScanner { return &KnownScanner{k: e.knownValues()} }

// Write scans p and returns the first known value that ends in it.
func (s *KnownScanner) Write(p []byte) *KnownHit {
	if len(s.k.pats) == 0 {
		s.n += int64(len(p))
		return nil
	}
	for _, c := range p {
		s.state = s.k.ac.step(s.state, c)
		s.n++
		if out := s.k.ac.out[s.state]; len(out) > 0 {
			en := &s.k.entries[s.k.pats[out[0]].entry]
			return &KnownHit{ID: en.ID, Type: en.Type}
		}
	}
	return nil
}

// Safe returns how many of the bytes scanned so far can be passed on: all
// but those that could still be the start of a known value.
func (s *KnownScanner) Safe() int64 {
	if len(s.k.pats) == 0 {
		return s.n
	}
	return s.n - int64(s.k.ac.depth[s.state])
}
