package detect

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/marker"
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
	for i, en := range entries {
		v := en.Value
		if len(v) < minKnownLen && !(en.Type == marker.Declared && len(v) >= 2) {
			continue // declared entries are matched however short (D-64)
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
		if len(v) >= partialMin && secretType(en.Type) {
			lo, hi := unarmored(v)
			for off := lo; off+partialChunk <= hi; off += partialStep {
				piece := v[off : off+partialChunk]
				if strings.Index(v, piece) != strings.LastIndex(v, piece) {
					continue // its place in v is ambiguous, so a match can't be extended
				}
				add(piece, knownPat{entry: i, kind: kindPartial, off: off})
			}
		}
	}
	k.ac = newAutomaton(strs)
	return k
}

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
	next []map[byte]int32
	fail []int32
	out  [][]int32
}

func newAutomaton(pats []string) *automaton {
	a := &automaton{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int32{nil}}
	for i, p := range pats {
		cur := int32(0)
		for j := 0; j < len(p); j++ {
			nx, ok := a.next[cur][p[j]]
			if !ok {
				nx = int32(len(a.next))
				a.next = append(a.next, map[byte]int32{})
				a.fail = append(a.fail, 0)
				a.out = append(a.out, nil)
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
		c := text[i]
		for {
			if nx, ok := a.next[state][c]; ok {
				state = nx
				break
			}
			if state == 0 {
				break
			}
			state = a.fail[state]
		}
		for _, p := range a.out[state] {
			fn(int(p), i+1)
		}
	}
}
