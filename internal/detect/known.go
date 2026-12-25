package detect

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode"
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
	minTokenLen  = 4  // from here up to minKnownLen a value is matched as a whole token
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
	// token: the pattern is matched as a whole token only (whole): the
	// value is, and the pattern is the value or as short as one.
	token bool
}

// knownSet matches the values of the store at a version. A build costs what
// all of them are long together, and a workspace's first projection learns
// thousands, a few in each file: so the values learned since the last build
// of all have a small matcher of their own, more. It finds what one matcher
// of all values finds, in the same order (first).
type knownSet struct {
	version uint64
	entries []store.Entry
	pats    []knownPat
	ac      *automaton
	docs    []store.Entry // the JSON documents among entries matched in pieces
	more    *knownSet     // the values learned after version built; nil: none
	built   uint64
	spent   int     // states of every more since built
	large   *larges // the values that are no entries (large.go); nil: none

	paranoid bool // built for that mode (buildKnownFor)
}

// ForAnswers returns the engine for what host answers. It is e, and matches
// the values too that host got in place of their markers (store.SendTo).
func (e *Engine) ForAnswers(host string) *Engine {
	return &Engine{store: e.store, sums: e.sums, rules: e.rules, paranoid: e.paranoid, also: e.also, own: e.own, base: e, host: host}
}

// MatchingAll returns the engine for a text of which nobody can say where it is
// from. It is e, and matches every value as a word that the store has, those
// too that are hidden only where a rule finds them.
func (e *Engine) MatchingAll() *Engine {
	return &Engine{store: e.store, sums: e.sums, rules: e.rules, paranoid: e.paranoid, also: e.also, own: e.own, base: e, all: true}
}

// Sparing returns the engine for a text in which spans says what is no value, nor a part of
// one, whatever stands around it and whether it is known. It is e in all else.
func (e *Engine) Sparing(spans func(text string) [][2]int) *Engine {
	return &Engine{store: e.store, sums: e.sums, rules: e.rules, paranoid: e.paranoid, also: e.also, own: e.own, base: e, spare: spans}
}

// answered is knownValues of the engine for what e.host answers, or of the one
// that matches all.
func (e *Engine) answered() *knownSet {
	k, sent := e.base.knownValues(), e.store.SentTo(e.host)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.all && (e.known == nil || e.known.version != k.version) {
		for _, en := range e.store.Entries() {
			if !matched(en) && !TooShort(en.Value) {
				sent = append(sent, store.Sent{ID: en.ID, How: store.AsWord})
			}
		}
	} else if e.all {
		return e.known
	}
	if e.known != nil && e.known.version == k.version && slices.Equal(e.sent, sent) {
		return e.known
	}
	n, more := *k, []store.Entry(nil)
	for _, s := range sent {
		if en, ok := e.store.Lookup(s.ID); ok {
			en.Everywhere = max(en.Everywhere, s.How)
			more = append(more, en)
		}
	}
	if k.more != nil {
		for _, en := range k.more.entries {
			if !slices.ContainsFunc(sent, func(s store.Sent) bool { return s.ID == en.ID }) {
				more = append(more, en)
			}
		}
	}
	if len(more) > 0 {
		n.more = buildKnownFor(more, k.version, e.paranoid)
	}
	e.known, e.sent = &n, sent
	return e.known
}

// knownValues returns the matcher for the store's current contents,
// bringing it up to date when the store version changed.
func (e *Engine) knownValues() *knownSet {
	if e.blind {
		return noValues
	}
	if e.spare != nil {
		return e.base.knownValues()
	} else if e.base != nil {
		return e.answered()
	}
	v := e.store.Version()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.known == nil || e.known.version != v {
		var l *larges
		n, from := 0, uint64(0)
		if e.known != nil && e.known.large != nil {
			l, n, from = e.known.large, len(e.known.large.vals), e.known.version
		}
		k := e.known.grow(e.store)
		if k == nil {
			k = buildKnownFor(e.store.Entries(), v, e.paranoid)
			k.built = v
		}
		vals, ok := e.store.Larges(n, from)
		if !ok {
			l = nil // one is no secret any more
		}
		k.large = l.with(e.sums, vals)
		e.known = k
	}
	return e.known
}

// grow returns k with the values st learned since k was built in a matcher
// of their own. It returns nil when all have to be built anew: a value was
// taken out, one is a JSON document or in one, whose pieces depend on the
// others (wrapperDocs), the small builds have cost as much as that, or
// most values are new (a response with a thousand) and it costs little more.
func (k *knownSet) grow(st *store.Store) *knownSet {
	if k == nil || k.spent > len(k.ac.by) {
		return nil
	}
	learned, v, ok := st.Since(k.built)
	if !ok || len(learned) >= len(k.entries) || len(jsonDocs(learned)) > 0 || len(wrapperDocs(append(slices.Clone(k.docs), learned...))) > 0 {
		return nil
	}
	n := *k
	n.version, n.more = v, buildKnownFor(learned, v, k.paranoid)
	n.spent += len(n.more.ac.by)
	return &n
}

// before is the order buildKnown takes the entries in: a pattern two values
// share is the first one's.
func before(a, b *store.Entry) bool {
	if len(a.Value) != len(b.Value) {
		return len(a.Value) > len(b.Value)
	}
	return a.Value < b.Value
}

// step takes the states of k's matcher and more's from at over c, and
// returns the patterns that end there, the longest first (first).
func (k *knownSet) step(at *[2]int32, c byte) (a, b []int32) {
	at[0] = k.ac.step(at[0], c)
	a = k.ac.out[at[0]]
	if k.more != nil {
		at[1] = k.more.ac.step(at[1], c)
		b = k.more.ac.out[at[1]]
	}
	return a, b
}

// first takes the first pattern off a and b, what step returned: the
// longest. One of the same length in both is the same pattern, and is
// the entry's that is before the other, as if one matcher held both.
func (k *knownSet) first(a, b []int32) (en *store.Entry, p knownPat, _, _ []int32) {
	if len(a) > 0 {
		p = k.pats[a[0]]
		en = &k.entries[p.entry]
	}
	if len(b) > 0 {
		q := k.more.pats[b[0]]
		if em := &k.more.entries[q.entry]; len(a) == 0 || q.n > p.n {
			return em, q, a, b[1:]
		} else if q.n == p.n {
			if !before(en, em) {
				en, p = em, q
			}
			b = b[1:]
		}
	}
	return en, p, a[1:], b
}

func (k *knownSet) empty() bool { return len(k.pats) == 0 && k.more == nil }

func buildKnown(entries []store.Entry, version uint64) *knownSet {
	return buildKnownFor(entries, version, false)
}

// buildKnownFor is buildKnown for a mode. In paranoid mode every piece of a certificate
// is one of it, those that others have as well too.
func buildKnownFor(entries []store.Entry, version uint64, paranoid bool) *knownSet {
	// The store's order is a map's. A piece two values share goes to the
	// first: longer values first, then by value, so the matcher is the same
	// on every build.
	sort.Slice(entries, func(i, j int) bool { return before(&entries[i], &entries[j]) })
	k := &knownSet{version: version, entries: entries, paranoid: paranoid}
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
	for _, d := range jsonDocs(entries) {
		if !wrappers[d] {
			k.docs = append(k.docs, entries[d])
		}
	}
	for i, en := range entries {
		v := en.Value
		how := howMatched(en)
		if how == matchNowhere {
			continue
		}
		// A form of the value that is itself as short as the value (an
		// escaped quote in it) is as common as the value: a token too.
		// Hex and base64 of four bytes are eight characters, matched as
		// they are.
		token := func(s string) bool { return how == matchToken && len(s) < minKnownLen }
		add(v, knownPat{entry: i, kind: kindRaw, token: how == matchToken})
		for _, f := range encodedForms(v) {
			add(f, knownPat{entry: i, kind: kindEncoded, token: token(f)})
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
			var own []bool
			if armored(en.Type) && !paranoid {
				if own = ownOf(v); own == nil {
					own = ownOfCut(v)
				}
			}
			if paranoid && armored(en.Type) { // each line of it, whatever it says
				for _, l := range strings.FieldsFunc(v[lo:hi], func(r rune) bool { return !isAlnum(byte(r)) && r != '+' && r != '/' && r != '=' }) {
					if len(l) >= keyLineLen {
						add(l, knownPat{entry: i, kind: kindEncoded})
					}
				}
			}
			for off := lo; off+partialChunk <= hi; off += partialStep {
				piece := v[off : off+partialChunk]
				if own != nil && !mostly(own[off:off+partialChunk]) {
					continue // every other certificate can have it
				}
				if own == nil && !paranoid && armored(en.Type) && (algorithmName(piece[:partialEdge]) || algorithmName(piece[partialChunk-partialEdge:])) {
					continue // so can it if v is one line of one, which can't be read
				}
				if repeated(v, piece) {
					continue // its place in v is ambiguous, so a match can't be extended
				}
				if b64OfText(piece) {
					continue // any base64 of the same words holds it
				}
				// A key's lines come with text around them: a PGP comment,
				// an indent, the code that joins them. Another secret has
				// text in it: the host of an address, a word of a sentence.
				// A piece of that would match the same words in every other
				// file.
				if armored(en.Type) && textLike(piece) || ordinary(v, off) {
					continue
				}
				// Nor is what every program has that makes such secrets a
				// piece of this one: the alphabet an example's key counts
				// through, the head of an address that AWS signed.
				if counts(piece) || strings.Contains(signedHead, piece) {
					continue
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

// signedHead begins what AWS adds to an address it signs. The address is hidden
// as a whole, with the signature in it.
const signedHead = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="

// How a registered value is matched outside the place it was found in.
type matching uint8

const (
	matchNowhere  matching = iota
	matchToken             // where it stands as a whole token (whole)
	matchAnywhere          // wherever its bytes occur
)

// howMatched is the one rule on where a value of the store is matched. It
// goes by the value as it is now, not by how it was registered, so a store
// from before is read by today's rule.
//
// The user's rule: a value of four or more characters is matched
// everywhere, except the words of the list (words.go) and what was
// registered Unmatched (a plain word, plainWord). Two things are
// added to it, because without them four characters turn other text into
// markers:
//   - A value of four or five characters is matched as a whole token only.
//     As plain bytes it is in hashes, base64 and minified code: of 300
//     random four-character values of digits, 13 were in 64 KiB of go.sum
//     lines and 12 in this repository's Go files; as tokens, none and 3.
//   - A number of four or five digits is not matched at all: it is a port,
//     a year, a size. 199 of the 10000 four-digit numbers stand as a token
//     somewhere in this repository's Go files.
//   - Nor is a piece of the alphabet (0123456789) but as a whole token.
//
// What the user declared is matched wherever its bytes occur, however
// short and whatever word it is (D-64). A value that the sandbox put where no
// rule finds it (Everywhere) is matched as a token, or it would be in all
// words that hold it: a test's password is "test", and so begins testify.
// Only one that it put between two letters is matched by its bytes.
func howMatched(en store.Entry) matching {
	v := en.Value
	switch {
	case en.Stale: // other rules found it, and these haven't yet
		return matchNowhere
	case en.Everywhere == store.AsBytes:
		return matchAnywhere
	case en.Everywhere == store.AsWord:
		return matchToken
	case en.Unmatched: // hidden where it was found, an ordinary word elsewhere
		return matchNowhere
	case store.NonSecret(v): // every machine's: a store from before may hold one
		return matchNowhere
	case en.ByUser():
		if len(v) >= 2 {
			return matchAnywhere
		}
	case CommonWord(v): // discover declares none, but one of before may have
	case en.Type == marker.Declared || en.Declared:
		if len(v) >= 2 {
			return matchAnywhere
		}
	case !TokenOnly(v):
		return matchAnywhere
	case len(v) >= minTokenLen && (len(v) >= minKnownLen || digitsOnly(v) != v):
		return matchToken
	}
	return matchNowhere
}

// matched reports whether en is matched anywhere but where it was found.
func matched(en store.Entry) bool { return howMatched(en) != matchNowhere }

// Matched reports whether en, an entry of the store, is a known value:
// one that is matched outside the place it was found in.
func Matched(en store.Entry) bool { return matched(en) }

// Anywhere reports whether en is matched wherever its bytes occur.
func Anywhere(en store.Entry) bool { return howMatched(en) == matchAnywhere }

// MatchedAt reports whether en is matched where it is text[s:e], in a file's
// name.
func MatchedAt(en store.Entry, text string, s, e int) bool {
	how := howMatched(en)
	return how != matchNowhere && (how != matchToken || whole(text, s, e))
}

// TooShort reports whether v is matched nowhere but where a rule finds it,
// whatever becomes of it: as a word "on" is in half of a project's files.
func TooShort(v string) bool { return len(v) < minTokenLen }

// TokenOnly reports whether a value that is not declared would be matched
// as a whole token only, or not at all: it is too short to be matched
// wherever its bytes occur, or a piece of the alphabet, which is in every
// alphabet (…XYZ0123456789).
func TokenOnly(v string) bool { return len(v) < minKnownLen || oneByOne(v) }

// oneByOne reports whether v is letters or digits, each the next of the one before.
func oneByOne(v string) bool {
	for i := range len(v) {
		if !isAlnum(v[i]) || i > 0 && v[i] != v[i-1]+1 {
			return false
		}
	}
	return true
}

// isWordByte reports whether c continues a token: an ASCII letter, a digit
// or an underscore. A byte of a character outside ASCII does not: the
// value in “quotes” or before a dash is still the value.
func isWordByte(c byte) bool { return isAlnum(c) || c == '_' }

// whole reports whether text[s:e] stands as a token of its own: neither
// neighbour continues it. The ends of the text are borders, and so is a line
// break that is written in front of it (\n).
func whole(text string, s, e int) bool {
	return (s == 0 || !isWordByte(text[s-1]) || behindBreak(text, s)) && (e == len(text) || !isWordByte(text[e]))
}

// canBePiece reports whether en is left alone as a piece of an open address
// (inOpenAddress). What the user declared is not (D-64), nor what the sandbox
// put into one itself (store.MatchEverywhere): with a 1 before its marker
// 98.51.100.7 would be in clear, as the example 198.51.100.7.
func canBePiece(en *store.Entry) bool {
	return en.Type == marker.IP && !en.Declared && en.Everywhere != store.AsBytes
}

// inOpenAddress reports whether the known address text[s:e] is only a piece
// of an address or a network there that is no secret: the start of
// 128.0.0.0/1, the end of 2001:db8:1::/64. With a stand-in for the piece it
// would be none any more. As one in a drawing (drawing.go) it stays in a file
// and is no known value in what the sandbox says. Everywhere else it is one:
// the sandbox could have the rest of an open address put next to it
// (git log --format=2%s, and 34.120.5.6 is in the multicast 234.120.5.6).
func inOpenAddress(en *store.Entry, text string, s, e int) bool {
	if !canBePiece(en) {
		return false
	}
	of := "0123456789."
	if strings.Contains(en.Value, ":") {
		of = "0123456789abcdefABCDEF:"
	}
	const longest = 39 // an IPv6 address, all of it written out
	from, to := s, e
	for from > 0 && s-from < longest && strings.IndexByte(of, text[from-1]) >= 0 {
		from--
	}
	for to < len(text) && to-e < longest && strings.IndexByte(of, text[to]) >= 0 {
		to++
	}
	if to < len(text) && text[to] == '/' {
		for to++; to < len(text) && '0' <= text[to] && text[to] <= '9'; to++ {
		}
	}
	all := strings.TrimRight(text[from:to], ".") // the end of a sentence
	return len(all) > e-s && store.NonSecret(all)
}

// each calls fn for every pattern in text, a token pattern only where it
// stands as a token.
func (k *knownSet) each(text string, fn func(en *store.Entry, p knownPat, end int)) {
	var at [2]int32
	for i := 0; i < len(text); i++ {
		for a, b := k.step(&at, text[i]); len(a)+len(b) > 0; {
			var en *store.Entry
			var p knownPat
			en, p, a, b = k.first(a, b)
			if s, e := i+1-p.n, i+1; !p.token || whole(text, s, e) {
				fn(en, p, e)
			}
		}
	}
}

// jsonDocs returns the entries that are a JSON document long enough to be
// matched in pieces.
func jsonDocs(entries []store.Entry) []int {
	var docs []int
	for i, en := range entries {
		if v := en.Value; len(v) >= partialMin && (v[0] == '{' || v[0] == '[') && matched(en) && json.Valid([]byte(v)) {
			docs = append(docs, i)
		}
	}
	return docs
}

// wrapperDocs returns the entries that are a JSON document holding
// another known value (a pull secret's config, known with its password):
// what is secret in it is matched on its own, and the rest, its keys and
// its registry's name, is in every document of its kind. Such an entry is
// matched whole, not in pieces.
func wrapperDocs(entries []store.Entry) map[int]bool {
	docs := jsonDocs(entries)
	if len(docs) == 0 {
		return nil
	}
	var strs []string
	var owner []int
	var token []bool
	for i, en := range entries {
		how := howMatched(en)
		if how == matchNowhere {
			continue
		}
		strs, owner, token = append(strs, en.Value), append(owner, i), append(token, how == matchToken)
		if esc := jsonEscape(en.Value, false); esc != en.Value {
			strs, owner, token = append(strs, esc), append(owner, i), append(token, how == matchToken && len(esc) < minKnownLen)
		}
	}
	ac := newAutomaton(strs)
	out := map[int]bool{}
	for _, d := range docs {
		doc := entries[d].Value
		ac.match(doc, func(pi, end int) {
			if owner[pi] != d && (!token[pi] || whole(doc, end-len(strs[pi]), end)) {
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

// ordinary reports whether the piece of the secret v at off reads as text.
// The words that it cuts are judged whole, so that a random one shows.
func ordinary(v string, off int) bool {
	s, e := off, off+partialChunk
	// Cheap, and true of nearly every random piece: ten tokens or more.
	encoded := func(r rune) bool { return r >= utf8.RuneSelf || r == '%' }
	if !strings.ContainsFunc(v[s:e], encoded) && tokenCount(v[s:e]) > partialChunk/2 {
		return false
	}
	for s > 0 && wordByte(v[s-1]) && wordByte(v[s]) && off-s < maxTextLike {
		s--
	}
	for e < len(v) && wordByte(v[e]) && wordByte(v[e-1]) && e-off < maxTextLike {
		e++
	}
	t := percentRE.ReplaceAllStringFunc(v[s:e], func(x string) string {
		b, _ := hex.DecodeString(x[1:])
		return string(b)
	})
	// Three digits are one token, as a word is: a long number would pass.
	return foreignText(t) || textLike(t) && !longNumberRE.MatchString(t)
}

var (
	percentRE    = re(`%[0-9A-Fa-f]{2}`)
	longNumberRE = re(`[0-9]{5}`)
	// mixedWordRE matches in a word that no language has: a digit or a
	// capital behind a small letter, a letter behind a digit.
	mixedWordRE = re(`[a-z][A-Z0-9]|[0-9][A-Za-z]`)
)

// wordByte reports whether c is part of a word: a letter, a digit, a byte of
// a character outside of ASCII, as it is or as a URL writes it (%D0).
func wordByte(c byte) bool { return isAlnum(c) || c >= utf8.RuneSelf || c == '%' }

// foreignText reports whether t is text with letters outside of ASCII. No
// generated secret has them, and the tokenizer counts several tokens for
// one, so textLike does not see it.
func foreignText(t string) bool {
	foreign, other := 0, 0
	for _, r := range t {
		switch {
		case r == utf8.RuneError || r < utf8.RuneSelf && isAlnum(byte(r)):
			other++
		case r >= utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsMark(r)):
			foreign++
		}
	}
	// A sentence in Latin letters has only some of them: there, words of
	// letters alone with spaces between.
	return foreign > other || foreign > 0 && strings.Contains(t, " ") && !mixedWordRE.MatchString(t)
}

// mostly reports whether more than half of bs are true.
func mostly(bs []bool) bool {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n > len(bs)/2
}

// repeated reports whether s occurs more than once in v.
func repeated(v, s string) bool { return strings.Index(v, s) != strings.LastIndex(v, s) }

// unarmored returns the part of v that is secret material: a PEM block's
// BEGIN and END lines are the same in every key, so pieces of them say
// nothing about this value. Nor does the start of what sops encrypted, or
// of an age key.
func unarmored(v string) (lo, hi int) {
	lo, hi = 0, len(v)
	for _, format := range []string{"ENC[AES256_GCM,data:", "AGE-SECRET-KEY-1"} {
		if strings.HasPrefix(v, format) {
			lo = len(format)
		}
	}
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
	if k.empty() {
		return nil
	}
	var out []Finding
	k.each(text, func(en *store.Entry, p knownPat, end int) {
		f := Finding{Start: end - p.n, End: end, Type: en.Type, Rule: "known-value", prio: 95, Guess: en.Guess, of: en}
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

// armored reports whether a value of type t can be a block with armor.
func armored(t marker.Type) bool {
	return t == marker.PrivateKey || t == marker.Certificate || t == marker.PublicKey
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

// automaton is an Aho-Corasick matcher over bytes. Its states are numbered
// level by level, a state's children side by side, in arrays: a store of
// thousands of values takes millions of states, and it is built anew for
// every value learned.
type automaton struct {
	by    []byte  // the byte that leads to a state
	kids  []int32 // where a state's children start; they end where the next one's do
	fail  []int32
	out   [][]int32
	depth []int32 // length of the pattern prefix a state stands for
}

func newAutomaton(pats []string) *automaton {
	order := make([]int32, len(pats)) // of pats, sorted
	for i := range pats {
		order[i] = int32(i)
	}
	slices.SortFunc(order, func(i, j int32) int { return cmp.Or(strings.Compare(pats[i], pats[j]), int(i-j)) })
	// Every prefix is a state, and one that two patterns share is in both of
	// two neighbours: the arrays take the room they need, not that of all
	// patterns, which is three times as much.
	size, last := 1, ""
	for _, i := range order {
		p, n := pats[i], 0
		for n < min(len(p), len(last)) && p[n] == last[n] {
			n++
		}
		size, last = size+len(p)-n, p
	}
	a := &automaton{by: make([]byte, 1, size), kids: make([]int32, 0, size+1), fail: make([]int32, 1, size),
		out: make([][]int32, 1, size), depth: make([]int32, 1, size)}
	from := make([]int32, 1, size) // the patterns that start with a state: order[from:to]
	to := append(make([]int32, 0, size), int32(len(pats)))
	for u := 0; u < len(a.by); u++ {
		a.kids = append(a.kids, int32(len(a.by)))
		i, d := from[u], int(a.depth[u])
		for ; i < to[u] && len(pats[order[i]]) == d; i++ {
			a.out[u] = append(a.out[u], order[i])
		}
		if u > 0 {
			a.out[u] = append(a.out[u], a.out[a.fail[u]]...)
		}
		for i < to[u] {
			c, n := pats[order[i]][d], i+1
			for n < to[u] && pats[order[n]][d] == c {
				n++
			}
			f := int32(0)
			if u > 0 {
				f = a.step(a.fail[u], c)
			}
			a.by, a.fail, a.out, a.depth = append(a.by, c), append(a.fail, f), append(a.out, nil), append(a.depth, int32(d+1))
			from, to = append(from, i), append(to, n)
			i = n
		}
	}
	a.kids = append(a.kids, int32(len(a.by)))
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
		lo, hi := a.kids[state], a.kids[state+1]
		if hi-lo == 1 {
			if a.by[lo] == c {
				return lo
			}
		} else if i := bytes.IndexByte(a.by[lo:hi], c); i >= 0 {
			return lo + int32(i)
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
	Large      bool // a part of a large value: ID is no entry's (store.Facts)
}

// Sent says, for an alarm, what went on in place of a value that MaskKnown
// replaced.
func (h KnownHit) Sent() string {
	if h.Large {
		return "sent as a cut: it is too large for a marker"
	}
	return "sent as its marker"
}

// KnownHits returns every known value in text, in any of its forms (D-79).
func (e *Engine) KnownHits(text string) []KnownHit { return e.knownHits(text, false) }

// SentHits is KnownHits for what the sandbox says or writes: the gateway
// blocks requests that carry one (§3.3). An address in a drawing or in an open
// one is none (drawable, inOpenAddress), as the sandbox read it in a file. For
// what goes to the sandbox it is KnownHits: that can have been put together to
// look like these.
func (e *Engine) SentHits(text string) []KnownHit { return e.knownHits(text, true) }

func (e *Engine) knownHits(text string, sent bool) []KnownHit {
	k := e.knownValues()
	if k.empty() {
		return k.largeHits(text, nil)
	}
	var out []KnownHit
	d := drawings{text: text}
	k.each(text, func(en *store.Entry, p knownPat, end int) {
		if sent && (p.kind == kindRaw && drawable(en) && d.hold(end-p.n, end) || inOpenAddress(en, text, end-p.n, end)) {
			return
		}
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
	return k.largeHits(text, merged)
}

// MaskKnown replaces every known value in text, in any of its forms, with
// its marker, and returns what it replaced. Markers already in text are
// left alone: a marker never counts as the value it stands for. A part of a
// large value is cut.
func (e *Engine) MaskKnown(text string) (string, []KnownHit) {
	return e.maskKnown(text, e.KnownHits, true)
}

// MaskSent is MaskKnown for what the sandbox says (SentHits).
func (e *Engine) MaskSent(text string) (string, []KnownHit) {
	return e.maskKnown(text, e.SentHits, true)
}

// MarkKnown is MaskSent for text that goes to the real disk. A part of a
// large value stays as it is, and is returned: no marker gives it back.
func (e *Engine) MarkKnown(text string) (string, []KnownHit) {
	return e.MarkKnownBut(text, func(KnownHit) bool { return false })
}

// MarkKnownBut is MarkKnown without the values that but says.
func (e *Engine) MarkKnownBut(text string, but func(KnownHit) bool) (string, []KnownHit) {
	return e.maskKnown(text, func(s string) []KnownHit { return slices.DeleteFunc(e.SentHits(s), but) }, false)
}

func (e *Engine) maskKnown(text string, find func(string) []KnownHit, cut bool) (string, []KnownHit) {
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
	hits := find(string(masked))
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
		switch real := text[h.Start:h.End]; {
		case !h.Large:
			b.WriteString(marker.Format(h.Type, h.ID))
		case cut:
			b.WriteString(e.cutOf(real))
		default:
			b.WriteString(real)
		}
		last = h.End
		done = append(done, h)
	}
	b.WriteString(text[last:])
	return b.String(), done
}

// KnownScanner finds known values in a byte stream, such as a binary
// response, without buffering it. It is not safe for concurrent use.
type KnownScanner struct {
	k  *knownSet
	at [2]int32 // the states of k's matchers
	n  int64
	// A token pattern needs the byte before it and the byte after it:
	// last are the latest bytes scanned, and wait is the entry of a token
	// that ended at the latest one, to be decided by the next (or by End).
	// What stood before a longer token is forgotten: it counts as whole.
	last [64]byte
	wait *store.Entry
	// drawn is set for what the sandbox sends: an address in a drawing is
	// none there (drawable).
	drawn *drawnStream

	large largeScan
}

// NewKnownScanner returns a scanner over the values known now.
func (e *Engine) NewKnownScanner() *KnownScanner { return &KnownScanner{k: e.knownValues()} }

// NewSentScanner is NewKnownScanner for what the sandbox sends or writes
// (SentHits).
func (e *Engine) NewSentScanner() *KnownScanner {
	return &KnownScanner{k: e.knownValues(), drawn: new(drawnStream)}
}

// ScanKnown returns the first known value in b, which is all there is to
// scan: a file, a whole message.
func (e *Engine) ScanKnown(b []byte) *KnownHit { return e.NewKnownScanner().All(b) }

// All returns the first known value in b, which is all there is to scan.
func (s *KnownScanner) All(b []byte) *KnownHit {
	if hit := s.Write(b); hit != nil {
		return hit
	}
	return s.End()
}

func hit(en *store.Entry) *KnownHit { return &KnownHit{ID: en.ID, Type: en.Type} }

// Write scans p and returns the first known value that ends in it, or
// that ended the bytes before it and is a token only now that p's first
// byte follows.
func (s *KnownScanner) Write(p []byte) *KnownHit {
	if s.k.large != nil {
		if hit := s.large.write(s.k.large, p); hit != nil {
			return hit
		}
	}
	if s.k.empty() {
		s.n += int64(len(p))
		return nil
	}
	for _, c := range p {
		if s.wait != nil {
			if !isWordByte(c) {
				return hit(s.wait)
			}
			s.wait = nil
		}
		if s.drawn != nil {
			if en := s.drawn.next(c); en != nil {
				return hit(en)
			}
		}
		for a, b := s.k.step(&s.at, c); len(a)+len(b) > 0; {
			var en *store.Entry
			var pat knownPat
			if en, pat, a, b = s.k.first(a, b); !pat.token {
				if s.drawn != nil && pat.kind == kindRaw && drawable(en) && s.drawn.hold(en) {
					continue
				}
				return hit(en)
			}
			// The byte before the pattern, if the stream has one.
			before, size := s.n-int64(pat.n), int64(len(s.last))
			if s.wait == nil && (before < max(0, s.n-size) || !isWordByte(s.last[before%size])) {
				s.wait = en
			}
		}
		s.last[s.n%int64(len(s.last))] = c
		s.n++
	}
	return nil
}

// End says the stream is over: it returns the known value that ended it,
// a token whose last byte was the stream's last, or an address in what would
// have been a drawing. Every other value Write has returned already.
func (s *KnownScanner) End() *KnownHit {
	en := s.wait
	if en == nil && s.drawn != nil {
		en = s.drawn.held
	}
	if en == nil {
		return nil
	}
	return hit(en)
}

// Safe returns how many of the bytes scanned so far can be passed on: all
// but those that could still be the start of a known value.
func (s *KnownScanner) Safe() int64 {
	held := int32(s.large.held())
	if s.k.empty() {
		return s.n - int64(held)
	}
	held = max(held, s.k.ac.depth[s.at[0]])
	if s.k.more != nil {
		held = max(held, s.k.more.ac.depth[s.at[1]])
	}
	return s.n - int64(held)
}
