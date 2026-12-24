package detect

import (
	"encoding/json"
	"strings"

	"redactproxy/internal/store"
)

// Later looks for what a second Redact of a text would find that the first
// one did not. What the rules find depends on the text alone, so that is
// where a value stands that the store has learned since: in the text, in a
// string of a JSON document, or in what an encoded run decodes to. Later
// goes to the same places by the same code (decoded) without the rules,
// which are most of what Redact costs. It may see a value that Redact
// leaves alone, never the other way round.
//
// Values are taken out of the store as well (Exempt). Then a text shows
// less than it could, and Later does not tell. One goroutine uses it.
type Later struct {
	// Version is the store's: what it had learned by then is looked for.
	Version uint64
	last    uint64 // when it learned the last value that is matched
	e       *Engine
}

// Later returns a search for the values known now.
func (e *Engine) Later() *Later {
	k := e.knownValues()
	l := &Later{Version: k.version, e: &Engine{store: e.store, sums: e.sums, paranoid: e.paranoid, also: e.also, own: e.own, known: k, later: new(uint64), spare: e.spare}}
	if k.large != nil {
		for i := range k.large.vals {
			l.last = max(l.last, k.large.vals[i].Learned)
		}
	}
	for ; k != nil; k = k.more {
		for i := range k.entries {
			if k.entries[i].Learned > l.last && matched(k.entries[i]) {
				l.last = k.entries[i].Learned
			}
		}
	}
	return l
}

// In reports whether text, of profile p, holds a value learned after the
// store's version v (Result.Seen).
func (l *Later) In(text string, p Profile, v uint64) bool {
	if l.last <= v {
		return false
	}
	*l.e.later = v
	return l.in(text, p)
}

// InBytes is In for a binary file, which is searched as it stands
// (ScanKnown).
func (l *Later) InBytes(b []byte, v uint64) bool {
	if l.last <= v {
		return false
	}
	*l.e.later = v
	return len(l.e.findLater(string(b))) > 0
}

func (l *Later) in(text string, p Profile) bool {
	masked, _ := l.e.maskRegistered(text)
	cut := false // the bounds of a scan end the look into encoded runs
	for _, f := range l.e.scan(masked, p, 0, nil) {
		if strings.Contains(f.Rule, "known-value") {
			return true
		}
		cut = cut || f.cut
	}
	// A JSON document is redacted string by string. What was looked at so
	// far has them as they stand in the text: those with an escape in them
	// read differently, and each has the bounds of a scan to itself.
	if !cut && strings.IndexByte(text, '\\') < 0 || !JSONDocument(text) {
		return false
	}
	for _, m := range jsonStrings(text) {
		lit := text[m[0]:m[1]]
		var s string
		if (cut || strings.IndexByte(lit, '\\') >= 0) && json.Unmarshal([]byte(lit), &s) == nil && l.in(s, p) {
			return true
		}
	}
	return false
}

// scanLater is scan for the engine of a Later.
func (e *Engine) scanLater(text string, p Profile, depth int) []Finding {
	out := e.findLater(text)
	if depth < maxDecodeDepth {
		fs, _ := e.decoded(text, p, depth, out)
		out = append(out, fs...)
	}
	if e.also != nil {
		out = append(out, e.also(text)...)
	}
	return out
}

// findLater returns where a value learned after *e.later stands in text, or a
// part of a large one.
func (e *Engine) findLater(text string) []Finding {
	var out []Finding
	for _, h := range e.known.large.find(text, true) {
		if v := &e.known.large.vals[h.val]; v.Learned > *e.later {
			out = append(out, Finding{Start: h.s, End: h.e, Type: v.Type, Rule: ruleLarge})
		}
	}
	e.known.each(text, func(en *store.Entry, p knownPat, end int) {
		if en.Learned > *e.later {
			out = append(out, Finding{Start: end - p.n, End: end, Type: en.Type, Rule: "known-value", prio: 95})
		}
	})
	return out
}
