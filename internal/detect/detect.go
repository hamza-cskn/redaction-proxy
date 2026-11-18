// Package detect finds sensitive values in text and replaces them with
// markers (design §10).
package detect

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Profile selects extra rules based on where the text came from (provenance, D-72).
type Profile int

const (
	ProfileDefault Profile = iota
	// ProfileSecretHeavy is for output of secret-heavy sources (printenv,
	// .env files, kubectl get secret): stricter rules apply.
	ProfileSecretHeavy
	// ProfileAuthorship is for git log/blame/show output: authorship
	// emails are exempt (D-05).
	ProfileAuthorship
)

func (p Profile) String() string {
	switch p {
	case ProfileSecretHeavy:
		return "secret-heavy"
	case ProfileAuthorship:
		return "authorship"
	}
	return "default"
}

// Finding is one sensitive span of the scanned text. Value is what gets
// registered in the store; it must never be logged.
type Finding struct {
	Start, End int
	Type       marker.Type
	Rule       string
	Value      string
	prio       int
}

// Config holds detection settings.
type Config struct {
	// DeclaredDomains are the user's domains: every name under them is a
	// secret (§2.1).
	DeclaredDomains []string
}

// Engine runs every detector. It is safe for concurrent use.
type Engine struct {
	store *store.Store
	rules []rule

	mu    sync.Mutex
	known *knownSet
}

// New returns an engine that matches known values from st.
func New(st *store.Store, cfg Config) *Engine {
	rules := builtinRules()
	rules = append(rules, formatRules()...)
	rules = append(rules, gitleaksRules()...)
	rules = append(rules, hostnameRules(cfg.DeclaredDomains)...)
	return &Engine{store: st, rules: rules}
}

// Scan returns the sensitive spans of text, merged so they don't overlap,
// in order. Registered markers are never findings (D-80).
func (e *Engine) Scan(text string, p Profile) []Finding {
	if text == "" {
		return nil
	}
	masked, exempt := e.maskRegistered(text)
	fs := e.scan(masked, p, 0)
	fs = dropOverlapping(fs, exempt)
	return merge(text, fs)
}

// Result is the outcome of redacting one text.
type Result struct {
	Text     string
	Findings []Finding // their Value fields must never be logged
	Personal int       // number of personal-data values (data dumps, D-72)
}

// Redact replaces every finding in text with its marker and registers the
// values in the store. When that teaches the store new values, the text is
// redacted again, so every occurrence of a new value is caught (taint
// sweep, D-79).
func (e *Engine) Redact(text string, p Profile, o store.Origin) (Result, error) {
	for i := 0; ; i++ {
		v := e.store.Version()
		res, err := e.redactOnce(text, p, o)
		if err != nil || e.store.Version() == v || i == 2 {
			return res, err
		}
	}
}

func (e *Engine) redactOnce(text string, p Profile, o store.Origin) (Result, error) {
	if res, ok, err := e.redactJSONText(text, p, o); ok {
		return res, err
	}
	return e.apply(text, e.Scan(text, p), o)
}

var jsonStringRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// redactJSONText redacts a JSON document string by string, including JSON
// nested inside strings (tool arguments). A value can't spill into a
// neighbouring string, Unicode escapes can't hide one, and bytes outside
// changed strings are kept (ported from the legacy json-text.mjs). A value
// is redacted with its key as context, so {"password": "…"} is still found.
func (e *Engine) redactJSONText(text string, p Profile, o store.Origin) (Result, bool, error) {
	t := strings.TrimLeft(text, " \t\r\n")
	if t == "" || strings.IndexByte(`{["`, t[0]) < 0 || !json.Valid([]byte(text)) {
		return Result{}, false, nil
	}
	var b strings.Builder
	var res Result
	last := 0
	key := ""
	// A name/value pair ({"name": "DB_PASSWORD", "value": "…"}, a
	// Kubernetes container's environment): the name member's value is the
	// key context of the value member right after it.
	pairName, valueName := "", ""
	// Members whose type follows from their object, not from the string alone.
	byObject := map[int]Finding{}
	for _, f := range jwkMembers(text) {
		byObject[f.Start] = f
	}
	for _, m := range jsonStringRE.FindAllStringIndex(text, -1) {
		var s string
		if json.Unmarshal([]byte(text[m[0]:m[1]]), &s) != nil {
			continue
		}
		var r Result
		var err error
		f, inObject := byObject[m[0]+1]
		switch {
		case inObject && f.End == m[1]-1 && !e.holdsRegisteredMarker(s):
			r, err = e.whole(s, f.Type, f.Rule, o)
		case nextNonSpace(text, m[1]) == ':': // an object key
			key = s
			valueName = ""
			if s == "value" {
				valueName = pairName
			}
			pairName = ""
			r, err = e.Redact(s, p, o)
		case prevNonSpace(text, m[0]) == ':' && p == ProfileSecretHeavy && secretHeavyB64(s) && !e.holdsRegisteredMarker(s):
			// A secret's data, as kubectl get secret -o json prints it.
			r, err = e.whole(s, marker.Token, "secret-heavy-json", o)
		case prevNonSpace(text, m[0]) == ':': // the value of key
			k := key
			if key == "value" && valueName != "" {
				k = valueName
			}
			if key == "name" {
				pairName = s
			}
			r, err = e.RedactField(k, s, p, o)
		default: // an array element or the whole document
			r, err = e.Redact(s, p, o)
		}
		if err != nil {
			return Result{}, true, err
		}
		res.Findings = append(res.Findings, r.Findings...)
		res.Personal += r.Personal
		if r.Text == s {
			continue
		}
		enc, err := jsontree.Encode(r.Text)
		if err != nil {
			return Result{}, true, err
		}
		b.WriteString(text[last:m[0]])
		b.Write(enc)
		last = m[1]
	}
	b.WriteString(text[last:])
	res.Text = b.String()
	return res, true, nil
}

func nextNonSpace(text string, i int) byte {
	for ; i < len(text); i++ {
		if c := text[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c
		}
	}
	return 0
}

func prevNonSpace(text string, i int) byte {
	for i--; i >= 0; i-- {
		if c := text[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c
		}
	}
	return 0
}

// RedactField redacts a structured value, using the key it is stored under
// as context (D-59): under a secret-like key (password, api_key, …) a
// plausible value is a secret as a whole, even without a recognizable shape.
func (e *Engine) RedactField(key, value string, p Profile, o store.Origin) (Result, error) {
	t, ok := keyType(key)
	if !ok || !keyedValueOK(key, value, true, t) || e.holdsRegisteredMarker(value) {
		return e.Redact(value, p, o)
	}
	// A recognizable value keeps its own, more specific type.
	if fs := e.Scan(value, p); len(fs) == 1 && fs[0].Start == 0 && fs[0].End == len(value) {
		return e.Redact(value, p, o)
	}
	return e.whole(value, t, "key-context", o)
}

// RedactAs redacts value as one secret of type t, found by rule: for
// values whose position says what they are, such as a cookie's value.
func (e *Engine) RedactAs(value string, t marker.Type, rule string, o store.Origin) (Result, error) {
	if !t.Valid() {
		return Result{}, fmt.Errorf("detect: invalid type %q", t)
	}
	return e.whole(value, t, rule, o)
}

// whole redacts value as one secret of type t.
func (e *Engine) whole(value string, t marker.Type, rule string, o store.Origin) (Result, error) {
	if e.store.Exempted(value) {
		return Result{Text: value}, nil
	}
	oo := o
	oo.Rule = rule
	mk, err := e.store.Register(value, t, oo)
	if err != nil {
		return Result{}, err
	}
	f := Finding{Start: 0, End: len(value), Type: markerType(mk), Rule: rule, Value: value}
	return Result{Text: mk, Findings: []Finding{f}}, nil
}

func (e *Engine) holdsRegisteredMarker(s string) bool {
	return e.plainRegisteredMarker(s) || len(e.registeredB64(s)) > 0
}

func (e *Engine) plainRegisteredMarker(s string) bool {
	for _, m := range marker.FindAll(s) {
		if e.store.Registered(m.ID) {
			return true
		}
	}
	return false
}

// RedactAfter redacts text, using prefix only as context for detection. It
// is for streams: prefix is text already sent on, so a key name in it still
// marks a value that arrives in text.
func (e *Engine) RedactAfter(prefix, text string, p Profile, o store.Origin) (Result, error) {
	full, off := prefix+text, len(prefix)
	for i := 0; ; i++ {
		v := e.store.Version()
		var kept []Finding
		for _, f := range e.Scan(full, p) {
			if f.End <= off {
				continue // entirely in text that was already sent
			}
			f.Start = max(f.Start, off) - off
			f.End -= off
			f.Value = text[f.Start:f.End]
			kept = append(kept, f)
		}
		res, err := e.apply(text, kept, o)
		if err != nil || e.store.Version() == v || i == 2 {
			return res, err
		}
	}
}

// apply replaces findings (sorted, non-overlapping spans of text) with
// their markers.
func (e *Engine) apply(text string, fs []Finding, o store.Origin) (Result, error) {
	kept := fs[:0:0]
	for _, f := range fs {
		if !e.store.Exempted(f.Value) {
			kept = append(kept, f)
		}
	}
	fs = kept
	if len(fs) == 0 {
		return Result{Text: text}, nil
	}
	var b strings.Builder
	b.Grow(len(text))
	last, personal := 0, 0
	for i := range fs {
		f := &fs[i]
		oo := o
		oo.Rule = f.Rule
		mk, err := e.store.Register(f.Value, f.Type, oo)
		if err != nil {
			return Result{}, err
		}
		if markerType(mk).Personal() {
			personal++
		}
		b.WriteString(text[last:f.Start])
		b.WriteString(mk)
		last = f.End
	}
	b.WriteString(text[last:])
	return Result{Text: b.String(), Findings: fs, Personal: personal}, nil
}

// maskRegistered replaces registered markers, and base64 runs that hold
// one, with NUL bytes so no detector sees them, and returns their spans.
// Marker-shaped strings that aren't registered are scanned like any other
// text (D-80).
func (e *Engine) maskRegistered(text string) (string, [][2]int) {
	var spans [][2]int
	for _, m := range marker.FindAll(text) {
		if e.store.Registered(m.ID) {
			spans = append(spans, [2]int{m.Start, m.End})
		}
	}
	spans = append(spans, e.registeredB64(text)...)
	var b []byte
	for _, sp := range spans {
		if b == nil {
			b = []byte(text)
		}
		for i := sp[0]; i < sp[1]; i++ {
			b[i] = 0
		}
	}
	if b == nil {
		return text, nil
	}
	return string(b), spans
}

func (e *Engine) scan(text string, p Profile, depth int) []Finding {
	var out []Finding
	out = append(out, e.knownValues().find(text)...)
	out = append(out, privateKeys(text)...)
	out = append(out, urlPasswords(text)...)
	out = append(out, jwkMembers(text)...)
	out = append(out, envPairs(text)...)
	lower := strings.ToLower(text)
	for i := range e.rules {
		out = e.rules[i].apply(text, lower, p, out)
	}
	if p == ProfileSecretHeavy {
		out = append(out, secretHeavy(text)...)
	}
	if depth < maxDecodeDepth {
		out = append(out, e.decoded(text, p, depth)...)
	}
	if p == ProfileAuthorship {
		kept := out[:0]
		for _, f := range out {
			if f.Type != marker.Email {
				kept = append(kept, f)
			}
		}
		out = kept
	}
	return out
}

func dropOverlapping(fs []Finding, spans [][2]int) []Finding {
	if len(spans) == 0 {
		return fs
	}
	kept := fs[:0]
	for _, f := range fs {
		ok := true
		for _, s := range spans {
			if f.Start < s[1] && s[0] < f.End {
				ok = false
				break
			}
		}
		if ok {
			kept = append(kept, f)
		}
	}
	return kept
}

// merge joins overlapping findings into one span, so a partial overlap can
// never leave part of a value unredacted. The merged span takes the type of
// its highest-priority part.
func merge(text string, fs []Finding) []Finding {
	if len(fs) == 0 {
		return nil
	}
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Start != fs[j].Start {
			return fs[i].Start < fs[j].Start
		}
		return fs[i].End > fs[j].End
	})
	out := []Finding{fs[0]}
	for _, f := range fs[1:] {
		last := &out[len(out)-1]
		if f.Start < last.End {
			if f.End > last.End {
				last.End = f.End
			}
			if f.prio > last.prio {
				last.Type, last.Rule, last.prio = f.Type, f.Rule, f.prio
			}
			continue
		}
		out = append(out, f)
	}
	for i := range out {
		out[i].Value = text[out[i].Start:out[i].End]
	}
	return out
}

func markerType(mk string) marker.Type {
	m := marker.Pattern.FindStringSubmatch(mk)
	if m == nil {
		return ""
	}
	return marker.Type(m[1])
}
