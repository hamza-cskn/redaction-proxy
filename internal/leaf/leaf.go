// Package leaf holds what the faces toward the user (internal/uiface,
// internal/acpface) have in common, whatever protocol they speak: one
// string leaf of a JSON message on its way to the sandbox or to the user.
//
// Toward the user, markers become real values, except a marker inside a URL
// whose host isn't bound to the value: the user sees it as a marker, so a
// click sends nothing. A value the dictionary knows, in clear in anything
// from the sandbox (a guess, or a leak), is shown as it is, since the user
// may see real values, and raises an alarm once. Every leaf resolved is
// kept in the echo table.
//
// Toward the sandbox, a leaf the user's side got from us goes back in its
// marker form by table lookup; any other leaf is the user's, redacted
// against the dictionary and the detectors.
package leaf

import (
	"cmp"
	"regexp"
	"sort"
	"strings"
	"sync"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Config configures a Translator.
type Config struct {
	Face   string // the face's name in alarms and in the store's origins: "ui"
	Shown  string // where the user sees what the sandbox sent: "the TUI"
	Engine *detect.Engine
	Store  *store.Store
	Alarms *alarm.Bus
	// Bound reports whether the value with marker id belongs to host: the
	// display holder rule for URLs. Nil: no value is shown inside a URL.
	Bound func(id, host string) bool
	// Clear is what is said of a known value in clear in what Resolve reads;
	// "": that the sandbox showed it.
	Clear string
}

// Translator translates the leaves of one face. It is safe for concurrent
// use.
type Translator struct {
	cfg  Config
	echo *echoTable
	// alarmed: the values already alarmed as shown in clear. One guess
	// is one alarm, however often the message holding it is fetched.
	mu      sync.Mutex
	alarmed map[string]bool
}

// New returns a translator.
func New(cfg Config) *Translator {
	return &Translator{cfg: cfg, echo: newEcho(1 << 16), alarmed: map[string]bool{}}
}

// RedactPath redacts each component of a relative path, as the projection
// redacted the names.
func (t *Translator) RedactPath(rest string) string {
	parts := strings.Split(rest, "/")
	for i, c := range parts {
		if c != "" {
			parts[i] = t.Redact(c)
		}
	}
	return strings.Join(parts, "/")
}

// Binary reports whether s is a data URI in base64: nobody can redact that.
func Binary(s string) bool {
	return strings.HasPrefix(s, "data:") && strings.Contains(s[:min(len(s), 80)], ";base64,")
}

// Redact is one string for the sandbox: a leaf the user's side got from us
// goes back as it was; anything else is the user's and is redacted.
func (t *Translator) Redact(s string) string {
	if orig, ok := t.echo.get(s); ok {
		return orig
	}
	res, err := t.cfg.Engine.Redact(s, detect.ProfileDefault, store.Origin{Source: store.SourceUser, Ref: t.cfg.Face})
	if err != nil {
		return "[redaction proxy: not sent]"
	}
	ms := standin.FindAll(t.cfg.Store, res.Text)
	typed := map[string]bool{} // the markers the user typed
	if len(ms) > 0 {
		for _, m := range standin.FindAll(t.cfg.Store, s) {
			typed[s[m.Start:m.End]] = true
		}
	}
	for _, m := range ms {
		if typed[res.Text[m.Start:m.End]] {
			continue
		}
		t.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: t.cfg.Face, Kind: "a value you typed was redacted before the sandbox",
			MarkerID: m.ID, Type: string(m.Type)}) // the console's line says how to exempt it
	}
	if len(res.Findings) > 0 {
		t.cfg.Store.Flush()
	}
	return res.Text
}

// Resolve is one string from the sandbox, made ready for the user.
func (t *Translator) Resolve(s string) string {
	return t.remembered(s, t.resolveAfter("", s, nil))
}

// Place returns real as it has to stand at s[start:end], in place of what stands for
// e's value there.
type Place func(s string, start, end int, e store.Entry, real string) string

// ResolveIn is Resolve for text that a program writes into a file.
func (t *Translator) ResolveIn(s string, place Place) string {
	return t.remembered(s, t.resolveAfter("", s, place))
}

func (t *Translator) remembered(sent, shown string) string {
	t.Remember(shown, sent)
	return shown
}

// Remember notes that the user's side has shown in place of sent. Resolve does so
// itself; of a stream only the caller knows the whole.
func (t *Translator) Remember(shown, sent string) {
	if shown != sent {
		t.echo.put(shown, sent)
	}
}

// Recall returns what shown was before it was resolved.
func (t *Translator) Recall(shown string) (sent string, ok bool) { return t.echo.get(shown) }

// Forget empties the echo table: a value is none any more, and what stood for it
// means nothing.
func (t *Translator) Forget() { t.echo.clear() }

// resolveAfter replaces the markers of s with values; a known value in
// clear is left as it is, and alarmed. s follows before in a stream: a URL
// that began in before is still a URL in s.
func (t *Translator) resolveAfter(before, s string, place Place) string {
	if s == "" {
		return s
	}
	ms := standin.FindAll(t.cfg.Store, s)
	t.Clear(s)
	if len(ms) == 0 {
		return s
	}
	full, off := before+s, len(before)
	urls := urlSpans(full)
	var at *urlSpan // the URL that host is of
	host := ""
	var b strings.Builder
	last := 0
	for _, m := range ms {
		e, ok := t.cfg.Store.InScope(m.ID)
		if !ok || e.Type != m.Type {
			continue
		}
		if u := within(urls, off+m.Start, off+m.End); u != nil && !(off+m.Start == u.hostStart && off+m.End == u.hostEnd) {
			if at != u {
				at, host = u, full[u.hostStart:u.hostEnd]
				if hm := standin.FindAll(t.cfg.Store, host); len(hm) == 1 && hm[0].Start == 0 && hm[0].End == len(host) {
					if he, ok := t.cfg.Store.InScope(hm[0].ID); ok {
						host = he.Value
					}
				}
				host = strings.ToLower(host)
			}
			if t.cfg.Bound == nil || !t.cfg.Bound(m.ID, host) {
				continue // shown as a marker: a click sends nothing
			}
		}
		real := e.Value
		if times := detect.InURL(full, off+m.Start, off+m.End); times > 0 { // a URL that the user can copy
			real = detect.Spellings(t.cfg.Store, e, times)[0]
		}
		real = standin.Spelled(s[m.Start:m.End], real)
		if place != nil {
			real = place(s, m.Start, m.End, e, real)
		}
		b.WriteString(s[last:m.Start])
		b.WriteString(real)
		last = m.End
	}
	b.WriteString(s[last:])
	return b.String()
}

// Clear alarms the values the dictionary knows that stand in clear in s,
// a string from the sandbox: a guess, alarmed on whatever path it came.
func (t *Translator) Clear(s string) {
	for _, h := range t.cfg.Engine.SentHits(standin.Blank(t.cfg.Store, s)) {
		t.InClear(h.ID, string(h.Type))
	}
}

// Known reports whether s, a string from the user's side, holds a value of
// the dictionary in clear.
func (t *Translator) Known(s string) bool { return len(t.cfg.Engine.KnownHits(s)) > 0 }

// InClear alarms, once per value, a known value in clear from the sandbox.
func (t *Translator) InClear(id, typ string) {
	t.mu.Lock()
	seen := t.alarmed[id]
	t.alarmed[id] = true
	t.mu.Unlock()
	if seen {
		return
	}
	t.cfg.Alarms.Raise(alarm.Event{Severity: alarm.InClear(marker.Type(typ)), Face: t.cfg.Face, Kind: cmp.Or(t.cfg.Clear, "known value in clear in what the sandbox showed"), MarkerID: id, Type: typ,
		Detail: "shown in " + t.cfg.Shown + " as it is"})
}

// urlSpan is a URL in a text and where its host is.
type urlSpan struct{ start, end, hostStart, hostEnd int }

var urlRE = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>\x60]+`)

func urlSpans(s string) []urlSpan {
	var out []urlSpan
	for _, ix := range urlRE.FindAllStringIndex(s, -1) {
		u := urlSpan{start: ix[0], end: ix[1]}
		h := strings.Index(s[ix[0]:ix[1]], "://") + 3 + ix[0]
		if at := strings.LastIndexByte(s[h:ix[1]], '@'); at >= 0 && !strings.ContainsAny(s[h:h+at], "/?#") {
			h += at + 1
		}
		e := h
		for e < ix[1] && !strings.ContainsRune("/?#:", rune(s[e])) {
			e++
		}
		u.hostStart, u.hostEnd = h, e
		out = append(out, u)
	}
	return out
}

// within returns the one of us, in order, that has all from start to end in it.
func within(us []urlSpan, start, end int) *urlSpan {
	i := sort.Search(len(us), func(i int) bool { return us[i].end >= end })
	if i < len(us) && us[i].start <= start {
		return &us[i]
	}
	return nil
}

// Walk rewrites every string leaf of a JSON value; key is the leaf's
// object key, "" in arrays.
func Walk(v any, key string, fn func(key, s string) string) any {
	switch t := v.(type) {
	case string:
		return fn(key, t)
	case jsontree.Object:
		out := make(jsontree.Object, len(t))
		for i, m := range t {
			out[i] = jsontree.Member{Key: m.Key, Value: Walk(m.Value, m.Key, fn)}
		}
		return out
	case jsontree.Array:
		out := make(jsontree.Array, len(t))
		for i, e := range t {
			out[i] = Walk(e, "", fn)
		}
		return out
	}
	return v
}

// echoTable maps leaves sent to the user's side back to their marker form.
type echoTable struct {
	mu    sync.Mutex
	m     map[string]string
	order []string
	max   int
}

func newEcho(max int) *echoTable { return &echoTable{m: map[string]string{}, max: max} }

func (e *echoTable) put(resolved, orig string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.m[resolved]; !ok {
		e.order = append(e.order, resolved)
		if len(e.order) > e.max {
			delete(e.m, e.order[0])
			e.order = e.order[1:]
		}
	}
	e.m[resolved] = orig
}

func (e *echoTable) clear() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.m, e.order = map[string]string{}, nil
}

func (e *echoTable) get(s string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	o, ok := e.m[s]
	return o, ok
}
