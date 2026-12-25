package egress

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Values resolved from base64 markers go back into the response of the
// request that carried them: a server echoes what it stored (an API
// server returns the object, dry runs included). A value too short to be
// a known value would come back in clear, so the response to that request
// is redacted against exactly those values: in clear, as JSON or URL text,
// and in base64 at any byte offset; one shorter than shortResolved only
// where it stands whole.

// resolvedValue is a value put back for this request, and its marker.
type resolvedValue struct{ value, marker string }

// sent notes that the host gets e's value in place of its marker, text[s:end].
// It can answer with it, and one that is matched only where a rule finds it (a
// plain word), or not beside a letter, would show there: so it is matched in
// all that the host answers from now on (engine). Left alone are those of one
// to three characters, and the words that are everybody's default passwords:
// they say nothing, and who logs in as admin wants to read that name.
func (h *handler) sent(e store.Entry, text string, s, end int) {
	for _, e := range h.forms(e) {
		if detect.TooShort(e.Value) || detect.CommonWord(e.Value) {
			continue
		}
		for _, how := range []store.Matching{0, store.AsWord, store.AsBytes} {
			if e.Everywhere = max(e.Everywhere, how); detect.MatchedAt(e, text, s, end) {
				if how > 0 {
					h.e.cfg.Store.SendTo(e.ID, h.d.Host, how)
				}
				break
			}
		}
	}
}

// engine returns the engine that reads what the host answers.
func (h *handler) engine() *detect.Engine {
	e := h.e.cfg.Engine
	if h.e.cfg.Store == nil || len(h.e.cfg.Store.SentTo(h.d.Host)) == 0 {
		return e
	}
	if a, ok := h.e.answers.Load(h.d.Host); ok {
		return a.(*detect.Engine)
	}
	a, _ := h.e.answers.LoadOrStore(h.d.Host, e.ForAnswers(h.d.Host))
	return a.(*detect.Engine)
}

var b64Encodings = []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}

// shortResolved is the length under which a resolved value is taken out
// only where it stands whole: shorter values ("1", "true", "5432") are
// pieces of ordinary text everywhere (the dictionary's own floor).
const shortResolved = 6

// scrubResolved replaces the values resolved for this request in text by
// their markers. Markers already in the text, and base64 that holds them,
// are left alone.
func (h *handler) scrubResolved(text string) string {
	if len(h.resolved) == 0 {
		return text
	}
	var b strings.Builder
	last := 0
	for _, sp := range h.markerSpans(text) {
		if sp[0] < last {
			continue
		}
		b.WriteString(h.scrubPlain(text[last:sp[0]]))
		b.WriteString(text[sp[0]:sp[1]])
		last = sp[1]
	}
	b.WriteString(h.scrubPlain(text[last:]))
	return b.String()
}

// markerSpans are the spans of markers and stand-ins in text and of base64 runs whose
// decoded text holds one, in order.
func (h *handler) markerSpans(text string) [][2]int {
	var spans [][2]int
	for _, m := range standin.FindAll(h.e.cfg.Store, text) {
		spans = append(spans, [2]int{m.Start, m.End})
	}
	if detect.MayHoldB64Marker(text) {
		for _, r := range detect.B64Runs(text) {
			if len(standin.FindAll(h.e.cfg.Store, string(r.Decoded))) > 0 {
				spans = append(spans, [2]int{r.Start, r.End})
			}
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	return spans
}

// scrubPlain replaces the resolved values in text that holds no marker.
func (h *handler) scrubPlain(text string) string {
	for _, r := range h.resolved {
		if len(r.value) < shortResolved {
			text = scrubWhole(text, r)
			continue
		}
		forms := []string{r.value, url.QueryEscape(r.value)}
		if b, err := json.Marshal(r.value); err == nil {
			forms = append(forms, string(b[1:len(b)-1]))
		}
		for _, f := range forms {
			text = strings.ReplaceAll(text, f, r.marker)
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			for k := 0; k < 3; k++ {
				full := enc.EncodeToString([]byte(strings.Repeat("\x00", k) + r.value))
				core := full[(8*k+5)/6 : 8*(k+len(r.value))/6]
				if core == "" {
					continue
				}
				text = scrubB64(text, core, r)
			}
		}
	}
	return text
}

// scrubWhole replaces a short value where it stands whole: as a JSON
// string, or as the whole payload of a base64 run, encoded again as it was.
func scrubWhole(text string, r resolvedValue) string {
	if b, err := json.Marshal(r.value); err == nil {
		m, _ := json.Marshal(r.marker)
		text = strings.ReplaceAll(text, string(b), string(m))
	}
	var out strings.Builder
	last := 0
	for i := 0; i < len(text); {
		if !isB64Byte(text[i]) || (i > 0 && isB64Byte(text[i-1])) {
			i++
			continue
		}
		e := i
		for e < len(text) && isB64Byte(text[e]) {
			e++
		}
		for _, enc := range b64Encodings {
			if dec, err := enc.DecodeString(text[i:e]); err == nil && string(dec) == r.value {
				out.WriteString(text[last:i])
				out.WriteString(enc.EncodeToString([]byte(r.marker)))
				last = e
				break
			}
		}
		i = e
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}

// scrubB64 replaces each base64 run of text that holds core, the part of an
// encoding of r's value that doesn't depend on its neighbours: decoded,
// its value replaced by the marker, and encoded again as it was; a run
// that doesn't decode to the value goes whole.
func scrubB64(text, core string, r resolvedValue) string {
	for from := 0; ; {
		i := strings.Index(text[from:], core)
		if i < 0 {
			return text
		}
		i += from
		s, e := i, i+len(core)
		for s > 0 && isB64Byte(text[s-1]) {
			s--
		}
		for e < len(text) && isB64Byte(text[e]) {
			e++
		}
		rep := r.marker
		for _, enc := range b64Encodings {
			if dec, err := enc.DecodeString(text[s:e]); err == nil && strings.Contains(string(dec), r.value) {
				rep = enc.EncodeToString([]byte(strings.ReplaceAll(string(dec), r.value, r.marker)))
				break
			}
		}
		text = text[:s] + rep + text[e:]
		from = s + len(rep)
	}
}

func isB64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_' || c == '='
}
