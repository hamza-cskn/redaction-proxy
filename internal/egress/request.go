package egress

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// authHeaders carry credentials: markers there are in the auth position,
// the field secrets are bound to (§6).
var authHeaders = map[string]bool{
	"authorization": true, "cookie": true, "x-api-key": true, "api-key": true, "x-auth-token": true,
	"x-access-token": true, "private-token": true, "x-goog-api-key": true, "x-amz-security-token": true,
}

// escaping is how a real value is written where a marker stood.
type escaping int

const (
	escText   escaping = iota // as is
	escHeader                 // as is, but no control characters (header injection)
	escPath                   // URL path segment
	escQuery                  // URL query or form body
	escJSON                   // inside a JSON string
	escNone                   // binary body: never rewritten
)

// part is one place in a request where a value can sit.
type part struct {
	pos  Position
	text string
	esc  escaping
	form bool               // a form body: its OAuth fields take what the host issued (rules.oauth)
	set  func(string) error // writes the rewritten text back
}

// blocked is why a request may not leave.
type blocked struct {
	reason string
	queue  bool // an approval could allow it (§8)
	real   bool // a known value in clear
	id     string
	typ    marker.Type // of the known value in clear
	pos    Position
	// missing: the client is told that there is no such thing (refuseClosed).
	missing bool
}

// prepare checks the request about to leave (out, a copy of the client's,
// and its body) and de-redacts its markers in place (§6). It returns the
// body to send, or why the request is blocked.
func (h *handler) prepare(out *http.Request, body []byte) ([]byte, *blocked) {
	// A request signed with a key's marker is checked as it came, before
	// anything of it changes, and signed with the key as it leaves.
	signed, body, blk := h.sigV4Open(out, body)
	if blk != nil {
		return nil, blk
	}
	if h.e.cfg.Strict {
		jsonOnly(out.Header)
	}
	body, blk = h.kubeProtobuf(out, body)
	if blk != nil {
		return nil, blk
	}
	if body, blk = h.helmWrite(out, body); blk != nil {
		return nil, blk
	}
	body = h.standinMarkers(out, body)
	body, assertions, blk := h.signAssertions(out, body)
	if blk != nil {
		return nil, blk
	}
	parts := []*part{
		{pos: PosURL, text: out.URL.EscapedPath(), esc: escPath, set: func(s string) error {
			p, err := url.PathUnescape(s)
			if err != nil {
				return err
			}
			out.URL.Path, out.URL.RawPath = p, s
			return nil
		}},
		{pos: PosURL, text: out.URL.RawQuery, esc: escQuery, set: func(s string) error { out.URL.RawQuery = s; return nil }},
	}
	for k, vs := range out.Header {
		for i, v := range vs {
			pos := PosHeader
			if authHeaders[strings.ToLower(k)] {
				pos = PosAuth
			}
			if creds, ok := basicCredentials(k, v); ok {
				// Basic auth hides markers in base64 (git, curl user:pass@host).
				parts = append(parts, &part{pos: PosAuth, text: creds, esc: escHeader, set: func(s string) error {
					vs[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(s))
					return nil
				}})
				continue
			}
			parts = append(parts, &part{pos: pos, text: v, esc: escHeader, set: func(s string) error { vs[i] = s; return nil }})
		}
	}
	if h.e.cfg.Strict {
		// Header names carry data too; they are checked, never rewritten.
		for k := range out.Header {
			// HTTP changes a name's case, so a value in one isn't matched
			// as it was sent: a secret-shaped name is refused outright.
			if secretShaped(k) {
				return nil, &blocked{reason: "a header name shaped like a secret", real: true, pos: PosHeader}
			}
			parts = append(parts, &part{pos: PosHeader, text: k, esc: escNone, set: func(string) error { return errors.New("header name") }})
		}
	}
	parts = append(parts, &part{pos: PosBody, text: string(body), esc: bodyEscaping(out.Header.Get("Content-Type"), body), form: isForm(out.Header),
		set: func(s string) error { body = []byte(s); return nil }})

	// Real values first, on the request as the client wrote it. Strict: the
	// sandbox holds no real value, so one in clear is a guess or a leak; it
	// goes on as its marker, which then resolves only where it is bound.
	// What can't be rewritten (a binary body, a header name) is refused.
	for _, p := range parts {
		if h.e.cfg.Strict && p.esc != escNone {
			s, hits := h.e.cfg.Engine.MaskSent(p.text)
			if len(hits) == 0 {
				continue
			}
			for _, hit := range hits {
				h.e.cfg.Alarms.Raise(alarm.Event{Severity: alarm.InClear(hit.Type), Face: "egress", Kind: "known value in clear in a request to a service", MarkerID: hit.ID,
					Type: string(hit.Type), Dest: h.d.Host, Detail: hit.Sent()})
			}
			if err := p.set(s); err != nil {
				return nil, &blocked{reason: "the request could not be rewritten"}
			}
			p.text = s
			continue
		}
		if b := h.checkReal(p); b != nil {
			return nil, b
		}
	}
	for _, p := range parts {
		s, b := h.deRedact(p)
		if b != nil {
			return nil, b
		}
		if s != p.text {
			if err := p.set(s); err != nil {
				return nil, &blocked{reason: "the request could not be rewritten"}
			}
		}
	}
	// Assertions are placed first: a SigV4 signature covers the final body.
	body = placeAssertions(out, body, assertions)
	if signed != nil {
		if blk := h.sigV4Close(out, body, signed); blk != nil {
			return nil, blk
		}
	}
	return body, nil
}

// jsonOnly takes binary encodings out of what the client accepts: a
// protobuf response can't be redacted, and a server that speaks both
// (Kubernetes) then answers in JSON.
func jsonOnly(hdr http.Header) {
	accept := hdr.Values("Accept")
	if len(accept) == 0 {
		return
	}
	var kept []string
	for _, v := range accept {
		for _, r := range strings.Split(v, ",") {
			if !strings.Contains(strings.ToLower(r), "protobuf") {
				kept = append(kept, strings.TrimSpace(r))
			}
		}
	}
	if len(kept) == 0 {
		kept = []string{"application/json"}
	}
	hdr.Set("Accept", strings.Join(kept, ", "))
}

func basicCredentials(k, v string) (string, bool) {
	if !strings.EqualFold(k, "Authorization") || len(v) < 6 || !strings.EqualFold(v[:6], "basic ") {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:]))
	if err != nil {
		return "", false
	}
	return string(b), true
}

func bodyEscaping(contentType string, body []byte) escaping {
	mt, _, _ := mime.ParseMediaType(contentType)
	switch {
	case mt == "application/json" || strings.HasSuffix(mt, "+json") || strings.HasPrefix(mt, "application/x-amz-json-"):
		return escJSON
	case mt == "application/x-www-form-urlencoded":
		return escQuery
	case strings.HasSuffix(mt, "+yaml"): // server-side apply's application/apply-patch+yaml
		return escText
	case isText(contentType, body[:min(len(body), 512)]):
		return escText
	}
	return escNone
}

// checkReal blocks a known value in real form unless the rules allow it
// there (§3.3, §9).
func (h *handler) checkReal(p *part) *blocked {
	for _, hit := range h.e.cfg.Engine.SentHits(p.text) {
		e, ok := h.e.cfg.Store.Facts(hit.ID)
		if !ok {
			continue
		}
		v := h.rules.real(e, h.d.Host, p.pos)
		h.logDecision("real value in request", hit.ID, e.Type, p.pos, v)
		if !v.allow {
			return &blocked{reason: v.reason, queue: v.queue, real: true, id: hit.ID, typ: e.Type, pos: p.pos}
		}
	}
	return nil
}

// deRedact replaces the registered markers in p, and their stand-ins, with
// their values, where the rules allow it.
func (h *handler) deRedact(p *part) (string, *blocked) {
	text := p.text
	if p.pos == PosBody {
		var blk *blocked
		if text, blk = h.deRedactB64(p); blk != nil {
			return "", blk
		}
	}
	// The cut text is a marker with no value: it stays where a marker
	// would be de-redacted, and is refused where one would be.
	if strings.Contains(text, detect.CutText) {
		if v := h.rules.marker(store.Entry{Type: marker.Token}, h.d.Host, p.pos); !v.allow {
			return "", &blocked{reason: "a value too large to redact (" + detect.CutText + ") can't be sent here: " + v.reason, pos: p.pos}
		}
	}
	ms := standin.FindAll(h.e.cfg.Store, text)
	if len(ms) == 0 {
		return text, nil
	}
	var oauth [][2]int
	if p.form {
		oauth = formSpans(text, oauthFields)
	}
	var b strings.Builder
	last := 0
	for _, m := range ms {
		if !h.e.cfg.Store.Registered(m.ID) {
			continue // marker-shaped text, not a marker (D-80)
		}
		e, blk := h.issued(m, "marker not issued in this container")
		if blk != nil {
			return "", blk
		}
		v := h.rules.marker(e, h.d.Host, p.pos)
		if slices.ContainsFunc(oauth, func(s [2]int) bool { return s[0] <= m.Start && m.End <= s[1] }) {
			v = h.rules.oauth(e, h.d.Host)
		}
		h.logDecision("marker in request", m.ID, e.Type, p.pos, v)
		if !v.allow {
			return "", &blocked{reason: v.reason, queue: v.queue, id: m.ID, pos: p.pos}
		}
		real := h.sentAs(e, text, m.Start, m.End, p.esc)
		if p.esc != escQuery && p.esc != escPath { // a URL within the text: these two escape it
			real = standin.Spelled(text[m.Start:m.End], real)
		}
		val, ok := escape(real, p.esc)
		if !ok {
			return "", errUnplaceable
		}
		if p.esc == escPath && learnedInURL(e) {
			val = escapePath(e.Value)
		}
		h.sent(e, text, m.Start, m.End)
		b.WriteString(text[last:m.Start])
		b.WriteString(val)
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String(), nil
}

// isForm reports whether a request's body is a form (OAuth's requests are).
func isForm(hdr http.Header) bool {
	mt, _, _ := mime.ParseMediaType(hdr.Get("Content-Type"))
	return mt == "application/x-www-form-urlencoded"
}

// formSpans returns where the values of the fields named in names stand in
// form, a form body.
func formSpans(form string, names map[string]bool) [][2]int {
	var spans [][2]int
	off := 0
	for _, kv := range strings.Split(form, "&") {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			if k, err := url.QueryUnescape(kv[:i]); err == nil && names[k] {
				spans = append(spans, [2]int{off + i + 1, off + len(kv)})
			}
		}
		off += len(kv) + 1
	}
	return spans
}

// sentAs returns e's value as a server has to get it where text[s:end] has its marker: as
// a program reads it (store.Entry.AsRead), or in the password of a URL with the escapes
// that one has there (detect.Spellings). What esc adds comes on top of them (escape).
func (h *handler) sentAs(e store.Entry, text string, s, end int, esc escaping) string {
	times := detect.InURL(text, s, end)
	if times == 0 {
		return e.AsRead()
	}
	if times > 1 && (esc == escQuery || esc == escPath) {
		times-- // the escapes of the query that the URL is in are esc's
	}
	return detect.Spellings(h.e.cfg.Store, e, times)[0]
}

// learnedInURL reports whether e's value was taken out of a URL by a rule
// that reads URLs (slack-webhook, secret-heavy-url): a "/" in it is then
// the path's own, not a character of a token.
func learnedInURL(e store.Entry) bool {
	return strings.HasSuffix(e.Rule, "-webhook") || strings.HasSuffix(e.Rule, "-url")
}

// escapePath escapes v as the part of a URL path it is: each segment
// escaped, the "/" between them kept.
func escapePath(v string) string {
	segs := strings.Split(v, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// deRedactB64 puts real values back into the base64 runs of a request body
// whose decoded text holds markers, such as a Kubernetes Secret's data as
// the sandbox has it: decoded, each marker replaced, and encoded again as
// the run was. A run inside a run is resolved too, one level down and no
// further: a pull secret's .dockerconfigjson holds "auth", base64 of
// user:password again. Values go back only as approved (rules.b64): the
// host's own values by the host's approval, any other by its own;
// otherwise the request is refused and the approval queued.
func (h *handler) deRedactB64(p *part) (string, *blocked) {
	if p.esc == escNone {
		return p.text, nil
	}
	return h.putBackB64(p.text, p.esc, b64Depth)
}

// b64Depth is how many levels of base64 a marker in a request body is
// looked for under.
const b64Depth = 2

// nestedMarkerB64 are the pieces every base64 of base64 of a marker holds:
// detect's test (MayHoldB64Marker) one level up.
var nestedMarkerB64 = func() (out []string) {
	for _, m := range detect.MarkerB64 {
		for k := range 3 {
			enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", k) + m))
			out = append(out, enc[(8*k+5)/6:8*(k+len(m))/6])
		}
	}
	return out
}()

// mayHoldB64Marker reports whether text may hold a marker under base64, up
// to depth levels of it.
func mayHoldB64Marker(text string, depth int) bool {
	return detect.MayHoldB64Marker(text) || depth > 1 && slices.ContainsFunc(nestedMarkerB64, func(m string) bool { return strings.Contains(text, m) })
}

// putBackB64 is deRedactB64 for text, written back as esc, to depth levels
// of base64.
func (h *handler) putBackB64(text string, esc escaping, depth int) (string, *blocked) {
	if !mayHoldB64Marker(text, depth) {
		return text, nil
	}
	var b strings.Builder
	last := 0
	whole := standin.FindAll(h.e.cfg.Store, text)
	for _, r := range detect.B64Runs(text) {
		if slices.ContainsFunc(whole, func(m marker.Match) bool { return m.Start <= r.Start && r.End <= m.End }) {
			continue // a part of a JWT's stand-in, which is put back whole
		}
		dec := string(r.Decoded)
		changed := false
		if depth > 1 {
			// The runs inside first: base64 holds no "_", so what is put
			// back there is never read as a marker below.
			in, blk := h.putBackB64(dec, escText, depth-1)
			if blk != nil {
				return "", blk
			}
			dec, changed = in, in != dec
		}
		if strings.Contains(dec, detect.CutText) {
			// Its real value can't be put back in its place.
			return "", &blocked{reason: "a value too large to redact (" + detect.CutText + ") can't be written back", pos: PosBodyB64}
		}
		var db strings.Builder
		dl := 0
		for _, m := range standin.FindAll(h.e.cfg.Store, dec) {
			if !h.e.cfg.Store.Registered(m.ID) {
				continue
			}
			e, blk := h.issued(m, "marker not issued in this container")
			if blk == nil {
				blk = h.allowB64("marker in request (base64)", e)
			}
			if blk != nil {
				return "", blk
			}
			h.resolveSwept(e)
			h.sent(e, dec, m.Start, m.End)
			db.WriteString(dec[dl:m.Start])
			db.WriteString(standin.Spelled(dec[m.Start:m.End], h.sentAs(e, dec, m.Start, m.End, escText)))
			dl, changed = m.End, true
		}
		if !changed {
			continue
		}
		db.WriteString(dec[dl:])
		val, ok := escape(detect.B64Like(text[r.Start:r.End]).EncodeToString([]byte(db.String())), esc)
		if !ok {
			return "", errUnplaceable
		}
		b.WriteString(text[last:r.Start])
		b.WriteString(val)
		last = r.End
	}
	if last == 0 {
		return text, nil
	}
	b.WriteString(text[last:])
	return b.String(), nil
}

// issued returns the value that m stands for, or a block for reason if it was not issued
// in this container.
func (h *handler) issued(m marker.Match, reason string) (store.Entry, *blocked) {
	e, ok := h.e.cfg.Store.InScope(m.ID)
	if !ok || e.Type != m.Type {
		h.e.cfg.Log.Warn("request blocked", "reason", "marker not issued in this container", "marker_id", m.ID)
		return e, &blocked{reason: reason}
	}
	return e, nil
}

// ownValue reports whether e is the host's own value: first learned from its responses
// (one seen there only later keeps its first origin), or bound to it.
func (h *handler) ownValue(e store.Entry) bool {
	return e.Source == store.SourceResponse && e.Ref == h.d.Host || h.e.cfg.Store.BoundHost(e.ID, h.d.Host)
}

// allowB64 decides whether e's marker, found in base64, is put back (rules.b64); what
// says where, for the log. The approval asked for is the host's for its own values, the
// marker's for any other.
func (h *handler) allowB64(what string, e store.Entry) *blocked {
	own := h.ownValue(e)
	v := h.rules.b64(e, h.d.Host, own)
	h.logDecision(what, e.ID, e.Type, PosBody, v)
	if v.allow {
		return nil
	}
	blk := &blocked{reason: v.reason, queue: v.queue, pos: PosBodyB64}
	if !own {
		blk.id = e.ID
	}
	return blk
}

var errUnplaceable = &blocked{reason: "the value can't be placed in this field safely"}

func escape(v string, esc escaping) (string, bool) {
	switch esc {
	case escHeader:
		for _, c := range []byte(v) {
			if (c < 0x20 && c != '\t') || c == 0x7f {
				return "", false
			}
		}
		return v, true
	case escPath:
		return url.PathEscape(v), true
	case escQuery:
		return url.QueryEscape(v), true
	case escJSON:
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return string(b[1 : len(b)-1]), true
	case escNone:
		return "", false // a binary body can't be rewritten safely
	}
	return v, true
}

// logDecision records a rule decision: marker ID, type and position, never
// a value (N2). A marker put back is in the audit trail too, and a request
// that got a value so isn't sent on (sendsOn).
func (h *handler) logDecision(what, id string, t marker.Type, pos Position, v verdict) {
	h.valued = h.valued || v.allow
	attrs := []any{"marker_id", id, "type", string(t), "position", pos.String(), "host_sha256", hashed(h.d.Host)}
	if v.allow && strings.HasPrefix(what, "marker in request") {
		host := h.d.Host
		if h.d.Marker {
			host = h.d.Asked
		}
		h.e.cfg.Audit.Record(audit.Event{Event: audit.Swapped, Face: "egress", Host: host, Port: h.d.Port, MarkerID: id,
			Type: string(t), Position: pos.String()})
	}
	switch {
	case !v.allow:
		h.e.cfg.Log.Warn(what+": blocked", append(attrs, "reason", v.reason, "approval", v.queue)...)
	case v.warn:
		h.e.cfg.Log.Warn("marker de-redacted", append(attrs, "note", "into a request body")...)
	case what == "marker in request":
		h.e.cfg.Log.Info("marker de-redacted", attrs...)
	}
}

// shownKey returns what the sandbox gets for e in an answer: a key's stand-in, so that a
// program that sent it finds it again, else the marker.
func (h *handler) shownKey(e store.Entry) string {
	if a, ok := standin.OfKey(h.e.cfg.Store, e.ID); ok {
		return a
	}
	return e.Marker()
}

// resolveSwept adds a value put back to those its response is swept for. An
// Unmatched value is an ordinary word, and taken out as one (sent), but a
// known value inside it is swept as itself.
func (h *handler) resolveSwept(e store.Entry) {
	for _, e := range h.forms(e) {
		if !e.Unmatched {
			h.resolved = append(h.resolved, resolvedValue{value: e.Value, marker: h.shownKey(e)})
			continue
		}
		for _, hit := range h.e.cfg.Engine.KnownHits(e.Value) {
			if in, ok := h.e.cfg.Store.Lookup(hit.ID); ok && !in.Unmatched {
				h.resolved = append(h.resolved, resolvedValue{value: in.Value, marker: h.shownKey(in)})
			}
		}
	}
}

// forms returns e, and the same password as the store has it besides: with the escapes of a
// URL, or without (store.ReadAs). A server that got one can answer with another.
func (h *handler) forms(e store.Entry) []store.Entry {
	out := []store.Entry{e}
	for _, id := range h.e.cfg.Store.Alike(e.ID)[1:] {
		if f, ok := h.e.cfg.Store.Lookup(id); ok {
			out = append(out, f)
		}
	}
	if v := e.AsRead(); len(out) == 1 && v != e.Value { // from before the store knew them for one
		read := e
		read.Value = v
		out = append(out, read)
	}
	return out
}
