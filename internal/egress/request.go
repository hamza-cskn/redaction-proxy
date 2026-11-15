package egress

import (
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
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
	set  func(string) error // writes the rewritten text back
}

// blocked is why a request may not leave.
type blocked struct {
	reason string
	queue  bool // an approval could allow it (§8)
	id     string
	pos    Position
}

// prepare checks the request about to leave (out, a copy of the client's,
// and its body) and de-redacts its markers in place (§6). It returns the
// body to send, or why the request is blocked.
func (h *handler) prepare(out *http.Request, body []byte) ([]byte, *blocked) {
	var parts []*part
	parts = append(parts,
		&part{pos: PosURL, text: out.URL.EscapedPath(), esc: escPath, set: func(s string) error {
			p, err := url.PathUnescape(s)
			if err != nil {
				return err
			}
			out.URL.Path, out.URL.RawPath = p, s
			return nil
		}},
		&part{pos: PosURL, text: out.URL.RawQuery, esc: escQuery, set: func(s string) error { out.URL.RawQuery = s; return nil }},
	)
	for k, vs := range out.Header {
		for i, v := range vs {
			vs, i := vs, i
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
	parts = append(parts, &part{pos: PosBody, text: string(body), esc: bodyEscaping(out.Header.Get("Content-Type"), body),
		set: func(s string) error { body = []byte(s); return nil }})

	// Real values first, on the request as the client wrote it.
	for _, p := range parts {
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
	return body, nil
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
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return escJSON
	case mt == "application/x-www-form-urlencoded":
		return escQuery
	case isText(contentType, body[:min(len(body), 512)]):
		return escText
	}
	return escNone
}

// checkReal blocks a known value in real form unless the rules allow it
// there (§3.3, §9).
func (h *handler) checkReal(p *part) *blocked {
	for _, hit := range h.e.cfg.Engine.KnownHits(p.text) {
		e, ok := h.e.cfg.Store.Lookup(hit.ID)
		if !ok {
			continue
		}
		v := h.rules.real(e, h.d.Host, p.pos)
		h.logDecision("real value in request", hit.ID, e.Type, p.pos, v)
		if !v.allow {
			return &blocked{reason: v.reason, queue: v.queue, id: hit.ID, pos: p.pos}
		}
	}
	return nil
}

// deRedact replaces the registered markers in p with their values, where the
// rules allow it.
func (h *handler) deRedact(p *part) (string, *blocked) {
	text, blk := h.deRedactB64(p)
	if blk != nil {
		return "", blk
	}
	ms := marker.FindAll(text)
	if len(ms) == 0 {
		return text, nil
	}
	var b strings.Builder
	last := 0
	for _, m := range ms {
		if !h.e.cfg.Store.Registered(m.ID) {
			continue // marker-shaped text, not a marker (D-80)
		}
		e, ok := h.e.cfg.Store.InScope(m.ID)
		if !ok || e.Type != m.Type {
			h.e.cfg.Log.Warn("request blocked", "reason", "marker not issued in this container", "marker_id", m.ID)
			return "", &blocked{reason: "marker not issued in this container"}
		}
		v := h.rules.marker(e, h.d.Host, p.pos)
		h.logDecision("marker in request", m.ID, e.Type, p.pos, v)
		if !v.allow {
			return "", &blocked{reason: v.reason, queue: v.queue, id: m.ID, pos: p.pos}
		}
		val, ok := escape(e.Value, p.esc)
		if !ok {
			return "", &blocked{reason: "the value can't be placed in this field safely"}
		}
		b.WriteString(text[last:m.Start])
		b.WriteString(val)
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String(), nil
}

// deRedactB64 puts real values back into the base64 runs of p whose
// decoded text holds markers, such as a Kubernetes Secret's data as the
// sandbox has it: decoded, each marker replaced under the same rules as a
// marker in clear, and encoded again as the run was.
func (h *handler) deRedactB64(p *part) (string, *blocked) {
	if p.esc == escNone {
		return p.text, nil
	}
	var b strings.Builder
	last := 0
	for _, r := range detect.B64Runs(p.text) {
		dec := string(r.Decoded)
		var db strings.Builder
		dl, n := 0, 0
		for _, m := range marker.FindAll(dec) {
			if !h.e.cfg.Store.Registered(m.ID) {
				continue
			}
			e, ok := h.e.cfg.Store.InScope(m.ID)
			if !ok || e.Type != m.Type {
				h.e.cfg.Log.Warn("request blocked", "reason", "marker not issued in this container", "marker_id", m.ID)
				return "", &blocked{reason: "marker not issued in this container"}
			}
			v := h.rules.marker(e, h.d.Host, p.pos)
			h.logDecision("marker in request (base64)", m.ID, e.Type, p.pos, v)
			if !v.allow {
				return "", &blocked{reason: v.reason, queue: v.queue, id: m.ID, pos: p.pos}
			}
			db.WriteString(dec[dl:m.Start])
			db.WriteString(e.Value)
			dl, n = m.End, n+1
		}
		if n == 0 {
			continue
		}
		db.WriteString(dec[dl:])
		val, ok := escape(detect.B64Like(p.text[r.Start:r.End]).EncodeToString([]byte(db.String())), p.esc)
		if !ok {
			return "", &blocked{reason: "the value can't be placed in this field safely"}
		}
		b.WriteString(p.text[last:r.Start])
		b.WriteString(val)
		last = r.End
	}
	if last == 0 {
		return p.text, nil
	}
	b.WriteString(p.text[last:])
	return b.String(), nil
}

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
// a value (N2).
func (h *handler) logDecision(what, id string, t marker.Type, pos Position, v verdict) {
	attrs := []any{"marker_id", id, "type", string(t), "position", pos.String(), "host_sha256", hashed(h.d.Host)}
	switch {
	case !v.allow:
		h.e.cfg.Log.Warn(what+": blocked", append(attrs, "reason", v.reason, "approval", v.queue)...)
	case v.warn:
		h.e.cfg.Log.Warn("marker de-redacted", append(attrs, "note", "into a request body")...)
	case what == "marker in request":
		h.e.cfg.Log.Info("marker de-redacted", attrs...)
	}
}
