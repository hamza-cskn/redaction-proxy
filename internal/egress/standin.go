package egress

import (
	"net/http"

	"redactproxy/internal/scrub"
)

// standinMarkers returns body with each certificate or key stand-in in it,
// PEM or base64 of it, as the marker of the real value
// (scrub.StandinMarkers): what the sandbox read from a file as a stand-in
// then goes back as any marker in a body does, by the user's approval. A
// binary body is left alone.
func (h *handler) standinMarkers(out *http.Request, body []byte) []byte {
	if bodyEscaping(out.Header.Get("Content-Type"), body) == escNone {
		return body
	}
	if s := scrub.StandinMarkers(h.e.cfg.Store, string(body)); s != string(body) {
		return []byte(s)
	}
	return body
}

// holdsStandin reports whether body, text or not, holds a stand-in in PEM
// that stands for a value.
func (h *handler) holdsStandin(body []byte) bool {
	return scrub.StandinMarkers(h.e.cfg.Store, string(body)) != string(body)
}
