package egress

import (
	"net/http"

	"redactproxy/internal/marker"
)

// checkRequest returns why a request may not leave, or "".
//
// A known secret in real form means it slipped through: the sandbox holds
// it only as a marker (§3.3). A registered marker would need de-redaction,
// and until the §6 rules decide where that is allowed, a request carrying
// one is refused (fail closed).
func (h *handler) checkRequest(r *http.Request, body []byte) string {
	texts := []string{r.URL.RequestURI(), string(body)}
	if r.URL.User != nil {
		texts = append(texts, r.URL.User.String())
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			texts = append(texts, k+": "+v)
		}
	}
	for _, t := range texts {
		if hits := h.e.cfg.Engine.KnownHits(t); len(hits) > 0 {
			h.e.cfg.Log.Warn("known value in request", "type", string(hits[0].Type), "marker_id", hits[0].ID,
				"host_sha256", hashed(h.d.Host))
			return "a redacted value would leave in real form"
		}
		for _, m := range marker.FindAll(t) {
			if h.e.cfg.Store.Registered(m.ID) {
				return "markers in requests are not de-redacted yet"
			}
		}
	}
	return ""
}
