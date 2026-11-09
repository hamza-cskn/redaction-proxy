package egress

import (
	"bytes"
	"errors"
	"net/http"
	"strings"

	"redactproxy/internal/gitpack"
	"redactproxy/internal/marker"
)

// isPush reports whether r is a git smart-HTTP push.
func isPush(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-receive-pack")
}

var errPushRefused = errors.New("egress: push refused")

// checkPush unpacks what a push sends and blocks it if any object holds a
// registered marker — a push can't be de-redacted, its objects are
// content-hashed (§3.3, D-36) — or a known value the rules don't let leave.
func (h *handler) checkPush(body []byte) *blocked {
	pack, err := gitpack.ReceivePackData(body)
	if err != nil {
		return &blocked{reason: "the push could not be parsed for scanning"}
	}
	if len(pack) == 0 {
		return nil // only deletes refs
	}
	var b *blocked
	err = gitpack.Scan(bytes.NewReader(pack), gitpack.Limits{}, func(o gitpack.Object) error {
		text := string(o.Data)
		for _, m := range marker.FindAll(text) {
			if h.e.cfg.Store.Registered(m.ID) {
				h.e.cfg.Log.Warn("push blocked", "reason", "marker in pushed content", "marker_id", m.ID,
					"type", string(m.Type), "host_sha256", hashed(h.d.Host))
				b = &blocked{reason: "pushes containing markers are blocked: replace the marker with the real value in the sandbox, or remove it"}
				return errPushRefused
			}
		}
		for _, hit := range h.e.cfg.Engine.KnownHits(text) {
			e, ok := h.e.cfg.Store.Lookup(hit.ID)
			if !ok {
				continue
			}
			v := h.rules.real(e, h.d.Host, PosBody)
			if !v.allow {
				h.e.cfg.Log.Warn("push blocked", "reason", v.reason, "marker_id", hit.ID, "type", string(e.Type),
					"host_sha256", hashed(h.d.Host))
				b = &blocked{reason: v.reason, queue: v.queue, id: hit.ID, pos: PosBody}
				return errPushRefused
			}
		}
		return nil
	})
	if b != nil {
		return b
	}
	if err != nil {
		return &blocked{reason: "the push could not be unpacked for scanning"}
	}
	return nil
}
