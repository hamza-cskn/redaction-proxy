package egress

import (
	"errors"
	"net/http"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/gitpack"
	"redactproxy/internal/standin"
	"redactproxy/internal/unpack"
)

// isPush reports whether r is a git smart-HTTP push.
func isPush(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-receive-pack")
}

var errPushRefused = errors.New("egress: push refused")

// checkPush unpacks what a push sends and blocks it if any object holds a
// registered marker — a push can't be de-redacted, its objects are
// content-hashed (§3.3, D-36) — or a known value the rules don't let leave.
func (h *handler) checkPush(r *http.Request, body []byte) *blocked {
	pack, err := gitpack.ReceivePackData(body)
	if err != nil {
		return &blocked{reason: "the push could not be parsed for scanning"}
	}
	if len(pack) == 0 {
		return nil // only deletes refs
	}
	var b *blocked
	var obj []byte
	cur := -1
	check := func() error {
		if cur >= 0 {
			if b = h.checkObject(string(obj)); b != nil {
				return errPushRefused
			}
		}
		return nil
	}
	err = h.e.unpack(r.Context(), unpack.KindPack, pack, func(c unpack.Chunk) error {
		if c.Member != cur {
			if err := check(); err != nil {
				return err
			}
			cur, obj = c.Member, obj[:0]
		}
		obj = append(obj, c.Data...)
		return nil
	})
	if err == nil {
		err = check()
	}
	if b != nil {
		return b
	}
	if err != nil {
		return &blocked{reason: "the push could not be unpacked for scanning"}
	}
	return nil
}

func (h *handler) checkObject(text string) *blocked {
	if strings.Contains(text, detect.CutText) {
		h.e.cfg.Log.Warn("push blocked", "reason", "cut text in pushed content", "host_sha256", hashed(h.d.Host))
		return &blocked{reason: "pushes containing markers are blocked: replace the marker with the real value in the sandbox, or remove it"}
	}
	for _, m := range standin.FindAll(h.e.cfg.Store, text) {
		if h.e.cfg.Store.Registered(m.ID) {
			h.e.cfg.Log.Warn("push blocked", "reason", "marker in pushed content", "marker_id", m.ID,
				"type", string(m.Type), "host_sha256", hashed(h.d.Host))
			return &blocked{reason: "pushes containing markers are blocked: replace the marker with the real value in the sandbox, or remove it"}
		}
	}
	for _, hit := range h.e.cfg.Engine.KnownHits(text) {
		e, ok := h.e.cfg.Store.Lookup(hit.ID)
		if !ok {
			continue
		}
		if v := h.rules.real(e, h.d.Host, PosBody); !v.allow {
			h.e.cfg.Log.Warn("push blocked", "reason", v.reason, "marker_id", hit.ID, "type", string(e.Type),
				"host_sha256", hashed(h.d.Host))
			return &blocked{reason: v.reason, queue: v.queue, id: hit.ID, pos: PosBody}
		}
	}
	return nil
}
