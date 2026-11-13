// Package console is the proxy's out-of-band channel to the user (brief
// §5.1): the launcher's terminal reads alarms from it and sends the user's
// decisions back. It shares the host-facing listener with the UI face under
// Prefix, behind a token of its own that the TUI never has.
package console

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/store"
)

// Prefix is the console's path prefix on the host-facing listener.
const Prefix = "/__redactproxy/"

// Handler serves the console.
type Handler struct {
	Token  string
	Alarms *alarm.Bus
	// Approvals are the blocked de-redactions the user may allow (§8),
	// decided during the session: the proxy is the store's only writer.
	Approvals Approvals
}

// Approvals is the store's approval queue.
type Approvals interface {
	Pending() []store.Approval
	Decide(i int, approve bool) error
	Exempt(id string) error
	Flush() error
}

// Authorized reports whether r carries the console token.
func (h *Handler) Authorized(r *http.Request) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && h.Token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(h.Token)) == 1
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.Authorized(r) {
		http.Error(w, "redaction proxy: console token required", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case Prefix + "events":
		h.events(w, r)
	case Prefix + "resume":
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		h.Alarms.Resume()
		w.WriteHeader(http.StatusNoContent)
	case Prefix + "approvals":
		if h.Approvals == nil {
			json.NewEncoder(w).Encode([]store.Approval{})
			return
		}
		json.NewEncoder(w).Encode(h.Approvals.Pending())
	case Prefix + "decide":
		if r.Method != http.MethodPost || h.Approvals == nil {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		verdict := r.URL.Query().Get("verdict")
		if err != nil || (verdict != "approve" && verdict != "deny") {
			http.Error(w, "want ?n=N&verdict=approve|deny", http.StatusBadRequest)
			return
		}
		if err := h.Approvals.Decide(n, verdict == "approve"); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		h.Approvals.Flush()
		w.WriteHeader(http.StatusNoContent)
	case Prefix + "exempt":
		if r.Method != http.MethodPost || h.Approvals == nil {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if err := h.Approvals.Exempt(r.URL.Query().Get("id")); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		h.Approvals.Flush()
		w.WriteHeader(http.StatusNoContent)
	case Prefix + "status":
		json.NewEncoder(w).Encode(map[string]any{"frozen": h.Alarms.Frozen()})
	default:
		http.NotFound(w, r)
	}
}

// events streams the kept events after ?after=N, then new ones, as SSE.
func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	live, stop := h.Alarms.Subscribe()
	defer stop()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	send := func(e alarm.Event) {
		b, _ := json.Marshal(e)
		fmt.Fprintf(w, "data: %s\n\n", b)
	}
	last := after
	for _, e := range h.Alarms.Recent(after) {
		send(e)
		last = e.Seq
	}
	fl.Flush()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-live:
			if e.Seq > last {
				send(e)
				last = e.Seq
				fl.Flush()
			}
		case <-tick.C:
			fmt.Fprint(w, ": heartbeat\n\n")
			fl.Flush()
		}
	}
}
