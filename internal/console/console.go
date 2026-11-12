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
)

// Prefix is the console's path prefix on the host-facing listener.
const Prefix = "/__redactproxy/"

// Handler serves the console.
type Handler struct {
	Token  string
	Alarms *alarm.Bus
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
