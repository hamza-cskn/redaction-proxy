// Package console is the proxy's out-of-band channel to the user (brief
// §5.1): the launcher's terminal reads alarms from it and sends the user's
// decisions back. It shares the host-facing listener with the UI face under
// Prefix, behind a token of its own that the TUI never has.
package console

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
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
	// Declared are the values of the declared-secrets file: the user said
	// these are secrets, so none is exempted here.
	Declared []string
	// Allow adds an entry to the policy's allow list for as long as the
	// proxy runs; nil: there is no gateway.
	Allow func(entry string) error
	// Numbered is the allow entry of a blocked stand-in the console was
	// told under number n, and the ID of the value it stands for; nil:
	// there is no gateway.
	Numbered func(n int) (entry, id string, ok bool)
}

// Approvals is the store: its approval queue, and the values the console's
// events are about.
type Approvals interface {
	Pending() []store.Approval
	DecideNumber(n int, approve bool) error
	Exempt(id string) error
	Lookup(id string) (store.Entry, bool)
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
		if err := h.Approvals.DecideNumber(n, verdict == "approve"); err != nil {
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
		e, ok := h.entry(r)
		if !ok {
			http.Error(w, "no value with that number or marker ID", http.StatusNotFound)
			return
		}
		if slices.Contains(h.Declared, e.Value) {
			http.Error(w, "you declared this value a secret: take it out of the -declared-file and start again", http.StatusForbidden)
			return
		}
		if err := h.Approvals.Exempt(e.ID); err != nil {
			http.Error(w, strings.TrimPrefix(err.Error(), "store: "), http.StatusForbidden)
			return
		}
		h.Approvals.Flush()
		w.WriteHeader(http.StatusNoContent)
	case Prefix + "alarms":
		// The kept events about a value the store still holds, each with
		// its count. A request for approval is in the list of those.
		out := []alarm.Event{}
		for _, e := range h.Alarms.Recent(0) {
			if e = h.withOrigin(e); e.Origin != "" && e.Approval == nil {
				out = append(out, e)
			}
		}
		json.NewEncoder(w).Encode(out)
	case Prefix + "value":
		// The one way a value reaches the console: the user asked for it.
		if r.URL.Query().Has("allow") {
			entry, id, ok := h.numbered(r.URL.Query().Get("allow"))
			if !ok {
				http.Error(w, "no blocked destination with that number", http.StatusNotFound)
				return
			}
			v := Value{Value: entry}
			if h.Approvals != nil {
				if e, ok := h.Approvals.Lookup(id); ok {
					v.Type, v.Origin = string(e.Type), Origin(e)
				}
			}
			json.NewEncoder(w).Encode(v)
			return
		}
		if h.Approvals == nil {
			http.NotFound(w, r)
			return
		}
		e, ok := h.entry(r)
		if !ok {
			http.Error(w, "no value with that number or marker ID", http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(Value{Type: string(e.Type), Origin: Origin(e), Value: e.Value})
	case Prefix + "allow":
		if r.Method != http.MethodPost || h.Allow == nil {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		// ?n= a blocked stand-in's number: its real entry, which the
		// answer holds, as the console was not told it.
		if r.URL.Query().Has("n") {
			entry, _, ok := h.numbered(r.URL.Query().Get("n"))
			if !ok {
				http.Error(w, "no blocked destination with that number", http.StatusNotFound)
				return
			}
			if err := h.Allow(entry); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			io.WriteString(w, entry)
			return
		}
		if err := h.Allow(r.URL.Query().Get("entry")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case Prefix + "status":
		json.NewEncoder(w).Encode(map[string]any{"frozen": h.Alarms.Frozen(), "seq": h.Alarms.Seq()})
	default:
		http.NotFound(w, r)
	}
}

// Value is what the console is told of one value when the user asks to
// see it.
type Value struct {
	Type   string `json:"type"`
	Origin string `json:"origin"`
	Value  string `json:"value"`
}

// entry is the value a request names: ?id= a marker ID, ?n= the number of
// a kept event that is about a value, ?approval= the number of a waiting
// request.
func (h *Handler) entry(r *http.Request) (store.Entry, bool) {
	q := r.URL.Query()
	id := q.Get("id")
	if n, err := strconv.ParseUint(q.Get("n"), 10, 64); err == nil {
		for _, e := range h.Alarms.Recent(0) {
			if e.Seq == n {
				id = e.MarkerID
			}
		}
	}
	if n, err := strconv.Atoi(q.Get("approval")); err == nil {
		for _, a := range h.Approvals.Pending() {
			if a.N == n {
				id = a.ID
			}
		}
	}
	if id == "" {
		return store.Entry{}, false
	}
	return h.Approvals.Lookup(id)
}

// numbered is the allow entry of the blocked stand-in numbered s.
func (h *Handler) numbered(s string) (entry, id string, ok bool) {
	n, err := strconv.Atoi(s)
	if err != nil || h.Numbered == nil {
		return "", "", false
	}
	return h.Numbered(n)
}

// Origin says where a value was first found, in the proxy's words around
// the file or host the store holds. It never holds the value.
func Origin(e store.Entry) string {
	rule := ""
	if e.Rule != "" {
		rule = ", by the rule " + e.Rule
	}
	switch {
	case e.Rule == "vendor-key":
		return "an LLM vendor's key from the launcher's environment"
	case e.Source == store.SourceFile && e.Ref == "declared":
		return "declared by you in the -declared-file, or found in the workspace by a launch of an earlier version"
	case e.Source == store.SourceFile && e.Ref == "git push":
		return "first found in a git push" + rule
	case e.Source == store.SourceFile && strings.HasPrefix(e.Ref, "env:"):
		return "first found in the environment variable " + e.Ref[len("env:"):] + rule
	case e.Source == store.SourceFile:
		return "first found in the file " + e.Ref + rule
	case e.Source == store.SourceResponse:
		return "first found in a response from " + e.Ref + rule
	case e.Source == store.SourceUser:
		return "first found in what you typed in the TUI" + rule
	}
	return "first found in what the sandbox sent (" + e.Ref + ")" + rule
}

// withOrigin fills in where the value of e was first found.
func (h *Handler) withOrigin(e alarm.Event) alarm.Event {
	if e.MarkerID != "" && h.Approvals != nil {
		if en, ok := h.Approvals.Lookup(e.MarkerID); ok {
			e.Origin = Origin(en)
		}
	}
	return e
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
		b, _ := json.Marshal(h.withOrigin(e))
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
