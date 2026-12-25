// Package console is the proxy's out-of-band channel to the user: the
// launcher's terminal reads alarms from it and sends the user's decisions back.
// It shares the host-facing listener with the UI face under Prefix, behind a
// token of its own that the TUI never has.
package console

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/database"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Prefix is the console's path prefix on the host-facing listener.
const Prefix = "/__redactproxy/"

// Handler serves the console.
type Handler struct {
	Token  string
	Alarms *alarm.Bus
	// Approvals are the blocked de-redactions the user may allow,
	// decided during the session: the proxy is the store's only writer.
	Approvals Approvals
	// File reads a file of the workspace, for what is said of a request
	// (Explain); nil: there is none.
	File File
	// Find finds markers and stand-ins in what the user types: a value may
	// be named by what the sandbox shows in its place.
	Find func(string) []marker.Match
	// Standin returns the stand-in of the key with a marker ID, if it has one: that
	// looks like a key too, so the console says that it is none.
	Standin func(id string) (string, bool)
	// Declared are the values of the declared-secrets file: the user said
	// these are secrets, so none is exempted here.
	Declared []string
	// Allow adds an entry to the policy's allow list for as long as the
	// proxy runs; nil: there is no gateway.
	Allow func(entry string) error
	// Databases are those that the user opened, and what the files name. An entry of one of
	// these opens it, and nothing else at that address; nil: there is no gateway.
	Databases *database.Book
	// Audit records the user's decisions.
	Audit *audit.Log
	// Unwritten says what the sandbox wrote that can't be written to the
	// project; nil: there is no projection.
	Unwritten func(context.Context) fsproj.Unwritten
}

// Approvals is the store: its approval queue, and the values the console's
// events are about.
type Approvals interface {
	Facts
	Denied() []store.Approval
	Allowed() []store.Approval
	DecideNumber(n int, approve bool) (store.Approval, error)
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
	switch path, _ := strings.CutPrefix(r.URL.Path, Prefix); path {
	case "events":
		h.events(w, r)
	case "resume":
		if posted(w, r, true) {
			h.Alarms.Resume()
			w.WriteHeader(http.StatusNoContent)
		}
	case "approvals":
		h.approvals(w, r)
	case "decide":
		if posted(w, r, h.Approvals != nil) {
			h.decide(w, r)
		}
	case "exempt":
		if posted(w, r, h.Approvals != nil) {
			h.exempt(w, r)
		}
	case "alarms":
		// The kept events about a value the store still holds, each with
		// its count. A request for approval is in the list of those.
		out := []alarm.Event{}
		for _, e := range h.Alarms.Recent(0) {
			if e = h.withOrigin(e); e.Origin != "" && e.Approval == nil {
				out = append(out, e)
			}
		}
		json.NewEncoder(w).Encode(out)
	case "value":
		h.value(w, r)
	case "allow":
		if posted(w, r, h.Allow != nil) {
			h.allow(w, r)
		}
	case "deny":
		if posted(w, r, h.Databases != nil) {
			h.deny(w, r)
		}
	case "databases":
		json.NewEncoder(w).Encode(h.Databases.List())
	case "unwritten":
		if h.Unwritten == nil {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(h.Unwritten(r.Context()))
	case "status":
		json.NewEncoder(w).Encode(map[string]any{"frozen": h.Alarms.Frozen(), "seq": h.Alarms.Seq()})
	default:
		http.NotFound(w, r)
	}
}

// posted reports whether r is a POST and the proxy has the part that it is for,
// and refuses it otherwise.
func posted(w http.ResponseWriter, r *http.Request, has bool) bool {
	if r.Method != http.MethodPost || !has {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// approvals lists the requests that wait; with ?of=denied and ?of=allowed those
// that were decided.
func (h *Handler) approvals(w http.ResponseWriter, r *http.Request) {
	if h.Approvals == nil {
		json.NewEncoder(w).Encode([]store.Approval{})
		return
	}
	of := map[string]func() []store.Approval{"": h.Approvals.Pending, "denied": h.Approvals.Denied, "allowed": h.Approvals.Allowed}[r.URL.Query().Get("of")]
	if of == nil {
		http.NotFound(w, r)
		return
	}
	as := of()
	for i := range as {
		Explain(h.Approvals, h.File, &as[i])
	}
	json.NewEncoder(w).Encode(as)
}

// decide takes the user's answer to request ?n=.
func (h *Handler) decide(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("n"))
	verdict := r.URL.Query().Get("verdict")
	if err != nil || (verdict != "approve" && verdict != "deny") {
		http.Error(w, "want ?n=N&verdict=approve|deny", http.StatusBadRequest)
		return
	}
	a, err := h.Approvals.DecideNumber(n, verdict == "approve")
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	switch err := h.Approvals.Flush(); {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		a.Unsaved = full
	case err != nil:
		a.Unsaved = err.Error()
	}
	event := audit.ApprovalDenied
	if verdict == "approve" {
		event = audit.ApprovalGranted
	}
	h.Audit.Record(audit.Event{Event: event, Host: a.Host, MarkerID: a.ID, Type: string(a.Type), Position: a.Position, By: audit.ByUser})
	Explain(h.Approvals, h.File, &a)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(a)
}

// exempt takes the user's word that a value is no secret.
func (h *Handler) exempt(w http.ResponseWriter, r *http.Request) {
	e, ok := h.entry(r)
	if !ok {
		http.Error(w, noValue, http.StatusNotFound)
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
	h.Audit.Record(audit.Event{Event: audit.FalsePositive, MarkerID: e.ID, Type: string(e.Type), By: audit.ByUser})
	w.WriteHeader(http.StatusNoContent)
}

const noValue = "no value with that number, marker or stand-in"

// value is the one way a value reaches the console: the user asked for it.
func (h *Handler) value(w http.ResponseWriter, r *http.Request) {
	if h.Approvals == nil {
		http.NotFound(w, r)
		return
	}
	e, ok := h.entry(r)
	if !ok {
		http.Error(w, noValue, http.StatusNotFound)
		return
	}
	if e.Value == "" {
		http.Error(w, "the value is too large to be kept, look where it stands: a "+string(e.Type)+" value, "+origin(e), http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(Value{Type: string(e.Type), Origin: origin(e) + h.standin(e.ID), Value: e.Value})
}

// allow opens ?entry=: a database, or a destination of the policy's.
func (h *Handler) allow(w http.ResponseWriter, r *http.Request) {
	entry := r.URL.Query().Get("entry")
	s, isDatabase, err := h.Databases.Allow(entry)
	if !isDatabase {
		err = h.Allow(entry)
	}
	switch {
	case err != nil:
		http.Error(w, err.Error(), http.StatusBadRequest)
	case isDatabase:
		h.Audit.Record(audit.Event{Event: audit.PolicyAllow, Entry: s.String(), By: audit.ByUser})
		json.NewEncoder(w).Encode(s)
	default:
		h.Audit.Record(audit.Event{Event: audit.PolicyAllow, Entry: entry, By: audit.ByUser})
		w.WriteHeader(http.StatusNoContent)
	}
}

// deny closes the database ?entry=.
func (h *Handler) deny(w http.ResponseWriter, r *http.Request) {
	entry := r.URL.Query().Get("entry")
	if err := h.Databases.Deny(entry); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.Audit.Record(audit.Event{Event: audit.PolicyDeny, Entry: entry, By: audit.ByUser})
	w.WriteHeader(http.StatusNoContent)
}

// Value is what the console is told of one value when the user asks to
// see it.
type Value struct {
	Type   string `json:"type"`
	Origin string `json:"origin"`
	Value  string `json:"value"`
}

// entry is the value a request names: ?id= a marker ID, or the marker or
// stand-in itself, ?n= the number of a kept event that is about a value,
// ?approval= the number of a request that waits or was decided.
func (h *Handler) entry(r *http.Request) (store.Entry, bool) {
	q := r.URL.Query()
	id := q.Get("id")
	if h.Find != nil {
		if ms := h.Find(id); len(ms) == 1 && ms[0].Start == 0 && ms[0].End == len(id) {
			id = ms[0].ID
		}
	}
	if n, err := strconv.ParseUint(q.Get("n"), 10, 64); err == nil {
		for _, e := range h.Alarms.Recent(0) {
			if e.Seq == n {
				id = e.MarkerID
			}
		}
	}
	if n, err := strconv.Atoi(q.Get("approval")); err == nil {
		for _, a := range slices.Concat(h.Approvals.Pending(), h.Approvals.Denied(), h.Approvals.Allowed()) {
			if a.N == n {
				id = a.ID
			}
		}
	}
	if id == "" {
		return store.Entry{}, false
	}
	return h.Approvals.Facts(id)
}

// origin says where a value was first found, in the proxy's words around
// the file or host the store holds. It never holds the value.
func origin(e store.Entry) string {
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
	case e.Source == store.SourceAgent && e.Ref != "":
		return "first found in what the agent read from " + e.Ref + rule
	case e.Source == store.SourceAgent:
		return "first found in what the agent sent to its model" + rule
	case e.Source == store.SourceUser:
		return "first found in what you typed in the TUI" + rule
	}
	return "first found in what the sandbox sent (" + e.Ref + ")" + rule
}

// standin says what the sandbox has in the place of the key with this marker ID, if
// that looks like a key too.
func (h *Handler) standin(id string) string {
	if h.Standin == nil {
		return ""
	}
	a, ok := h.Standin(id)
	if !ok {
		return ""
	}
	return ", for which the sandbox has the stand-in " + a[:min(len(a), len("base64:")+8)] + "… (no real key)"
}

// withOrigin fills in where the value of e was first found, whether it can be
// shown, and what the user is told of a request.
func (h *Handler) withOrigin(e alarm.Event) alarm.Event {
	if e.MarkerID != "" && h.Approvals != nil {
		if en, ok := h.Approvals.Facts(e.MarkerID); ok {
			e.Origin, e.TooLarge = origin(en)+h.standin(en.ID), en.Value == ""
		}
	}
	if e.Approval != nil && h.Approvals != nil {
		a := *e.Approval
		Explain(h.Approvals, h.File, &a)
		e.Approval = &a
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
