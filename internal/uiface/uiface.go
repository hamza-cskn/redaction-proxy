// Package uiface is the proxy's UI face (brief §5.1): the stock OpenCode
// TUI on the host talks to the OpenCode server in the sandbox through it.
//
// Downstream, toward the TUI, markers become real values in every JSON
// string leaf, streamed deltas included (a tail that could still be a
// marker is held back), except a marker inside a URL whose host isn't bound
// to the value: the user sees it as a marker, so a click sends nothing.
// TUI control events are dropped: through them the sandbox could type and
// submit a prompt as the user, and the upstream redaction would then answer
// its guesses. A value the dictionary knows, in clear in anything from the
// sandbox (a guess, or a leak), is shown as it is, since the user may see
// real values, and raises an alarm once. Every leaf resolved is kept in the
// echo table; what the TUI sends back that isn't in it is redacted.
//
// Upstream, toward the server, a leaf the TUI got from us goes back in its
// marker form by table lookup; any other leaf is the user's, redacted
// against the dictionary and the detectors. A key typed for a provider
// becomes a marker bound to that vendor. Only routes of the pinned server's
// table pass, and no WebSocket.
package uiface

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/vendor"
)

// Config configures the face.
type Config struct {
	Sandbox         *url.URL // the sandbox's OpenCode server
	SandboxPassword string
	Password        string // the TUI's: Basic auth, user "opencode"
	// HostWorkspace is the workspace's path on the host: the TUI names its
	// directory by it, the sandbox knows it as /workspace.
	HostWorkspace string
	Engine        *detect.Engine
	Store         *store.Store
	Alarms        *alarm.Bus
	Client        *http.Client
	Log           *slog.Logger
	// Bound reports whether the value with marker id belongs to host: the
	// display holder rule for URLs. Nil: no value is shown inside a URL.
	Bound   func(id, host string) bool
	MaxBody int64
}

// Face serves the TUI. It is safe for concurrent use.
type Face struct {
	cfg  Config
	echo *echoTable
	re   []*compiled
	// alarmed: the values already alarmed as shown in clear. One guess
	// is one alarm, however often the message holding it is fetched.
	mu      sync.Mutex
	alarmed map[string]bool
}

type compiled struct {
	method string
	re     *regexp.Regexp
	pol    policy
}

// sandboxDir is the workspace in the sandbox.
const sandboxDir = "/workspace"

// New returns the face.
func New(cfg Config) *Face {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Client == nil {
		cfg.Client = http.DefaultClient
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 64 << 20
	}
	f := &Face{cfg: cfg, echo: newEcho(1 << 16), alarmed: map[string]bool{}}
	for _, r := range routes {
		pat := regexp.QuoteMeta(r.path)
		pat = regexp.MustCompile(`\\\{[A-Za-z]+\\\}`).ReplaceAllString(pat, `[^/]+`)
		pat = strings.ReplaceAll(pat, `/\*`, `/.*`)
		f.re = append(f.re, &compiled{r.method, regexp.MustCompile("^" + pat + "$"), r.pol})
	}
	return f
}

func (f *Face) policy(method, path string) policy {
	for _, c := range f.re {
		if c.method == method && c.re.MatchString(path) {
			return c.pol
		}
	}
	return polDeny
}

// integrationID is the {integrationID} segment of /api/integration/{id}/...
func integrationID(path string) string {
	rest, _ := strings.CutPrefix(path, "/api/integration/")
	id, _, _ := strings.Cut(rest, "/")
	return id
}

// authorized checks the TUI's Basic auth, and refuses the server's side
// doors: tokens in the query, pairing cookies, tickets.
func (f *Face) authorized(r *http.Request) bool {
	if r.URL.Query().Has("auth_token") || r.URL.Query().Has("ticket") || r.Header.Get("X-Opencode-Ticket") != "" {
		return false
	}
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, "opencode_session") {
			return false
		}
	}
	u, p, ok := r.BasicAuth()
	return ok && u == "opencode" && f.cfg.Password != "" && subtle.ConstantTimeCompare([]byte(p), []byte(f.cfg.Password)) == 1
}

func (f *Face) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="opencode"`)
		f.refuse(w, http.StatusUnauthorized, "authentication required", r)
		return
	}
	if r.Header.Get("Upgrade") != "" || r.Method == http.MethodConnect {
		f.refuse(w, http.StatusNotImplemented, "no WebSocket or upgrade passes the redaction proxy", r)
		return
	}
	pol := f.policy(r.Method, r.URL.Path)
	switch {
	case pol == polDeny:
		f.refuse(w, http.StatusForbidden, "this endpoint doesn't pass the redaction proxy", r)
		return
	case pol == polRPC && !rpcAllowed[strings.TrimPrefix(r.URL.Path, "/api/rpc/")]:
		f.refuse(w, http.StatusForbidden, "this plugin call doesn't pass the redaction proxy", r)
		return
	case pol == polExternal && !externalAllowed[integrationID(r.URL.Path)]:
		f.refuse(w, http.StatusForbidden, "this login doesn't pass the redaction proxy", r)
		return
	case f.cfg.Alarms.Frozen():
		f.refuse(w, http.StatusServiceUnavailable, "the session is frozen; resume it on the proxy's console", r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, f.cfg.MaxBody+1))
	if err != nil || int64(len(body)) > f.cfg.MaxBody {
		f.refuse(w, http.StatusRequestEntityTooLarge, "body too large or unreadable", r)
		return
	}
	if len(body) > 0 {
		if body, err = f.upstreamBody(r, pol, body); err != nil {
			f.refuse(w, http.StatusForbidden, err.Error(), r)
			return
		}
	}
	up := *f.cfg.Sandbox
	up.Path = f.path(r.URL.Path)
	up.RawQuery = f.query(r.URL.Query()).Encode()
	out, err := http.NewRequestWithContext(r.Context(), r.Method, up.String(), bytes.NewReader(body))
	if err != nil {
		f.refuse(w, http.StatusBadRequest, "invalid request", r)
		return
	}
	for _, k := range []string{"Content-Type", "Accept", "User-Agent"} {
		if v := r.Header.Get(k); v != "" {
			out.Header.Set(k, v)
		}
	}
	out.Header.Set("Accept-Encoding", "identity") // what comes back must be readable
	out.SetBasicAuth("opencode", f.cfg.SandboxPassword)
	resp, err := f.cfg.Client.Do(out)
	if err != nil {
		f.refuse(w, http.StatusBadGateway, "the sandbox's server didn't answer", r)
		return
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	if v := resp.Header.Get("Content-Type"); v != "" {
		w.Header().Set("Content-Type", v)
	}
	w.Header().Set("Cache-Control", "no-cache")
	if strings.HasPrefix(ct, "text/event-stream") {
		w.WriteHeader(resp.StatusCode)
		f.stream(w, resp.Body)
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, f.cfg.MaxBody+1))
	if err != nil || int64(len(b)) > f.cfg.MaxBody {
		f.refuse(w, http.StatusBadGateway, "the sandbox's answer is too large or unreadable", r)
		return
	}
	b = f.downstreamBody(ct, b)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.WriteHeader(resp.StatusCode)
	w.Write(b)
}

// path redacts the file path in a route that ends in one (/api/fs/read/*):
// the TUI builds it from names it was shown in real form.
func (f *Face) path(p string) string {
	for _, prefix := range []string{"/api/fs/read/", "/api/experimental/artifacts/"} {
		if rest, ok := strings.CutPrefix(p, prefix); ok {
			return prefix + f.redactPath(rest)
		}
	}
	return p
}

// redactPath redacts each component of a relative path, as the projection
// redacted the names.
func (f *Face) redactPath(rest string) string {
	parts := strings.Split(rest, "/")
	for i, c := range parts {
		if c != "" {
			parts[i] = f.redactLeaf(c)
		}
	}
	return strings.Join(parts, "/")
}

// query maps the TUI's location to the sandbox's and redacts the rest.
func (f *Face) query(q url.Values) url.Values {
	out := url.Values{}
	for k, vs := range q {
		for _, v := range vs {
			if k == "location[directory]" || k == "directory" {
				if d, ok := f.mapDir(v); ok {
					out.Add(k, d)
				}
				continue
			}
			out.Add(k, f.redactLeaf(v))
		}
	}
	return out
}

// mapDir maps a host path in the workspace to the sandbox's; any other
// directory is dropped (the server then uses the sandbox's workspace).
func (f *Face) mapDir(d string) (string, bool) {
	switch {
	case d == sandboxDir || strings.HasPrefix(d, sandboxDir+"/"):
		return d, true
	case f.cfg.HostWorkspace != "" && d == f.cfg.HostWorkspace:
		return sandboxDir, true
	case f.cfg.HostWorkspace != "" && strings.HasPrefix(d, f.cfg.HostWorkspace+"/"):
		return sandboxDir + "/" + f.redactPath(d[len(f.cfg.HostWorkspace)+1:]), true
	}
	return "", false
}

var errBinary = errors.New("binary attachments don't pass the redaction proxy")

// upstreamBody redacts the user's body: JSON leaves, keys aside.
func (f *Face) upstreamBody(r *http.Request, pol policy, body []byte) ([]byte, error) {
	v, err := jsontree.Parse(body)
	if err != nil {
		return nil, errors.New("only JSON bodies pass the redaction proxy")
	}
	if pol == polCredential {
		if v, err = f.credential(r, v); err != nil {
			return nil, err
		}
	}
	var walkErr error
	out := walk(v, "", func(key, s string) string {
		if walkErr != nil {
			return s
		}
		if key == "directory" {
			if d, ok := f.mapDir(s); ok {
				return d
			}
			return sandboxDir // a host path outside the workspace never goes
		}
		if strings.HasPrefix(s, "data:") && strings.Contains(s[:min(len(s), 80)], ";base64,") {
			walkErr = errBinary
			return s
		}
		return f.redactLeaf(s)
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return jsontree.Encode(out)
}

// credential turns a provider key the user typed into a marker bound to its
// vendor (§5.2). The real key stays in the store, the sandbox gets the marker.
func (f *Face) credential(r *http.Request, v any) (any, error) {
	obj, ok := v.(jsontree.Object)
	if !ok {
		return nil, errors.New("a credential must be a JSON object")
	}
	var integration string
	path := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(path) == 5 && path[1] == "integration": // /api/integration/{id}/connect/key
		integration = path[2]
	case r.Method == http.MethodPost: // /api/credential
		integration = obj.String("integrationID")
	}
	rawValue, hasValue := obj.Get("value")
	value, isObj := rawValue.(jsontree.Object)
	switch {
	case integration != "" && obj.String("key") != "":
		mk, err := f.bindKey(integration, obj.String("key"))
		if err != nil {
			return nil, err
		}
		return obj.With("key", mk), nil
	case isObj && value.String("type") == "key" && integration != "":
		mk, err := f.bindKey(integration, value.String("key"))
		if err != nil {
			return nil, err
		}
		return obj.With("value", value.With("key", mk)), nil
	case hasValue:
		return nil, errors.New("only API keys for known vendors pass the redaction proxy")
	}
	return obj, nil
}

func (f *Face) bindKey(integration, key string) (string, error) {
	if _, ok := vendor.ByID(integration); !ok || key == "" {
		return "", errors.New("only API keys for known vendors pass the redaction proxy")
	}
	if strings.HasPrefix(key, markerHead) {
		return key, nil
	}
	mk, err := vendor.BindKey(f.cfg.Store, integration, key)
	if err != nil {
		return "", err
	}
	f.cfg.Store.Flush()
	f.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "ui", Kind: "a provider key was kept in the proxy; the sandbox has its marker", Dest: integration})
	return mk, nil
}

// redactLeaf: a leaf the TUI got from us goes back as it was; anything
// else is the user's and is redacted.
func (f *Face) redactLeaf(s string) string {
	if orig, ok := f.echo.get(s); ok {
		return orig
	}
	res, err := f.cfg.Engine.Redact(s, detect.ProfileDefault, store.Origin{Source: store.SourceUser, Ref: "ui"})
	if err != nil {
		return "[redaction proxy: not sent]"
	}
	for _, m := range standin.FindAll(f.cfg.Store, res.Text) {
		if strings.Contains(s, res.Text[m.Start:m.End]) {
			continue // the user typed the marker itself
		}
		f.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "ui", Kind: "a value you typed was redacted before the sandbox",
			MarkerID: m.ID, Type: string(m.Type)}) // the console's line says how to exempt it
	}
	if len(res.Findings) > 0 {
		f.cfg.Store.Flush()
	}
	return res.Text
}

// downstreamBody resolves a non-streamed answer.
func (f *Face) downstreamBody(ct string, b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	if strings.Contains(ct, "json") {
		if v, err := jsontree.Parse(b); err == nil {
			if out, err := jsontree.Encode(walk(v, "", func(_, s string) string { return f.resolveLeaf(s) })); err == nil {
				return out
			}
		}
	}
	if utf8.Valid(b) {
		return []byte(f.resolveLeaf(string(b)))
	}
	if hit := f.cfg.Engine.ScanKnown(b); hit != nil {
		f.inClear(hit.ID, string(hit.Type))
	}
	return b
}

// resolveLeaf is one string from the sandbox, made ready for the user.
func (f *Face) resolveLeaf(s string) string {
	out := f.resolve(s)
	if out != s {
		f.echo.put(out, s)
	}
	return out
}

// resolve replaces markers with values; a known value in clear is left as
// it is, and alarmed.
func (f *Face) resolve(s string) string { return f.resolveAfter("", s) }

// resolveAfter is resolve for s that follows before in a stream: a URL
// that began in before is still a URL in s.
func (f *Face) resolveAfter(before, s string) string {
	if s == "" {
		return s
	}
	ms := standin.FindAll(f.cfg.Store, s)
	masked := []byte(s)
	for _, m := range ms {
		for i := m.Start; i < m.End; i++ {
			masked[i] = 0
		}
	}
	for _, h := range f.cfg.Engine.KnownHits(string(masked)) {
		f.inClear(h.ID, string(h.Type))
	}
	if len(ms) == 0 {
		return s
	}
	full, off := before+s, len(before)
	urls := urlSpans(full)
	var b strings.Builder
	last := 0
	for _, m := range ms {
		e, ok := f.cfg.Store.InScope(m.ID)
		if !ok || e.Type != m.Type {
			continue
		}
		if u := within(urls, off+m.Start, off+m.End); u != nil && !(off+m.Start == u.hostStart && off+m.End == u.hostEnd) {
			host := full[u.hostStart:u.hostEnd]
			if hm := standin.FindAll(f.cfg.Store, host); len(hm) == 1 && hm[0].Start == 0 && hm[0].End == len(host) {
				if he, ok := f.cfg.Store.InScope(hm[0].ID); ok {
					host = he.Value
				}
			}
			if f.cfg.Bound == nil || !f.cfg.Bound(m.ID, strings.ToLower(host)) {
				continue // shown as a marker: a click sends nothing (§5.1)
			}
		}
		b.WriteString(s[last:m.Start])
		b.WriteString(e.Value)
		last = m.End
	}
	b.WriteString(s[last:])
	return b.String()
}

// inClear alarms, once per value, a known value in clear from the sandbox.
func (f *Face) inClear(id, t string) {
	f.mu.Lock()
	seen := f.alarmed[id]
	f.alarmed[id] = true
	f.mu.Unlock()
	if seen {
		return
	}
	f.cfg.Alarms.Raise(alarm.Event{Severity: alarm.InClear(marker.Type(t)), Face: "ui", Kind: "known value in clear in what the sandbox showed", MarkerID: id, Type: t,
		Detail: "shown in the TUI as it is"})
}

// urlSpan is a URL in a text and where its host is.
type urlSpan struct{ start, end, hostStart, hostEnd int }

var urlRE = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>\x60]+`)

func urlSpans(s string) []urlSpan {
	var out []urlSpan
	for _, ix := range urlRE.FindAllStringIndex(s, -1) {
		u := urlSpan{start: ix[0], end: ix[1]}
		h := strings.Index(s[ix[0]:ix[1]], "://") + 3 + ix[0]
		if at := strings.LastIndexByte(s[h:ix[1]], '@'); at >= 0 && !strings.ContainsAny(s[h:h+at], "/?#") {
			h += at + 1
		}
		e := h
		for e < ix[1] && !strings.ContainsRune("/?#:", rune(s[e])) {
			e++
		}
		u.hostStart, u.hostEnd = h, e
		out = append(out, u)
	}
	return out
}

func within(us []urlSpan, start, end int) *urlSpan {
	for i := range us {
		if start >= us[i].start && end <= us[i].end {
			return &us[i]
		}
	}
	return nil
}

// walk rewrites every string leaf of a JSON value; key is the leaf's
// object key, "" in arrays.
func walk(v any, key string, fn func(key, s string) string) any {
	switch t := v.(type) {
	case string:
		return fn(key, t)
	case jsontree.Object:
		out := make(jsontree.Object, len(t))
		for i, m := range t {
			out[i] = jsontree.Member{Key: m.Key, Value: walk(m.Value, m.Key, fn)}
		}
		return out
	case jsontree.Array:
		out := make(jsontree.Array, len(t))
		for i, e := range t {
			out[i] = walk(e, "", fn)
		}
		return out
	}
	return v
}

// The event stream ------------------------------------------------------

// stream relays the server's events: each "data:" line is one event.
func (f *Face) stream(w http.ResponseWriter, body io.Reader) {
	fl, _ := w.(http.Flusher)
	st := &streams{held: map[string]string{}, sent: map[string]string{}}
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		line := sc.Text()
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			if strings.HasPrefix(line, ":") { // heartbeats
				io.WriteString(w, line+"\n\n")
				if fl != nil {
					fl.Flush()
				}
			}
			continue
		}
		if f.cfg.Alarms.Frozen() {
			return // nothing from the sandbox reaches the TUI until you resume
		}
		out, ok := f.event(st, []byte(data))
		if !ok {
			continue
		}
		w.Write([]byte("data: "))
		w.Write(out)
		w.Write([]byte("\n\n"))
		if fl != nil {
			fl.Flush()
		}
	}
}

// streams is one connection's state: per text stream, the tail held back
// and the text sent so far (for scanning across deltas).
type streams struct {
	held map[string]string
	sent map[string]string
}

// deltaField: the events that stream text, and the field holding it.
var deltaField = map[string]string{
	"session.text.delta": "delta", "session.reasoning.delta": "delta", "session.tool.input.delta": "delta",
	"session.compaction.delta": "text",
}

// endOf: the event that ends a stream, by the delta event's type.
var endOf = map[string]string{
	"session.text.ended": "session.text.delta", "session.reasoning.ended": "session.reasoning.delta",
	"session.tool.input.ended": "session.tool.input.delta", "session.compaction.ended": "session.compaction.delta",
}

func streamKey(typ string, data jsontree.Object) string {
	return typ + "|" + data.String("sessionID") + "|" + data.String("assistantMessageID") + "|" +
		ordinal(data) + "|" + data.String("id")
}

// event filters one event. ok is false when it is dropped.
func (f *Face) event(st *streams, raw []byte) ([]byte, bool) {
	v, err := jsontree.Parse(raw)
	obj, isObj := v.(jsontree.Object)
	if err != nil || !isObj {
		return nil, false
	}
	typ := obj.String("type")
	switch eventPolicy(typ) {
	case evDrop:
		// A value the dictionary knows, in what the sandbox tried to put
		// in the TUI: a guess, alarmed as on any other path.
		walk(obj, "", func(_, s string) string {
			b := []byte(s)
			for _, m := range standin.FindAll(f.cfg.Store, s) {
				for i := m.Start; i < m.End; i++ {
					b[i] = 0
				}
			}
			for _, h := range f.cfg.Engine.KnownHits(string(b)) {
				f.inClear(h.ID, string(h.Type))
			}
			return s
		})
		if strings.HasPrefix(typ, "tui.") {
			f.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "ui", Kind: "a TUI control event from the sandbox was dropped", Detail: typ})
		}
		return nil, false
	case evPass:
		return raw, true
	}
	data := obj.Object("data")
	if field, ok := deltaField[typ]; ok && data != nil {
		key := streamKey(typ, data)
		text := st.held[key] + data.String(field)
		cut := f.holdURL(st.sent[key], text[:holdFrom(text)])
		st.held[key] = text[cut:]
		chunk := f.scanStream(st, key, text[:cut])
		data = data.With(field, chunk)
		obj = obj.With("data", walk(data, "", func(k, s string) string {
			if k == field {
				return s
			}
			return f.resolveLeaf(s)
		}))
		out, err := jsontree.Encode(obj)
		return out, err == nil
	}
	if d, ok := endOf[typ]; ok && data != nil {
		key := streamKey(d, data)
		delete(st.held, key)
		delete(st.sent, key)
	}
	out, err := jsontree.Encode(walk(obj, "", func(k, s string) string {
		if k == "type" || k == "id" {
			return s
		}
		return f.resolveLeaf(s)
	}))
	return out, err == nil
}

// scanStream resolves a chunk of streamed text. A known value split across
// chunks is found with the text sent before it as context.
func (f *Face) scanStream(st *streams, key, chunk string) string {
	prev := st.sent[key]
	ctx := prev
	if len(ctx) > 256 {
		ctx = ctx[len(ctx)-256:]
	}
	masked := []byte(ctx + chunk)
	for _, m := range standin.FindAll(f.cfg.Store, ctx+chunk) {
		for i := m.Start; i < m.End; i++ {
			masked[i] = 0
		}
	}
	for _, h := range f.cfg.Engine.KnownHits(string(masked)) {
		if h.End > len(ctx) {
			f.inClear(h.ID, string(h.Type))
		}
	}
	st.sent[key] = prev + chunk
	if sent := st.sent[key]; len(sent) > 4096 {
		kept := sent[len(sent)-512:]
		// A URL that began before what is kept and still goes on stays a
		// URL, toward a host that is no longer known: no value is bound
		// to that one, so its markers stay markers.
		if us := urlSpans(sent); len(us) > 0 && us[len(us)-1].end == len(sent) && us[len(us)-1].start < len(sent)-len(kept) {
			kept = "cut://-/" + kept
		}
		st.sent[key] = kept
	}
	return f.resolveAfter(prev, chunk)
}

// maxHeldURL is how much of an unfinished URL a stream holds back.
const maxHeldURL = 4096

// holdURL returns how much of text, which follows before in a stream, can
// be sent now. A marker inside a URL is shown as its value only toward the
// host it is bound to, and in scheme://user:password@host the host comes
// last: while the URL may still go on, its markers are held back. Past
// maxHeldURL they are sent as they are, markers.
func (f *Face) holdURL(before, text string) int {
	full := before + text
	urls := urlSpans(full)
	if len(urls) == 0 || urls[len(urls)-1].end != len(full) {
		return len(text)
	}
	for _, m := range standin.FindAll(f.cfg.Store, text) {
		if s := len(before) + m.Start; s >= urls[len(urls)-1].start && len(text)-m.Start <= maxHeldURL {
			return m.Start
		}
	}
	return len(text)
}

func (f *Face) refuse(w http.ResponseWriter, status int, reason string, r *http.Request) {
	sum := sha256.Sum256([]byte(r.URL.Path))
	f.cfg.Log.Warn("ui request refused", "method", r.Method, "path_sha256", base64.RawURLEncoding.EncodeToString(sum[:6]), "status", status, "reason", reason)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]any{"_tag": "RedactionProxy", "message": "redaction proxy: " + reason})
	w.Write(b)
}

// echoTable maps leaves sent to the TUI back to their marker form.
type echoTable struct {
	mu    sync.Mutex
	m     map[string]string
	order []string
	max   int
}

func newEcho(max int) *echoTable { return &echoTable{m: map[string]string{}, max: max} }

func (e *echoTable) put(resolved, orig string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.m[resolved]; !ok {
		e.order = append(e.order, resolved)
		if len(e.order) > e.max {
			delete(e.m, e.order[0])
			e.order = e.order[1:]
		}
	}
	e.m[resolved] = orig
}

func (e *echoTable) get(s string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	o, ok := e.m[s]
	return o, ok
}

func ordinal(data jsontree.Object) string {
	v, _ := data.Get("ordinal")
	return fmt.Sprint(v)
}
