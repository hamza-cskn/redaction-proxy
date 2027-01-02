// Package vendor is the proxy's vendor face: the sandbox's
// LLM traffic, to any of several vendors. The engine holds markers only,
// so nothing is translated here. A request goes out unchanged but for one
// header: the auth header carries the marker of this vendor's key, and only
// there, toward that vendor, is it swapped for the real key. Any value the
// dictionary knows, found in clear in the URL, a header or the body, in any
// form the dictionary recognises, goes out as its marker and raises an alarm,
// but for signed content the face relayed from Anthropic
// (provenance.go). Responses pass through untouched, but for error answers
// and the error events of a stream: a vendor may echo the request's
// credential in one, so a known value in it goes back as its marker.
package vendor

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/netutil"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Vendor is one LLM vendor the sandbox may reach.
type Vendor struct {
	ID       string // the path segment and OpenCode's provider ID
	Upstream string // base URL; the path after /v/<id> is appended
	Header   string // the auth header
	Scheme   string // prefix of its value, e.g. "Bearer "
	Env      string // the launcher's environment variable holding the key
	// BasePath is what OpenCode's provider expects after the base URL's
	// host, e.g. "/v1".
	BasePath string
	// Paths, if set, are the only paths (after /v/<id>/) a request may
	// take, POST only: a credential broader than an API key may reach the
	// model and nothing else of the account.
	Paths []string
}

// Vendors are the vendors the launcher knows. Adding one is a line here.
var Vendors = []Vendor{
	{ID: "anthropic", Upstream: "https://api.anthropic.com", Header: "X-Api-Key", Env: "ANTHROPIC_API_KEY", BasePath: "/v1"},
	{ID: "openai", Upstream: "https://api.openai.com", Header: "Authorization", Scheme: "Bearer ", Env: "OPENAI_API_KEY", BasePath: "/v1"},
	{ID: "google", Upstream: "https://generativelanguage.googleapis.com", Header: "X-Goog-Api-Key", Env: "GEMINI_API_KEY", BasePath: "/v1beta"},
	{ID: "deepseek", Upstream: "https://api.deepseek.com", Header: "Authorization", Scheme: "Bearer ", Env: "DEEPSEEK_API_KEY", BasePath: "/v1"},
	{ID: "xai", Upstream: "https://api.x.ai", Header: "Authorization", Scheme: "Bearer ", Env: "XAI_API_KEY", BasePath: "/v1"},
	{ID: "openrouter", Upstream: "https://openrouter.ai/api", Header: "Authorization", Scheme: "Bearer ", Env: "OPENROUTER_API_KEY", BasePath: "/v1"},
	// A Claude subscription, through the sandbox's Claude Code (OpenCode's
	// Claude Agent provider): the token from `claude setup-token`. Claude
	// Code appends /v1/... to its base URL itself.
	{ID: "claude-agent", Upstream: "https://api.anthropic.com", Header: "Authorization", Scheme: "Bearer ", Env: "CLAUDE_CODE_OAUTH_TOKEN",
		Paths: []string{"v1/messages", "v1/messages/count_tokens"}},
}

// ByID returns the vendor with id.
func ByID(id string) (Vendor, bool) {
	for _, v := range Vendors {
		if v.ID == id {
			return v, true
		}
	}
	return Vendor{}, false
}

// credentialHeaders are dropped from every request: the only credential
// that leaves is the one the proxy sets.
var credentialHeaders = []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Api-Key", "Cookie", "Proxy-Authorization"}

// hopHeaders are about the connection or the body as it came.
var hopHeaders = []string{"Content-Encoding", "Content-Length", "Connection", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade", "Keep-Alive", "Proxy-Connection", "Host"}

// BindHost is the binding a vendor's key carries: it may go to that vendor
// only. A binding, not the entry's first origin, so a key
// first seen in a project's .env still works once given for its vendor.
func BindHost(id string) string { return "vendor:" + id }

// BindKey registers key as vendor id's and binds it there.
func BindKey(st *store.Store, id, key string) (string, error) {
	mk, err := st.Register(key, marker.APIKey, KeyOrigin(id))
	if err != nil {
		return "", err
	}
	st.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: BindHost(id), Position: "auth", Ref: "vendor key"})
	return mk, nil
}

// KeyOrigin is how a vendor's key is registered: the marker the sandbox
// holds for it is the store's marker for this value.
func KeyOrigin(id string) store.Origin {
	return store.Origin{Source: store.SourceFile, Ref: "vendor:" + id, Rule: "vendor-key"}
}

// Config configures the face.
type Config struct {
	Keys      map[string]string // vendor ID → real key
	Upstreams map[string]string // vendor ID → base URL, overriding the table (tests)
	Engine    *detect.Engine
	Store     *store.Store
	Alarms    *alarm.Bus
	Client    *http.Client
	Log       *slog.Logger
	MaxBody   int64
	// Debug logs what each request is made of: its path, the names of its
	// query parameters, headers and body keys, the model, and whether its
	// credential is a bound marker. Values are logged masked, and only a
	// few that say how the client is set up. It also logs the start of an
	// error answer's body, masked.
	Debug bool
	// Proxied, if set, is proxied mode: there is no sandbox (proxied.go).
	Proxied *Proxied
}

type bound struct {
	v        Vendor
	upstream *url.URL
	keyID    string // the marker ID of the key from the launcher, if any
}

// Handler serves the face. It is safe for concurrent use.
type Handler struct {
	cfg     Config
	vendors map[string]*bound
	mu      sync.Mutex
	told    map[string]time.Time // what the console was told of a vendor, and when
	direct  *direct              // nil: the agent is in a sandbox
}

// retell is how long the console isn't told the same again: the agent tries
// a model that doesn't answer over and over.
const retell = 10 * time.Minute

// tell puts a line about a vendor's host on the console. The log has the
// matter already.
func (h *Handler) tell(host, kind, detail string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if t, ok := h.told[host+" "+kind]; ok && time.Since(t) < retell {
		return
	}
	if h.told == nil {
		h.told = map[string]time.Time{}
	}
	h.told[host+" "+kind] = time.Now()
	h.cfg.Alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "vendor", Kind: kind, Dest: host, Detail: detail, ConsoleOnly: true})
}

// New registers each key and returns the face. Vendors without a key are
// refused.
func New(cfg Config) (*Handler, error) {
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 64 << 20
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Client == nil {
		cfg.Client = http.DefaultClient
	}
	h := &Handler{cfg: cfg, vendors: map[string]*bound{}}
	if cfg.Proxied != nil {
		h.direct = newDirect(cfg)
		h.cfg.Client = staysThere(cfg.Client)
	}
	for id := range cfg.Keys {
		if _, ok := ByID(id); !ok {
			return nil, fmt.Errorf("vendor: unknown vendor %q", id)
		}
	}
	for _, v := range Vendors {
		base := v.Upstream
		if u := cfg.Upstreams[v.ID]; u != "" {
			base = u
		}
		u, err := url.Parse(base)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("vendor: %s: invalid upstream", v.ID)
		}
		b := &bound{v: v, upstream: u}
		if key := cfg.Keys[v.ID]; key != "" {
			mk, err := BindKey(cfg.Store, v.ID, key)
			if err != nil {
				return nil, err
			}
			b.keyID = marker.FindAll(mk)[0].ID
		}
		h.vendors[v.ID] = b
	}
	return h, cfg.Store.Flush()
}

// Marker returns the marker the sandbox holds for a vendor's key.
func (h *Handler) Marker(id string) string {
	b := h.vendors[id]
	if b == nil {
		return ""
	}
	return marker.Format(marker.APIKey, b.keyID)
}

// IDs lists the vendors with a key from the launcher.
func (h *Handler) IDs() []string {
	var out []string
	for id, b := range h.vendors {
		if b.keyID != "" {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if h.direct != nil {
		var ok bool
		if path, ok = h.direct.enter(path); !ok {
			h.refuse(w, http.StatusForbidden, "this isn't the address that redactproxy -proxied said at its start", "")
			return
		}
	}
	rest, ok := strings.CutPrefix(path, "/v/")
	id, sub, _ := strings.Cut(rest, "/")
	b := h.vendors[id]
	if !ok || b == nil {
		h.refuse(w, http.StatusNotFound, "no such vendor", "")
		return
	}
	if h.cfg.Alarms.Frozen() {
		h.refuse(w, http.StatusServiceUnavailable, "the session is frozen; resume it on the proxy's console", id)
		return
	}
	if r.Header.Get("Upgrade") != "" || r.Method == http.MethodConnect {
		h.refuse(w, http.StatusNotImplemented, "upgrades are not supported", id)
		return
	}
	if b.v.Paths != nil && (r.Method != http.MethodPost || !slices.Contains(b.v.Paths, sub)) {
		h.refuse(w, http.StatusForbidden, "this vendor's credential reaches the model only", id)
		return
	}
	body, err := readLimited(r.Body, r.Header.Get("Content-Encoding"), h.cfg.MaxBody)
	if err != nil {
		h.refuse(w, http.StatusBadRequest, err.Error(), id)
		return
	}
	if h.direct != nil {
		if h.cfg.Debug {
			h.debugRequest(r, id, sub, body, false)
		}
		out, err := h.direct.request(r, b, sub, body)
		if err != nil {
			h.tell(b.upstream.Host, "a request of the agent's was refused: "+err.Error(), "")
			h.refuse(w, http.StatusBadRequest, err.Error(), id)
			return
		}
		h.send(w, r, out, id)
		return
	}
	// The auth header must carry, as its marker, a key bound to this vendor:
	// the launcher's, or one the user gave in the TUI (a marker is a
	// capability).
	cred := strings.TrimPrefix(r.Header.Get(b.v.Header), b.v.Scheme)
	key, ok := h.keyFor(id, cred)
	if h.cfg.Debug {
		h.debugRequest(r, id, sub, body, ok)
	}
	if !ok {
		h.refuse(w, http.StatusUnauthorized, "the request doesn't carry a key of this vendor's", id)
		return
	}
	out, err := h.outgoing(r, b, sub, key, body)
	if err != nil {
		h.refuse(w, http.StatusBadRequest, "invalid request", id)
		return
	}
	h.send(w, r, out, id)
}

// send sends r's request, as out, and passes the answer on.
func (h *Handler) send(w http.ResponseWriter, r *http.Request, out *http.Request, id string) {
	resp, err := h.cfg.Client.Do(out)
	if err != nil {
		if errors.Is(err, errElsewhere) {
			h.tell(out.URL.Host, errElsewhere.Error()+": your key and the request stay here", "")
			h.refuse(w, http.StatusBadGateway, errElsewhere.Error(), id)
			return
		}
		reason := "upstream request failed"
		why, hint := netproxy.Why(err)
		if why == "" {
			why = netutil.Why(err.Error())
		}
		if why != "" && r.Context().Err() == nil {
			h.tell(out.URL.Host, "the model can't be reached: "+why, hint)
			reason = "can't reach " + out.URL.Host + ": " + why
		}
		h.refuse(w, http.StatusBadGateway, reason, id)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		hint := "is it whole, and still valid? With another one, start again; one that is kept in the keychain goes with: redactproxy key forget"
		if h.direct != nil {
			hint = "the agent sends its own; is it whole, and still valid?"
		}
		h.tell(out.URL.Host, "the model's maker doesn't take your key (401)", hint)
	}
	h.answer(w, r, resp, id)
}

// outgoing returns the request as it goes to b with the key. In everything the
// sandbox wrote, but the credential, a known value in clear (a guess, or a leak)
// goes as its marker, and the console is told.
func (h *Handler) outgoing(r *http.Request, b *bound, sub, key string, body []byte) (*http.Request, error) {
	seen := map[string]bool{}
	mask := func(s string) string {
		out, hits := h.cfg.Engine.MaskSent(s)
		for _, hit := range hits {
			if !seen[hit.ID] {
				seen[hit.ID] = true
				h.cfg.Alarms.Raise(alarm.Event{Severity: alarm.InClear(hit.Type), Face: "vendor", Kind: "known value in a request to an LLM vendor", MarkerID: hit.ID,
					Type: string(hit.Type), Dest: b.v.ID, Detail: hit.Sent()})
			}
		}
		return out
	}
	up := *b.upstream
	up.Path = strings.TrimRight(up.Path, "/") + "/" + mask(sub)
	up.RawPath = ""
	up.RawQuery = mask(r.URL.RawQuery)
	// Toward Anthropic, signed and opaque content the face relayed goes
	// back as it came (provenance.go).
	relayed, ok := []byte(nil), false
	if relaysProvenance(b.v.ID) {
		relayed, ok = maskRelayed(body, h.cfg.Store, mask)
	}
	if !ok {
		relayed = []byte(mask(string(body)))
	}
	body = relayed
	out, err := http.NewRequestWithContext(r.Context(), r.Method, up.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, vs := range r.Header {
		if strings.EqualFold(k, b.v.Header) {
			continue
		}
		mk := make([]string, len(vs))
		for i, v := range vs {
			mk[i] = mask(v)
		}
		out.Header[mask(k)] = mk
	}
	for _, k := range slices.Concat(credentialHeaders, hopHeaders) {
		out.Header.Del(k)
	}
	out.Header.Set(b.v.Header, b.v.Scheme+key)
	// The face reads gzip and identity only: a stream in another encoding
	// couldn't be scanned, and toward Anthropic the observer would record
	// nothing, so the relayed blocks would come back masked.
	out.Header.Set("Accept-Encoding", "gzip")
	out.ContentLength = int64(len(body))
	return out, nil
}

// answer relays the vendor's answer to r.
func (h *Handler) answer(w http.ResponseWriter, r *http.Request, resp *http.Response, id string) {
	if h.direct != nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Header.Del("Location") // the agent would go there past the proxy
	}
	for k, vs := range resp.Header {
		switch strings.ToLower(k) {
		case "connection", "transfer-encoding", "keep-alive", "set-cookie":
			continue
		}
		w.Header()[k] = vs
	}
	// An error answer, a stream or not, may quote the request.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		h.errorBody(w, resp, id)
		return
	}
	if h.direct != nil {
		h.relay(w, resp, id)
		return
	}
	sse := isStream(resp)
	// A gzip answer goes decoded to a client that doesn't accept gzip, and a
	// gzip stream to every client: its error events are read.
	var src io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") && (sse || !acceptsGzip(r.Header.Values("Accept-Encoding"))) {
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			h.refuse(w, http.StatusBadGateway, "unreadable gzip answer", id)
			return
		}
		src = zr
		resp.Header.Del("Content-Encoding")
		resp.ContentLength = -1
	}
	var events *sseFilter
	if sse {
		// A stream the face can't read isn't relayed: its error events
		// would go unscanned.
		if enc := strings.ToLower(resp.Header.Get("Content-Encoding")); enc != "" && enc != "identity" {
			w.Header().Del("Content-Encoding")
			w.Header().Del("Content-Length")
			h.refuse(w, http.StatusBadGateway, "a stream in an encoding that can't be scanned", id)
			return
		}
		events = &sseFilter{h: h, id: id, max: h.cfg.MaxBody}
		w.Header().Del("Content-Length") // a masked error event changes it
	}
	h.pump(w, resp, src, events, id)
}

// pump passes the body src of the answer resp on as it comes, through events if it
// is a stream.
func (h *Handler) pump(w http.ResponseWriter, resp *http.Response, src io.Reader, events *sseFilter, id string) {
	var obs *observer
	if relaysProvenance(id) {
		obs = newObserver(h.cfg.Store, resp, h.cfg.MaxBody)
	}
	w.WriteHeader(resp.StatusCode)
	live := netutil.NewLive(w)
	relay := func(p []byte) { live.Write(p) }
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if obs != nil {
				obs.write(buf[:n])
			}
			if events == nil {
				relay(buf[:n])
			} else if !events.write(buf[:n], relay) {
				h.cfg.Log.Warn("vendor stream cut: an event too large to scan", "vendor", id)
				break
			}
		}
		if err != nil {
			if obs != nil && err == io.EOF {
				obs.finish()
			}
			if events != nil {
				events.end(relay)
			}
			break
		}
	}
	if obs != nil {
		// What was relayed survives a crash: one write per answer.
		if err := h.cfg.Store.Flush(); err != nil {
			h.cfg.Log.Warn("vendor: store flush failed", "err", err)
		}
	}
	h.cfg.Log.Info("vendor request", "vendor", id, "status", resp.StatusCode)
}

// isStream reports whether an answer is a stream of events.
func isStream(resp *http.Response) bool {
	ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(ct), "text/event-stream")
}

// errorBody forwards a vendor's error answer with every known value in its
// body as its marker: an error may quote the request, its credential
// included. A body that can't be read whole is replaced.
func (h *Handler) errorBody(w http.ResponseWriter, resp *http.Response, id string) {
	body, err := readLimited(resp.Body, resp.Header.Get("Content-Encoding"), h.cfg.MaxBody)
	if err != nil {
		body = fmt.Appendf(nil, `{"error":{"type":"redaction_proxy","message":%q}}`,
			"redaction proxy: the vendor's error answer can't be scanned ("+err.Error()+")")
		w.Header().Set("Content-Type", "application/json")
	}
	masked, hits := h.cfg.Engine.MaskKnown(string(body))
	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Length", fmt.Sprint(len(masked)))
	w.WriteHeader(resp.StatusCode)
	io.WriteString(w, masked)
	args := []any{"vendor", id, "status", resp.StatusCode, "bytes", len(masked), "masked", len(hits)}
	if h.cfg.Debug {
		logged := masked
		if len(logged) > 1000 {
			logged = logged[:1000]
		}
		args = append(args, "body", logged)
	}
	h.cfg.Log.Warn("vendor error", args...)
}

// sseFilter relays a stream event by event: an error event may quote the
// request, so a known value in it goes as its marker. An error event is one
// with an "event: error" line (Anthropic's, inside a successful stream) or
// whose data is a JSON object with a top-level "error" key (OpenAI's and
// others', which name no event). Every other event goes byte for byte, once its
// end is in. An event larger than max cuts the stream: it can't be scanned.
type sseFilter struct {
	h    *Handler
	id   string
	max  int64
	turn *turn  // proxied mode: what the other events become
	buf  []byte // the current event
	scan int    // where the next line of buf starts
}

// write takes the next bytes of the stream and passes each whole event to
// out. It reports false once an event is too large.
func (f *sseFilter) write(p []byte, out func([]byte)) bool {
	f.buf = append(f.buf, p...)
	for {
		i := bytes.IndexByte(f.buf[f.scan:], '\n')
		if i < 0 {
			return int64(len(f.buf)) <= f.max
		}
		line := bytes.TrimSuffix(f.buf[f.scan:f.scan+i], []byte("\r"))
		f.scan += i + 1
		if len(line) == 0 {
			f.emit(f.buf[:f.scan], out)
			f.buf, f.scan = f.buf[f.scan:], 0
		}
	}
}

// end passes what is left of the stream.
func (f *sseFilter) end(out func([]byte)) {
	if len(f.buf) > 0 {
		f.emit(f.buf, out)
	}
	f.buf, f.scan = nil, 0
	if f.turn != nil {
		out(f.turn.end())
	}
}

func (f *sseFilter) emit(ev []byte, out func([]byte)) {
	isError := false
	var data []string
	for _, line := range strings.Split(string(ev), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if v, ok := strings.CutPrefix(line, "event:"); ok && strings.TrimPrefix(v, " ") == "error" {
			isError = true
		}
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(v, " "))
		}
	}
	if !isError && len(data) > 0 {
		isError = errorData(strings.Join(data, "\n"), f.turn != nil)
	}
	if !isError {
		if f.turn != nil {
			ev = f.turn.raw(ev, strings.Join(data, "\n"))
		}
		out(ev)
		return
	}
	masked, hits := f.h.cfg.Engine.MaskKnown(string(ev))
	out([]byte(masked))
	f.h.cfg.Log.Warn("vendor error event", "vendor", f.id, "bytes", len(masked), "masked", len(hits))
}

// errorData reports whether an event's data is a JSON object with a
// top-level "error" key. set: null under it is no error.
func errorData(data string, set bool) bool {
	if !strings.Contains(data, `"error"`) {
		return false
	}
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(data), &top) != nil {
		return false
	}
	e, ok := top["error"]
	return ok && !(set && string(e) == "null")
}

// acceptsGzip reports whether an Accept-Encoding header takes gzip. A
// client that sends none gets the answer decoded.
func acceptsGzip(values []string) bool {
	gz, star := -1.0, -1.0
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
			q := 1.0
			if qv, ok := strings.CutPrefix(strings.ReplaceAll(strings.TrimSpace(params), " ", ""), "q="); ok {
				if _, err := fmt.Sscanf(qv, "%g", &q); err != nil {
					q = 0
				}
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "gzip", "x-gzip":
				gz = q
			case "*":
				star = q
			}
		}
	}
	if gz >= 0 {
		return gz > 0
	}
	return star > 0
}

// debugRequest logs what a request is made of, never a value but the
// model's and a few headers', and those masked.
func (h *Handler) debugRequest(r *http.Request, id, sub string, body []byte, bound bool) {
	mask := func(s string) string { out, _ := h.cfg.Engine.MaskKnown(s); return out }
	var query, headers, keys []string
	for k := range r.URL.Query() {
		query = append(query, mask(k))
	}
	safe := map[string]string{}
	for k := range r.Header {
		headers = append(headers, mask(k))
		switch lk := strings.ToLower(k); lk {
		case "content-type", "anthropic-version", "anthropic-beta", "user-agent", "content-encoding", "accept":
			safe[lk] = mask(r.Header.Get(k))
		}
	}
	model := ""
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) == nil {
		for k := range top {
			keys = append(keys, mask(k))
		}
		var m string
		if json.Unmarshal(top["model"], &m) == nil {
			model = mask(m)
		}
	}
	slices.Sort(query)
	slices.Sort(headers)
	slices.Sort(keys)
	h.cfg.Log.Info("vendor request debug", "vendor", id, "method", r.Method, "path", mask(sub), "query_keys", query,
		"headers", headers, "header_values", safe, "credential_bound_marker", bound, "body_bytes", len(body),
		"body_keys", keys, "model", model)
}

// keyFor returns the key whose marker or stand-in is cred, if it is bound to vendor id.
func (h *Handler) keyFor(id, cred string) (string, bool) {
	ms := standin.FindAll(h.cfg.Store, cred)
	if len(ms) != 1 || ms[0].Start != 0 || ms[0].End != len(cred) || ms[0].Type != marker.APIKey {
		return "", false
	}
	e, ok := h.cfg.Store.InScope(ms[0].ID)
	if !ok || e.Type != marker.APIKey || !h.cfg.Store.Bound(e.ID, BindHost(id), "auth") {
		return "", false
	}
	return e.Value, true
}

// readLimited reads a body of at most limit bytes, decoded.
func readLimited(body io.Reader, encoding string, limit int64) ([]byte, error) {
	var rd io.Reader = io.LimitReader(body, limit+1)
	switch enc := strings.ToLower(encoding); enc {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(rd)
		if err != nil {
			return nil, errors.New("unreadable gzip body")
		}
		rd = io.LimitReader(zr, limit+1)
	default:
		return nil, errors.New("a body encoding that can't be scanned")
	}
	b, err := io.ReadAll(rd)
	if err != nil {
		return nil, errors.New("unreadable body")
	}
	if int64(len(b)) > limit {
		return nil, errors.New("body too large")
	}
	return b, nil
}

func (h *Handler) refuse(w http.ResponseWriter, status int, reason, id string) {
	h.cfg.Log.Warn("vendor request refused", "reason", reason, "status", status, "vendor_sha256", netutil.Hashed(id))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"type":"redaction_proxy","message":%q}}`, "redaction proxy: "+reason)
}
