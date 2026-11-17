// Package llm is the LLM path (design §3.2). Claude Code reaches this
// handler through ANTHROPIC_BASE_URL. It redacts every request, swaps in the
// real API key, forwards to Anthropic and redacts every response.
package llm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/store"
)

// Config configures the handler.
type Config struct {
	Upstream *url.URL // Anthropic API base URL
	APIKey   string   // the real key; the agent only has a dummy (D-19)
	// OAuthToken is a subscription's token, in place of the API key
	// ("claude setup-token"). The agent only has a dummy of it too.
	OAuthToken string
	Client     *http.Client // for upstream requests
	Log        *slog.Logger
	DumpLimit  int   // personal-data values per tool result before it is withheld (D-72)
	MaxBody    int64 // largest request or response body accepted
	// Debug logs what the client sends, to find out what a client needs:
	// paths in full, header names, the values of a few headers that hold
	// no secret, the kind of credential, the body's top-level keys. No
	// credential and no value of the body is logged. Not for real use: a
	// path may hold a value.
	Debug bool
}

// Handler serves the LLM endpoint. It is safe for concurrent use.
type Handler struct {
	cfg    Config
	engine *detect.Engine
	store  *store.Store
	cache  *blockCache
}

// New returns a handler that redacts with eng and registers values in st.
func New(cfg Config, eng *detect.Engine, st *store.Store) *Handler {
	if cfg.DumpLimit <= 0 {
		cfg.DumpLimit = 50
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 64 << 20
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Client == nil {
		cfg.Client = http.DefaultClient
	}
	return &Handler{cfg: cfg, engine: eng, store: st, cache: newBlockCache(8192)}
}

// Only these endpoints are forwarded; every other one is denied (D-69).
var allowedPaths = map[string]bool{
	"/v1/messages":              true,
	"/v1/messages/count_tokens": true,
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.cfg.Debug {
		h.debugRequest(r)
	}
	if r.Method != http.MethodPost || !allowedPaths[r.URL.Path] {
		h.deny(w, r, http.StatusForbidden, "permission_error", "endpoint not allowed")
		return
	}
	for k, vs := range r.URL.Query() {
		if k != "beta" || len(vs) != 1 || vs[0] != "true" {
			h.deny(w, r, http.StatusForbidden, "permission_error", "query parameter not allowed")
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.cfg.MaxBody))
	if err != nil {
		h.deny(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large or unreadable")
		return
	}
	if h.cfg.Debug {
		h.debugBody(r, body)
	}
	out, st, err := h.redactRequest(body)
	if err != nil {
		// Fail closed (N4): a request that couldn't be scanned is never forwarded.
		h.deny(w, r, http.StatusBadRequest, "invalid_request_error", "request could not be scanned")
		return
	}
	h.flush()
	h.cfg.Log.Info("llm request", "path", r.URL.Path, "redacted", st.total, "types", st.byType)

	up, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.upstreamURL(r), bytes.NewReader(out))
	if err != nil {
		h.deny(w, r, http.StatusBadGateway, "api_error", "upstream request failed")
		return
	}
	copyHeaders(up.Header, r.Header, requestHeaderAllowed)
	up.Header.Set("Content-Type", "application/json")
	switch {
	case h.cfg.APIKey != "":
		up.Header.Set("X-Api-Key", h.cfg.APIKey)
	case h.cfg.OAuthToken != "":
		up.Header.Set("Authorization", "Bearer "+h.cfg.OAuthToken)
	default:
		// No proxy key: forward the client's own credentials (subscription
		// login). Testing only: the credential then lives in the agent
		// container, which D-19 forbids for real use.
		for _, name := range []string{"Authorization", "X-Api-Key"} {
			if v := r.Header.Get(name); v != "" {
				up.Header.Set(name, v)
			}
		}
	}
	resp, err := h.cfg.Client.Do(up)
	if err != nil {
		h.deny(w, r, http.StatusBadGateway, "api_error", "upstream request failed")
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header, responseHeaderAllowed)
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		h.relayStream(w, resp)
		return
	}
	h.relayBody(w, r, resp)
}

func (h *Handler) upstreamURL(r *http.Request) string {
	u := *h.cfg.Upstream
	u.Path = strings.TrimRight(u.Path, "/") + r.URL.Path
	u.RawQuery = r.URL.RawQuery // only beta=true gets this far
	return u.String()
}

func (h *Handler) relayBody(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, h.cfg.MaxBody+1))
	if err != nil || int64(len(body)) > h.cfg.MaxBody {
		h.deny(w, r, http.StatusBadGateway, "api_error", "upstream response unreadable or too large")
		return
	}
	out, err := h.redactResponse(body)
	if err != nil {
		h.deny(w, r, http.StatusBadGateway, "api_error", "upstream response could not be scanned")
		return
	}
	if resp.StatusCode >= 400 {
		// Logged after redaction, so the log never holds a real value.
		msg := string(out)
		if len(msg) > 1000 {
			msg = msg[:1000] + "…"
		}
		h.cfg.Log.Warn("upstream error", "path", r.URL.Path, "status", resp.StatusCode, "body", msg)
	}
	h.flush()
	w.WriteHeader(resp.StatusCode)
	w.Write(out)
}

func (h *Handler) responseOrigin() store.Origin {
	return store.Origin{Source: store.SourceResponse, Ref: h.cfg.Upstream.Host}
}

// deny answers with an error in the Anthropic API's format. Unknown paths
// are logged as a hash: the agent controls them, and logs never hold values (N2).
func (h *Handler) deny(w http.ResponseWriter, r *http.Request, status int, errType, msg string) {
	path := r.URL.Path
	if !allowedPaths[path] {
		sum := sha256.Sum256([]byte(path))
		path = "sha256:" + hex.EncodeToString(sum[:6])
	}
	h.cfg.Log.Warn("llm request denied", "method", r.Method, "path", path, "status", status, "reason", msg)
	body, _ := jsontree.Encode(jsontree.Obj("type", "error",
		"error", jsontree.Obj("type", errType, "message", "redaction proxy: "+msg)))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

// Headers whose values the debug log shows: versions and feature names.
var debugHeaderShown = map[string]bool{"accept": true, "anthropic-beta": true, "anthropic-version": true,
	"content-type": true, "user-agent": true, "x-app": true}

func (h *Handler) debugRequest(r *http.Request) {
	var headers, query []string
	for k, vs := range r.Header {
		name := strings.ToLower(k)
		if debugHeaderShown[name] || strings.HasPrefix(name, "x-stainless-") {
			name += "=" + strings.Join(vs, ",")
		}
		headers = append(headers, name)
	}
	for k := range r.URL.Query() {
		query = append(query, k)
	}
	slices.Sort(headers)
	slices.Sort(query)
	h.cfg.Log.Info("debug request", "method", r.Method, "path", r.URL.Path, "query_keys", query, "headers", headers,
		"authorization", credentialKind(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")),
		"x_api_key", credentialKind(r.Header.Get("X-Api-Key")))
}

// credentialKind names a credential by Anthropic's prefix for its kind.
func credentialKind(v string) string {
	switch {
	case v == "":
		return "none"
	case strings.HasPrefix(v, "sk-ant-oat"):
		return "oauth token"
	case strings.HasPrefix(v, "sk-ant-api"):
		return "api key"
	}
	return "other"
}

func (h *Handler) debugBody(r *http.Request, body []byte) {
	var top map[string]json.RawMessage
	json.Unmarshal(body, &top)
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var model string
	json.Unmarshal(top["model"], &model)
	h.cfg.Log.Info("debug body", "path", r.URL.Path, "keys", keys, "model", model)
}

func (h *Handler) flush() {
	if err := h.store.Flush(); err != nil {
		h.cfg.Log.Error("marker store flush failed", "err", err)
	}
}

func copyHeaders(dst, src http.Header, allowed func(string) bool) {
	for k, vs := range src {
		if !allowed(strings.ToLower(k)) {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// Request headers that reach Anthropic. Everything else, including the
// agent's dummy credentials and cookies, is dropped.
func requestHeaderAllowed(name string) bool {
	switch name {
	case "accept", "user-agent", "x-app":
		return true
	}
	return strings.HasPrefix(name, "anthropic-") || strings.HasPrefix(name, "x-stainless-") ||
		strings.HasPrefix(name, "x-claude-code-")
}

func responseHeaderAllowed(name string) bool {
	switch name {
	case "content-type", "request-id", "retry-after", "x-should-retry", "cache-control":
		return true
	}
	return strings.HasPrefix(name, "anthropic-ratelimit-")
}
