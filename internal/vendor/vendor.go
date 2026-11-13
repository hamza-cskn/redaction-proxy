// Package vendor is the proxy's vendor face (brief §5.2): the sandbox's
// LLM traffic, to any of several vendors. The engine holds markers only,
// so nothing is translated here. A request goes out unchanged but for one
// header: the auth header carries the marker of this vendor's key, and only
// there, toward that vendor, is it swapped for the real key. Any value the
// dictionary knows, found in clear in the URL, a header or the body, in any
// form the dictionary recognises, blocks the request and raises an alarm
// (invariant 3); nothing is rewritten. Responses pass through untouched.
package vendor

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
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
}

// Vendors are the vendors the launcher knows. Adding one is a line here.
var Vendors = []Vendor{
	{ID: "anthropic", Upstream: "https://api.anthropic.com", Header: "X-Api-Key", Env: "ANTHROPIC_API_KEY", BasePath: "/v1"},
	{ID: "openai", Upstream: "https://api.openai.com", Header: "Authorization", Scheme: "Bearer ", Env: "OPENAI_API_KEY", BasePath: "/v1"},
	{ID: "google", Upstream: "https://generativelanguage.googleapis.com", Header: "X-Goog-Api-Key", Env: "GEMINI_API_KEY", BasePath: "/v1beta"},
	{ID: "deepseek", Upstream: "https://api.deepseek.com", Header: "Authorization", Scheme: "Bearer ", Env: "DEEPSEEK_API_KEY", BasePath: "/v1"},
	{ID: "xai", Upstream: "https://api.x.ai", Header: "Authorization", Scheme: "Bearer ", Env: "XAI_API_KEY", BasePath: "/v1"},
	{ID: "openrouter", Upstream: "https://openrouter.ai/api", Header: "Authorization", Scheme: "Bearer ", Env: "OPENROUTER_API_KEY", BasePath: "/v1"},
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

// BindHost is the binding a vendor's key carries: it may go to that vendor
// only (invariant 4). A binding, not the entry's first origin, so a key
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
	sort.Strings(out)
	return out
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/v/")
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
	body, err := readBody(r, h.cfg.MaxBody)
	if err != nil {
		h.refuse(w, http.StatusBadRequest, err.Error(), id)
		return
	}
	// The auth header must carry, as its marker, a key bound to this vendor:
	// the launcher's, or one the user gave in the TUI (a marker is a
	// capability, invariant 4).
	cred := strings.TrimPrefix(r.Header.Get(b.v.Header), b.v.Scheme)
	key, ok := h.keyFor(id, cred)
	if !ok {
		h.refuse(w, http.StatusUnauthorized, "the request doesn't carry a key of this vendor's", id)
		return
	}
	// Everything the sandbox wrote, but the credential: no known value in
	// clear (invariant 3).
	var parts []string
	parts = append(parts, r.URL.EscapedPath(), r.URL.RawQuery)
	for k, vs := range r.Header {
		if strings.EqualFold(k, b.v.Header) {
			continue
		}
		parts = append(parts, k)
		parts = append(parts, vs...)
	}
	parts = append(parts, string(body))
	for _, p := range parts {
		if hit := h.known(p); hit != nil {
			h.cfg.Alarms.Raise(alarm.Event{Face: "vendor", Kind: "known value in a request to an LLM vendor", MarkerID: hit.ID,
				Type: string(hit.Type), Dest: id, Detail: "the request was not sent"})
			h.refuse(w, http.StatusForbidden, "the request holds a value the sandbox must not have", id)
			return
		}
	}
	up := *b.upstream
	up.Path = strings.TrimRight(up.Path, "/") + "/" + sub
	up.RawPath = ""
	up.RawQuery = r.URL.RawQuery
	out, err := http.NewRequestWithContext(r.Context(), r.Method, up.String(), bytes.NewReader(body))
	if err != nil {
		h.refuse(w, http.StatusBadRequest, "invalid request", id)
		return
	}
	for k, vs := range r.Header {
		out.Header[k] = vs
	}
	for _, k := range append(credentialHeaders, "Content-Encoding", "Content-Length", "Connection", "Te", "Trailer",
		"Transfer-Encoding", "Upgrade", "Keep-Alive", "Proxy-Connection", "Host") {
		out.Header.Del(k)
	}
	out.Header.Set(b.v.Header, b.v.Scheme+key)
	out.ContentLength = int64(len(body))
	resp, err := h.cfg.Client.Do(out)
	if err != nil {
		h.refuse(w, http.StatusBadGateway, "upstream request failed", id)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		switch strings.ToLower(k) {
		case "connection", "transfer-encoding", "keep-alive", "set-cookie":
			continue
		}
		w.Header()[k] = vs
	}
	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			w.Write(buf[:n])
			if fl != nil {
				fl.Flush()
			}
		}
		if err != nil {
			break
		}
	}
	h.cfg.Log.Info("vendor request", "vendor", id, "status", resp.StatusCode)
}

// keyFor returns the key whose marker is cred, if it is bound to vendor id.
func (h *Handler) keyFor(id, cred string) (string, bool) {
	ms := marker.FindAll(cred)
	if len(ms) != 1 || ms[0].Start != 0 || ms[0].End != len(cred) || ms[0].Type != marker.APIKey {
		return "", false
	}
	e, ok := h.cfg.Store.InScope(ms[0].ID)
	if !ok || e.Type != marker.APIKey || !h.cfg.Store.Bound(e.ID, BindHost(id), "auth") {
		return "", false
	}
	return e.Value, true
}

// known finds a dictionary value in s; markers are masked first, so a
// marker never counts as the value it stands for.
func (h *Handler) known(s string) *detect.KnownHit {
	if s == "" {
		return nil
	}
	b := []byte(s)
	for _, m := range marker.FindAll(s) {
		for i := m.Start; i < m.End; i++ {
			b[i] = 0
		}
	}
	if hits := h.cfg.Engine.KnownHits(string(b)); len(hits) > 0 {
		return &hits[0]
	}
	return nil
}

func readBody(r *http.Request, limit int64) ([]byte, error) {
	var rd io.Reader = io.LimitReader(r.Body, limit+1)
	switch enc := strings.ToLower(r.Header.Get("Content-Encoding")); enc {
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
	sum := sha256.Sum256([]byte(id))
	h.cfg.Log.Warn("vendor request refused", "reason", reason, "status", status, "vendor_sha256", hex.EncodeToString(sum[:6]))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"type":"redaction_proxy","message":%q}}`, "redaction proxy: "+reason)
}
