package vendor

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []string
}

type rig struct {
	h       *Handler
	st      *store.Store
	bus     *alarm.Bus
	up      *seen
	face    *httptest.Server
	realKey string
	token   string // the Claude subscription token
}

func newRig(t *testing.T) *rig {
	up := &seen{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		up.mu.Lock()
		up.reqs, up.body = append(up.reqs, r), append(up.body, string(b))
		up.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: two\n\n")
	}))
	t.Cleanup(upstream.Close)
	key := make([]byte, 32)
	rand.Read(key)
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), key, "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: quiet})
	realKey, token := "sk-ant-api03-"+testkit.Entropy(80, 11), "sk-ant-oat01-"+testkit.Entropy(80, 13)
	h, err := New(Config{Keys: map[string]string{"anthropic": realKey, "openai": "sk-proj-" + testkit.Entropy(48, 12), "claude-agent": token},
		Upstreams: map[string]string{"anthropic": upstream.URL, "openai": upstream.URL, "claude-agent": upstream.URL},
		Engine:    detect.New(st, detect.Config{}), Store: st, Alarms: bus, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	face := httptest.NewServer(h)
	t.Cleanup(face.Close)
	return &rig{h: h, st: st, bus: bus, up: up, face: face, realKey: realKey, token: token}
}

func (r *rig) post(t *testing.T, path, key, body string, hdr ...string) *http.Response {
	req, _ := http.NewRequest(http.MethodPost, r.face.URL+path, strings.NewReader(body))
	req.Header.Set("X-Api-Key", key)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestKeySwappedInAuthHeaderOnly(t *testing.T) {
	r := newRig(t)
	mk := r.h.Marker("anthropic")
	resp := r.post(t, "/v/anthropic/v1/messages?beta=true", mk, `{"messages":[{"content":"`+mk+` is the key"}]}`)
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(got) != "data: one\n\ndata: two\n\n" {
		t.Fatalf("%d %q", resp.StatusCode, got)
	}
	req, body := r.up.reqs[0], r.up.body[0]
	if req.URL.Path != "/v1/messages" || req.URL.RawQuery != "beta=true" || req.Header.Get("X-Api-Key") != r.realKey {
		t.Fatalf("upstream got %s %s key=%v", req.URL.Path, req.URL.RawQuery, req.Header.Get("X-Api-Key") == r.realKey)
	}
	// The marker in the body stays a marker.
	if strings.Contains(body, r.realKey) || !strings.Contains(body, mk) {
		t.Fatalf("body %q", body)
	}
}

// The Claude subscription token goes as a Bearer token to the messages
// endpoints only: it reaches more of the account than an API key does.
func TestClaudeTokenModelOnly(t *testing.T) {
	r := newRig(t)
	mk := r.h.Marker("claude-agent")
	send := func(method, path, auth string) int {
		req, _ := http.NewRequest(method, r.face.URL+path, strings.NewReader(`{"messages":[]}`))
		req.Header.Set("Authorization", "Bearer "+auth)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send("POST", "/v/claude-agent/v1/messages?beta=true", mk); code != 200 {
		t.Fatalf("messages: %d", code)
	}
	req := r.up.reqs[0]
	if req.URL.Path != "/v1/messages" || req.Header.Get("Authorization") != "Bearer "+r.token || req.Header.Get("X-Api-Key") != "" {
		t.Fatalf("upstream got %s, token swapped: %v", req.URL.Path, req.Header.Get("Authorization") == "Bearer "+r.token)
	}
	for _, c := range []struct{ method, path, auth string }{
		{"GET", "/v/claude-agent/v1/models", mk},
		{"POST", "/v/claude-agent/api/oauth/profile", mk},
		{"POST", "/v/claude-agent/v1/messages/batches", mk},
		{"GET", "/v/claude-agent/v1/messages", mk},
		{"POST", "/v/claude-agent/v1/messages", r.h.Marker("anthropic")}, // an API key's marker is no token here
	} {
		if code := send(c.method, c.path, c.auth); code < 400 {
			t.Errorf("%s %s: %d", c.method, c.path, code)
		}
	}
	if len(r.up.reqs) != 1 {
		t.Fatalf("%d requests reached the vendor", len(r.up.reqs))
	}
}

// A marker is a capability: another vendor's key, or a missing key, is no
// key here.
func TestOtherKeyRefused(t *testing.T) {
	r := newRig(t)
	for _, key := range []string{r.h.Marker("openai"), "", "dummy", r.h.Marker("anthropic") + "x"} {
		if resp := r.post(t, "/v/anthropic/v1/messages", key, `{}`); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("key %q: %d", key, resp.StatusCode)
		}
	}
	if len(r.up.reqs) != 0 {
		t.Fatalf("%d requests reached the vendor", len(r.up.reqs))
	}
}

// §9 test 2, vendor path: a known value in clear, in any form and any
// place, goes out as its marker and alarms; the session goes on.
func TestKnownValueRedacted(t *testing.T) {
	r := newRig(t)
	secret := testkit.GitHub(13)
	r.st.Register(secret, marker.Token, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	mk := r.h.Marker("anthropic")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"x":"` + secret + `"}`))
	zw.Close()
	cases := map[string]func() *http.Response{
		"body": func() *http.Response { return r.post(t, "/v/anthropic/v1/messages", mk, `{"x":"`+secret+`"}`) },
		"base64 body": func() *http.Response {
			return r.post(t, "/v/anthropic/v1/messages", mk, base64.StdEncoding.EncodeToString([]byte(secret)))
		},
		"query":  func() *http.Response { return r.post(t, "/v/anthropic/v1/messages?q="+secret, mk, `{}`) },
		"header": func() *http.Response { return r.post(t, "/v/anthropic/v1/messages", mk, `{}`, "X-Note", secret) },
		"gzip body": func() *http.Response {
			return r.post(t, "/v/anthropic/v1/messages", mk, gz.String(), "Content-Encoding", "gzip")
		},
		"the real key": func() *http.Response { return r.post(t, "/v/anthropic/v1/messages", mk, `{"k":"`+r.realKey+`"}`) },
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	for name, send := range cases {
		before, sent := len(r.bus.Recent(0)), len(r.up.reqs)
		if resp := send(); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
		if len(r.bus.Recent(0)) != before+1 {
			t.Errorf("%s: no alarm", name)
		}
		if len(r.up.reqs) != sent+1 {
			t.Fatalf("%s: the request didn't reach the vendor", name)
		}
		req := r.up.reqs[sent]
		got := req.URL.String() + " " + r.up.body[sent]
		for k, vs := range req.Header {
			if k != "X-Api-Key" {
				got += " " + k + ":" + strings.Join(vs, ",")
			}
		}
		for _, v := range []string{secret, b64, r.realKey} {
			if strings.Contains(got, v) {
				t.Errorf("%s: the vendor got a value in clear: %s", name, got)
			}
		}
		if !strings.Contains(got, "__redacted_") {
			t.Errorf("%s: no marker in its place: %s", name, got)
		}
	}
}

// §9 test 1, vendor part: transformed markers are harmless text.
func TestTransformedMarkersPass(t *testing.T) {
	r := newRig(t)
	secret := testkit.GitHub(14)
	tm, _ := r.st.Register(secret, marker.Token, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	rev := []byte(tm)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	x := []byte(tm)
	for i := range x {
		x[i] ^= 0x5a
	}
	sum := sha256.Sum256([]byte(tm))
	body := `{"r":"` + string(rev) + `","b":"` + base64.StdEncoding.EncodeToString([]byte(tm)) + `","x":"` + hex.EncodeToString(x) +
		`","h":"` + hex.EncodeToString(sum[:]) + `"}`
	if resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), body); resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	testkit.AssertNoLeak(t, r.up.body[0], "what the vendor got", secret)
	if len(r.bus.Recent(0)) != 0 {
		t.Fatal("alarm on harmless text")
	}
}

// A key the user gave in the TUI is bound to its vendor and works there,
// and only there.
func TestUserKeyBoundToVendor(t *testing.T) {
	r := newRig(t)
	userKey := "sk-ant-api03-" + testkit.Entropy(70, 15)
	mk, _ := BindKey(r.st, "anthropic", userKey)
	if resp := r.post(t, "/v/anthropic/v1/messages", mk, `{}`); resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if got := r.up.reqs[0].Header.Get("X-Api-Key"); got != userKey {
		t.Fatal("the user's key wasn't sent")
	}
	// The same marker toward another vendor is no key there.
	req, _ := http.NewRequest(http.MethodPost, r.face.URL+"/v/openai/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+mk)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-vendor: %d", resp.StatusCode)
	}
	// Nor is a marker of a value that isn't a vendor key.
	other, _ := r.st.Register(testkit.Entropy(40, 16), marker.APIKey, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if resp := r.post(t, "/v/anthropic/v1/messages", other, `{}`); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a file's key: %d", resp.StatusCode)
	}
}

func TestFrozenRefuses(t *testing.T) {
	r := newRig(t)
	for range 100 {
		r.bus.Raise(alarm.Event{Kind: "x"})
	}
	if resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{}`); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("%d", resp.StatusCode)
	}
}

func TestUnknownVendor(t *testing.T) {
	r := newRig(t)
	for _, p := range []string{"/v/nonesuch/v1/x", "/v1/messages", "/v/"} {
		if resp := r.post(t, p, r.h.Marker("anthropic"), `{}`); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

// A key first seen in a project file, then given for its vendor, works:
// the binding decides, not where the value was first seen.
func TestKeyFirstSeenElsewhere(t *testing.T) {
	r := newRig(t)
	k := "sk-ant-api03-" + testkit.Entropy(70, 17)
	r.st.Register(k, marker.APIKey, store.Origin{Source: store.SourceFile, Ref: ".env"})
	mk, _ := BindKey(r.st, "anthropic", k)
	if resp := r.post(t, "/v/anthropic/v1/messages", mk, `{}`); resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
}
