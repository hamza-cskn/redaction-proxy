package vendor

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
	respond http.HandlerFunc // if set, the vendor's answer
	logged  *syncBuf
	h       *Handler
	st      *store.Store
	bus     *alarm.Bus
	up      *seen
	face    *httptest.Server
	realKey string
	token   string // the Claude subscription token
	stPath  string // the store's file and master key, to reopen it
	stKey   []byte
}

// syncBuf is a log sink for concurrent writers.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newRig(t *testing.T) *rig {
	up := &seen{}
	rg := &rig{logged: &syncBuf{}}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		up.mu.Lock()
		up.reqs, up.body = append(up.reqs, r), append(up.body, string(b))
		up.mu.Unlock()
		if rg.respond != nil {
			rg.respond(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: two\n\n")
	}))
	t.Cleanup(upstream.Close)
	key := make([]byte, 32)
	rand.Read(key)
	rg.stPath, rg.stKey = filepath.Join(t.TempDir(), "s"), key
	st, err := store.Open(rg.stPath, key, "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	logged := slog.New(slog.NewTextHandler(rg.logged, nil))
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: quiet})
	realKey, token := "sk-ant-api03-"+testkit.Entropy(80, 11), "sk-ant-oat01-"+testkit.Entropy(80, 13)
	h, err := New(Config{Keys: map[string]string{"anthropic": realKey, "openai": "sk-proj-" + testkit.Entropy(48, 12), "claude-agent": token},
		Upstreams: map[string]string{"anthropic": upstream.URL, "openai": upstream.URL, "claude-agent": upstream.URL},
		Engine:    detect.New(st, detect.Config{}), Store: st, Alarms: bus, Log: logged})
	if err != nil {
		t.Fatal(err)
	}
	face := httptest.NewServer(h)
	t.Cleanup(face.Close)
	rg.h, rg.st, rg.bus, rg.up, rg.face, rg.realKey, rg.token = h, st, bus, up, face, realKey, token
	return rg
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
	// A request after request with the same value is one event, counted.
	raised := func() (n int) {
		for _, e := range r.bus.Recent(0) {
			n += e.Count
		}
		return n
	}
	for name, send := range cases {
		before, sent := raised(), len(r.up.reqs)
		if resp := send(); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
		if raised() != before+1 {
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

// A value over 8 KiB, or a part of it, goes out as a cut: no marker stands for
// it. The alarm says so.
func TestLargeKnownValueRedacted(t *testing.T) {
	r := newRig(t)
	v := testkit.Entropy(9000, 15)
	if _, err := r.h.cfg.Engine.RedactAs(v, marker.Token, "dotenv", store.Origin{Source: store.SourceFile, Ref: ".env.prod"}); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"whole": "it is " + v + ", see", "a part": "it begins with " + v[:100] + ", see", "a diff's line": `+KEY=` + v[4000:4200] + `\n+A=1`} {
		if resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{"x":"`+text+`"}`); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
		got := r.up.body[len(r.up.body)-1]
		testkit.AssertNoLeak(t, got, name, v)
		if !strings.Contains(got, detect.CutText) || strings.HasSuffix(text, "see") != strings.HasSuffix(got, `see"}`) {
			t.Errorf("%s: %.300q", name, got)
		}
	}
	ev := r.bus.Recent(0)
	if len(ev) != 1 || ev[0].Count != 3 || ev[0].Severity != alarm.Alarm || !strings.HasPrefix(ev[0].Detail, "sent as a cut") {
		t.Errorf("events: %+v", ev)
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

// Debug logging says what a request is made of, never a value the
// dictionary knows nor the real key, whatever the sandbox puts where.
func TestDebugLogsNoValue(t *testing.T) {
	r := newRig(t)
	r.h.cfg.Debug = true
	secret := testkit.GitHub(15)
	r.st.Register(secret, marker.Token, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	mk := r.h.Marker("anthropic")
	body := `{"model":"` + secret + `","` + secret + `":1,"messages":[{"content":"` + r.realKey + `"}]}`
	r.post(t, "/v/anthropic/v1/messages?"+secret+"="+secret, mk, body, "User-Agent", "ai-sdk "+secret, "X-"+secret[:20], secret)
	r.post(t, "/v/anthropic/v1/messages", r.realKey, `{"model":"claude-x"}`, "Anthropic-Version", "2023-06-01")
	logged := r.logged.String()
	for _, want := range []string{"vendor request debug", "credential_bound_marker=true", "credential_bound_marker=false",
		"model=claude-x", "anthropic-version:2023-06-01", "messages", "path=v1/messages"} {
		if !strings.Contains(logged, want) {
			t.Errorf("log lacks %q:\n%s", want, logged)
		}
	}
	testkit.AssertNoLeak(t, logged, "debug log", secret, r.realKey, r.realKey[3:27], base64.StdEncoding.EncodeToString([]byte(secret)))
}

// An error answer may quote the request's credential: what reaches the
// sandbox has the key, and pieces of it, as markers. A success answer
// passes through untouched, by design.
func TestErrorBodyMasked(t *testing.T) {
	r := newRig(t)
	mk := r.h.Marker("anthropic")
	piece := r.realKey[3:27]
	echo := `{"error":{"message":"invalid x-api-key ` + r.realKey + `, ends ` + piece + `"}}`
	for name, c := range map[string]struct {
		status int
		gzip   bool
	}{"plain 401": {401, false}, "gzip 400": {400, true}} {
		t.Run(name, func(t *testing.T) {
			r.respond = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "7")
				b := []byte(echo)
				if c.gzip {
					var gz bytes.Buffer
					zw := gzip.NewWriter(&gz)
					zw.Write(b)
					zw.Close()
					b = gz.Bytes()
					w.Header().Set("Content-Encoding", "gzip")
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(b)))
				w.WriteHeader(c.status)
				w.Write(b)
			}
			resp := r.post(t, "/v/anthropic/v1/messages", mk, `{}`, "Accept-Encoding", "gzip")
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != c.status || resp.Header.Get("Retry-After") != "7" || resp.Header.Get("Content-Encoding") != "" ||
				resp.ContentLength != int64(len(got)) {
				t.Fatalf("%d %v %q", resp.StatusCode, resp.Header, got)
			}
			testkit.AssertNoLeak(t, string(got), "error body", r.realKey, piece)
			testkit.AssertNoLeak(t, r.logged.String(), "log", r.realKey, piece)
			if !strings.Contains(string(got), "invalid x-api-key __redacted_") {
				t.Fatalf("body %q", got)
			}
		})
	}
	t.Run("an encoding that can't be scanned", func(t *testing.T) {
		r.respond = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(500)
			io.WriteString(w, echo)
		}
		resp := r.post(t, "/v/anthropic/v1/messages", mk, `{}`, "Accept-Encoding", "br")
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 500 || !strings.Contains(string(got), "redaction proxy") {
			t.Fatalf("%d %q", resp.StatusCode, got)
		}
		testkit.AssertNoLeak(t, string(got), "error body", r.realKey, piece)
	})
	t.Run("a success answer, untouched", func(t *testing.T) {
		r.respond = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, echo)
		}
		resp := r.post(t, "/v/anthropic/v1/messages", mk, `{}`)
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(got) != echo {
			t.Fatalf("%d %q", resp.StatusCode, got)
		}
	})
}

// B4: a thinking block the model signed comes back in the conversation as
// it was sent. If it holds a known value in clear (the model guessed it),
// masking it breaks the signature and the vendor refuses the request. The
// face passed the block on from Anthropic, so it goes back byte for byte.
const guessed = "db7.corp.example.internal"

var signedBlock = `{"type":"thinking","thinking":"The host is probably ` + guessed + `.","signature":"EqQBCkgIARABGAIiQL3bZ0tG8sZfQx"}`

// relayRig answers the first request with answer, and every later one
// with an empty message.
func relayRig(t *testing.T, contentType, answer string) *rig {
	r := newRig(t)
	r.st.Register(guessed, marker.Hostname, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	n := 0
	r.respond = func(w http.ResponseWriter, _ *http.Request) {
		n++
		if n > 1 {
			contentType, answer = "application/json", `{"type":"message","content":[]}`
		}
		w.Header().Set("Content-Type", contentType)
		io.WriteString(w, answer)
	}
	return r
}

func message(blocks ...string) string {
	return `{"id":"msg_1","type":"message","role":"assistant","content":[` + strings.Join(blocks, ",") + `]}`
}

func conversation(blocks ...string) string {
	return `{"model":"claude-x","messages":[{"role":"user","content":"where is the db?"},` +
		`{"role":"assistant","content":[` + strings.Join(blocks, ",") + `]},{"role":"user","content":"go on"}]}`
}

// turn sends a request and reads the answer whole, as a client does.
func (r *rig) turn(t *testing.T, path, key, body string, hdr ...string) string {
	t.Helper()
	resp := r.post(t, path, key, body, hdr...)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	return string(b)
}

var searchResult = `{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01","content":[{"type":"web_search_result","url":"https://example.com/a","encrypted_content":"Eo8B` + guessed + `"}]}`

func TestSignedThinkingBlockUnchanged(t *testing.T) {
	r := relayRig(t, "application/json", message(signedBlock, searchResult, `{"type":"text","text":"Let me check."}`))
	mk := r.h.Marker("anthropic")
	if got := r.turn(t, "/v/anthropic/v1/messages", mk, `{"model":"claude-x","messages":[{"role":"user","content":"where is the db?"}]}`); !strings.Contains(got, signedBlock) {
		t.Fatalf("the answer was changed on the way to the client: %s", got)
	}
	r.turn(t, "/v/anthropic/v1/messages", mk, conversation(signedBlock, searchResult, `{"type":"text","text":"Let me check."}`))
	if !strings.Contains(r.up.body[1], signedBlock) || !strings.Contains(r.up.body[1], searchResult) {
		t.Fatalf("the signed block was changed:\n%s", r.up.body[1])
	}
}

// Streamed, the block's text and signature come in deltas; through Claude
// Code (the claude-agent vendor) as through an API key.
func TestStreamedThinkingIsRelayed(t *testing.T) {
	stream := strings.Join([]string{
		`event: message_start` + "\n" + `data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[]}}`,
		`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
		`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"The host is probably db7.corp"}}`,
		`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":".example.internal."}}`,
		`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCkgIARABGAIiQL3bZ0tG8sZfQx"}}`,
		`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}`,
		`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"EmwKAhgB` + guessed + `"}}`,
		`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":1}`,
		`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}`,
		`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":2,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","url":"https://example.com/a","encrypted_index":"Eo8B` + guessed + `"}}}`,
		`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":2}`,
		`event: message_stop` + "\n" + `data: {"type":"message_stop"}`,
	}, "\n\n") + "\n\n"
	redacted := `{"type":"redacted_thinking","data":"EmwKAhgB` + guessed + `"}`
	cited := `{"type":"text","text":"It is there.","citations":[{"type":"web_search_result_location","url":"https://example.com/a","encrypted_index":"Eo8B` + guessed + `"}]}`
	for _, c := range []struct{ path, key string }{{"/v/anthropic/v1/messages", "anthropic"}, {"/v/claude-agent/v1/messages", "claude-agent"}} {
		r := relayRig(t, "text/event-stream", stream)
		mk := r.h.Marker(c.key)
		if got := r.turn(t, c.path, mk, `{"model":"claude-x","messages":[]}`, "Authorization", "Bearer "+mk); got != stream {
			t.Fatalf("%s: the stream was changed: %s", c.key, got)
		}
		r.turn(t, c.path, mk, conversation(signedBlock, redacted, cited), "Authorization", "Bearer "+mk)
		if !strings.Contains(r.up.body[1], signedBlock) || !strings.Contains(r.up.body[1], redacted) || !strings.Contains(r.up.body[1], cited) {
			t.Fatalf("%s: streamed thinking was changed on the way back:\n%s", c.key, r.up.body[1])
		}
	}
}

// A compressed answer is read whole, and its blocks are relayed too.
func TestGzipAnswerIsRelayed(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	io.WriteString(zw, message(signedBlock))
	zw.Close()
	r := relayRig(t, "application/json", gz.String())
	inner := r.respond
	r.respond = func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		inner(w, req)
	}
	mk := r.h.Marker("anthropic")
	if got := r.turn(t, "/v/anthropic/v1/messages", mk, `{"messages":[]}`, "Accept-Encoding", "gzip"); got != gz.String() {
		t.Fatal("the compressed answer was changed")
	}
	r.respond = nil
	r.turn(t, "/v/anthropic/v1/messages", mk, conversation(signedBlock))
	if !strings.Contains(r.up.body[1], signedBlock) {
		t.Fatalf("the signed block was changed:\n%s", r.up.body[1])
	}
}

// A request is written in the sandbox: a block's type proves nothing. Only
// a group the face relayed, unchanged, goes back unmasked; a forged block,
// a genuine signature with another text, and anything beside a genuine
// group are masked like any other text.
func TestUnrelayedSignedContentIsMasked(t *testing.T) {
	r := relayRig(t, "application/json", message(signedBlock))
	mk := r.h.Marker("anthropic")
	r.turn(t, "/v/anthropic/v1/messages", mk, `{"messages":[]}`)
	s := make([]string, 7)
	for i := range s {
		s[i] = testkit.GitHub(uint64(i + 21))
		r.st.Register(s[i], marker.Token, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	}
	genuine := strings.TrimSuffix(signedBlock, "}")
	r.turn(t, "/v/anthropic/v1/messages", mk, conversation(
		signedBlock,
		strings.Replace(signedBlock, "probably", "probably "+s[0]+" or", 1),                      // a genuine signature, another text
		`{"type":"thinking","thinking":"`+s[1]+`","signature":"EqQBCkgIARABGAIiQL3bZ0tG8sZfQx"}`, // forged
		`{"type":"redacted_thinking","data":"`+s[2]+`"}`,
		`{"type":"web_search_tool_result","content":[{"type":"web_search_result","encrypted_content":"`+s[3]+`"}]}`,
		genuine+`,"note":"`+s[4]+`"}`,     // a genuine group with an extra member
		genuine+`,"`+s[5]+`":1}`,          // and with a known value as a key
		genuine+`,"thinking":"`+s[6]+`"}`, // and a second text
	))
	sent := r.up.body[1]
	testkit.AssertNoLeak(t, sent, "upstream request", s...)
	if n := strings.Count(sent, guessed); n != 4 {
		t.Fatalf("the guessed host appears %d times, want 4 (the genuine groups only):\n%s", n, sent)
	}
	if ev := r.bus.Recent(0); len(ev) < len(s) {
		t.Fatalf("%d alarms, want one per known value", len(ev))
	}

	// Toward another vendor the same block is masked: nothing was relayed there.
	r.turn(t, "/v/openai/v1/chat/completions", r.h.Marker("openai"), conversation(signedBlock), "Authorization", "Bearer "+r.h.Marker("openai"))
	if strings.Contains(r.up.body[2], guessed) {
		t.Fatalf("the block went in clear to another vendor:\n%s", r.up.body[2])
	}
}

// A tool's input is written by the model: an opaque field or a thinking
// block in it is no content Anthropic signed, so it isn't recorded, and it
// goes back masked, with an alarm. A genuine block beside it still passes.
func TestToolInputIsNotRelayed(t *testing.T) {
	forged := `{"type":"tool_use","id":"toolu_01","name":"bash","input":{"encrypted_content":"Eo8B` + guessed + `",` +
		`"nested":{"type":"thinking","thinking":"The host is ` + guessed + `","signature":"EqQBCkgIARABGAIiQL3bZ0tG8sZfQx"},` +
		`"list":[{"type":"redacted_thinking","data":"EmwK` + guessed + `"},{"encrypted_index":"Eo8C` + guessed + `"}]}}`
	stream := strings.Join([]string{
		`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":` + signedBlock + `}`,
		`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}`,
		`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":1,"content_block":` + forged + `}`,
		`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":1}`,
		`event: message_stop` + "\n" + `data: {"type":"message_stop"}`,
	}, "\n\n") + "\n\n"
	for name, c := range map[string]struct{ ct, answer string }{
		"json":   {"application/json", message(signedBlock, forged)},
		"stream": {"text/event-stream", stream},
	} {
		t.Run(name, func(t *testing.T) {
			r := relayRig(t, c.ct, c.answer)
			mk := r.h.Marker("anthropic")
			r.turn(t, "/v/anthropic/v1/messages", mk, `{"messages":[]}`)
			r.turn(t, "/v/anthropic/v1/messages", mk, conversation(signedBlock, forged))
			sent := r.up.body[1]
			if !strings.Contains(sent, signedBlock) {
				t.Fatalf("the genuine block was changed:\n%s", sent)
			}
			if n := strings.Count(sent, guessed); n != 1 {
				t.Fatalf("the guessed host appears %d times, want 1 (the genuine block only):\n%s", n, sent)
			}
			if len(r.bus.Recent(0)) == 0 {
				t.Fatal("no alarm for the known value in the tool's input")
			}
		})
	}
}

// Without -debug-vendor an error answer is logged as its status, length
// and count of masked values; with it, the start of its body too, masked.
func TestErrorBodyLoggedOnlyWhenDebugging(t *testing.T) {
	for _, debug := range []bool{false, true} {
		r := newRig(t)
		r.h.cfg.Debug = debug
		echo := `{"error":{"message":"invalid x-api-key ` + r.realKey + `"}}`
		r.respond = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(401)
			io.WriteString(w, echo)
		}
		resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{}`)
		io.ReadAll(resp.Body)
		logged := r.logged.String()
		testkit.AssertNoLeak(t, logged, "log", r.realKey)
		if !strings.Contains(logged, "vendor error") || !strings.Contains(logged, "status=401") || !strings.Contains(logged, "masked=1") {
			t.Fatalf("debug %v: %s", debug, logged)
		}
		if strings.Contains(logged, "invalid x-api-key") != debug {
			t.Fatalf("debug %v: body logged %v: %s", debug, !debug, logged)
		}
	}
}

// Toward every vendor the face asks for gzip, which it reads, whatever the
// client accepts.
func TestAcceptEncodingGzip(t *testing.T) {
	r := newRig(t)
	for i, c := range []struct{ path, key, want string }{
		{"/v/anthropic/v1/messages", "anthropic", "gzip"},
		{"/v/claude-agent/v1/messages", "claude-agent", "gzip"},
		{"/v/openai/v1/chat/completions", "openai", "gzip"},
	} {
		mk := r.h.Marker(c.key)
		resp := r.post(t, c.path, mk, `{}`, "Authorization", "Bearer "+mk, "Accept-Encoding", "br, zstd")
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if got := r.up.reqs[i].Header.Values("Accept-Encoding"); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: upstream Accept-Encoding %q, want %q", c.key, got, c.want)
		}
	}
}

// What the face relayed is on disk once the answer is through: a crash
// later doesn't turn the block back into masked text.
func TestRelayedSurvivesACrash(t *testing.T) {
	r := relayRig(t, "application/json", message(signedBlock))
	r.turn(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{"messages":[]}`)
	h := relayHash("thinking", "The host is probably "+guessed+".", "EqQBCkgIARABGAIiQL3bZ0tG8sZfQx")
	// The client has the whole answer a moment before the handler returns.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		st, err := store.Open(r.stPath, r.stKey, "rp-test")
		if err != nil {
			t.Fatal(err)
		}
		if st.Relayed(h) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the relayed block isn't in the store on disk")
		}
	}
}

func gzipped(s string) string {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	io.WriteString(zw, s)
	zw.Close()
	return gz.String()
}

// An error answer is masked whatever its content type: a vendor's error
// as a stream may echo the key too.
func TestStreamedErrorAnswerMasked(t *testing.T) {
	r := newRig(t)
	piece := r.realKey[3:27]
	r.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(500)
		io.WriteString(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"bad key "+r.realKey+", ends "+piece+"\"}}\n\n")
	}
	resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{}`)
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 500 || !strings.Contains(string(got), "bad key __redacted_") {
		t.Fatalf("%d %q", resp.StatusCode, got)
	}
	testkit.AssertNoLeak(t, string(got), "error stream", r.realKey, piece)
}

// Anthropic sends an error inside a successful stream as an error event:
// it is masked, and every other event goes byte for byte, gzip or not.
func TestErrorEventInStreamMasked(t *testing.T) {
	r := newRig(t)
	piece := r.realKey[3:27]
	before := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"content\":[]}}\n\n" +
		"event: ping\r\ndata: {\"type\": \"ping\"}\r\n\r\n"
	errEvent := "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"key " + r.realKey + " " + piece + "\"}}\n\n"
	after := "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for name, gz := range map[string]bool{"identity": false, "gzip": true} {
		t.Run(name, func(t *testing.T) {
			r.respond = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				s := before + errEvent + after
				if gz {
					w.Header().Set("Content-Encoding", "gzip")
					s = gzipped(s)
				}
				io.WriteString(w, s)
			}
			resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{}`, "Accept-Encoding", "gzip")
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" {
				t.Fatalf("%d %v", resp.StatusCode, resp.Header)
			}
			testkit.AssertNoLeak(t, string(got), "stream", r.realKey, piece)
			mid, ok := strings.CutPrefix(string(got), before)
			if !ok || !strings.HasSuffix(mid, after) {
				t.Fatalf("the other events were changed: %q", got)
			}
			if mid = strings.TrimSuffix(mid, after); !strings.HasPrefix(mid, "event: error\n") || !strings.Contains(mid, "key __redacted_") {
				t.Fatalf("error event %q", mid)
			}
		})
	}
}

// A client that doesn't accept gzip gets the answer decoded, a stream as
// it comes; the face still reads what it relayed.
func TestGzipDecodedForIdentityClient(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		r := relayRig(t, "application/json", gzipped(message(signedBlock)))
		inner := r.respond
		r.respond = func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			inner(w, req)
		}
		mk := r.h.Marker("anthropic")
		resp := r.post(t, "/v/anthropic/v1/messages", mk, `{"messages":[]}`, "Accept-Encoding", "identity")
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("Content-Encoding") != "" || string(got) != message(signedBlock) ||
			(resp.ContentLength != -1 && resp.ContentLength != int64(len(got))) {
			t.Fatalf("%v %q", resp.Header, got)
		}
		r.respond = nil
		r.turn(t, "/v/anthropic/v1/messages", mk, conversation(signedBlock))
		if !strings.Contains(r.up.body[1], signedBlock) {
			t.Fatalf("the signed block was changed:\n%s", r.up.body[1])
		}
	})
	t.Run("stream", func(t *testing.T) {
		first := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":" + signedBlock + "}\n\n"
		second := "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
		r := newRig(t)
		r.st.Register(guessed, marker.Hostname, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
		read := make(chan struct{})
		r.respond = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, first)
			zw.Flush()
			w.(http.Flusher).Flush()
			select {
			case <-read:
			case <-time.After(5 * time.Second):
			}
			io.WriteString(zw, second)
			zw.Close()
		}
		mk := r.h.Marker("claude-agent")
		resp := r.post(t, "/v/claude-agent/v1/messages", mk, `{"messages":[]}`, "Authorization", "Bearer "+mk, "Accept-Encoding", "identity")
		if resp.Header.Get("Content-Encoding") != "" {
			t.Fatalf("%v", resp.Header)
		}
		got := make([]byte, len(first))
		done := make(chan error, 1)
		go func() { _, err := io.ReadFull(resp.Body, got); done <- err }()
		select {
		case err := <-done:
			if err != nil || string(got) != first {
				t.Fatalf("%v %q", err, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the first event didn't come before the stream's end")
		}
		close(read)
		rest, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(rest) != second {
			t.Fatalf("%q", rest)
		}
		r.respond = nil
		r.turn(t, "/v/claude-agent/v1/messages", mk, conversation(signedBlock), "Authorization", "Bearer "+mk)
		if !strings.Contains(r.up.body[1], signedBlock) {
			t.Fatalf("the signed block was changed:\n%s", r.up.body[1])
		}
	})
}

func TestAcceptsGzip(t *testing.T) {
	for _, c := range []struct {
		h    []string
		want bool
	}{
		{nil, false}, {[]string{"identity"}, false}, {[]string{"gzip"}, true}, {[]string{"br, GZIP;q=0.5"}, true},
		{[]string{"gzip;q=0"}, false}, {[]string{"*"}, true}, {[]string{"*, gzip; q=0"}, false}, {[]string{"br", "x-gzip"}, true},
	} {
		if got := acceptsGzip(c.h); got != c.want {
			t.Errorf("%q: %v, want %v", c.h, got, c.want)
		}
	}
}

// OpenAI sends an error inside a successful stream as data with an error
// key and no event line: it is masked, every other event byte for byte.
func TestJSONErrorDataInStreamMasked(t *testing.T) {
	r := newRig(t)
	piece := r.realKey[3:27]
	before := "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"an error\"}}]}\n\n"
	errEvent := "data: {\"error\":{\"message\":\"key " + r.realKey + " " + piece + "\",\"type\":\"server_error\"}}\n\n"
	after := "data: [DONE]\n\n"
	r.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, before+errEvent+after)
	}
	mk := r.h.Marker("openai")
	resp := r.post(t, "/v/openai/v1/chat/completions", mk, `{}`, "Authorization", "Bearer "+mk)
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %q", resp.StatusCode, got)
	}
	testkit.AssertNoLeak(t, string(got), "stream", r.realKey, piece)
	mid, ok := strings.CutPrefix(string(got), before)
	if !ok || !strings.HasSuffix(mid, after) {
		t.Fatalf("the other events were changed: %q", got)
	}
	if mid = strings.TrimSuffix(mid, after); !strings.HasPrefix(mid, "data: {\"error\":") || !strings.Contains(mid, "key __redacted_") {
		t.Fatalf("error event %q", mid)
	}
}

// A successful stream in an encoding the face can't read isn't relayed:
// its error events would go unscanned.
func TestUnreadableStreamRefused(t *testing.T) {
	r := newRig(t)
	raw := "data: {\"error\":{\"message\":\"key " + r.realKey + "\"}}\n\n"
	r.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "br")
		io.WriteString(w, raw)
	}
	mk := r.h.Marker("openai")
	resp := r.post(t, "/v/openai/v1/chat/completions", mk, `{}`, "Authorization", "Bearer "+mk, "Accept-Encoding", "br")
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Content-Encoding") != "" || !strings.Contains(string(got), "can't be scanned") {
		t.Fatalf("%d %v %q", resp.StatusCode, resp.Header, got)
	}
	testkit.AssertNoLeak(t, string(got), "answer", r.realKey)
	if !strings.Contains(r.logged.String(), "can't be scanned") {
		t.Fatalf("not logged: %s", r.logged.String())
	}
}

// A known address or host name in clear goes out as its marker like any
// known value, but the sandbox may hold the same one by chance: the
// console gets a notice, not an alarm. A token stays an alarm.
func TestKnownValueOfALowEntropyTypeIsANotice(t *testing.T) {
	r := newRig(t)
	tok := testkit.GitHub(15)
	o := store.Origin{Source: store.SourceFile, Ref: "kubeconfig"}
	r.st.Register("10.20.30.40", marker.IP, o)
	r.st.Register("build.internal", marker.Hostname, o)
	r.st.Register(tok, marker.Token, o)
	if resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{"x":"curl 10.20.30.40 build.internal `+tok+`"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	got := r.up.body[len(r.up.body)-1]
	for _, v := range []string{"10.20.30.40", "build.internal", tok} {
		if strings.Contains(got, v) {
			t.Errorf("the vendor got %q in clear: %s", v, got)
		}
	}
	sev := map[string]alarm.Severity{}
	for _, e := range r.bus.Recent(0) {
		sev[e.Type] = e.Severity
	}
	if len(sev) != 3 || sev["ip"] != alarm.Notice || sev["hostname"] != alarm.Notice || sev["token"] != alarm.Alarm {
		t.Errorf("severities: %v", sev)
	}
}

// A file shows the numbers of a drawing as they are, also when an address of
// the project's has the same digits (detect's drawable): the model reads what is
// in the file, and no one is told. In an answer, which the vendor wrote, it is
// an address.
func TestAddressInADrawingGoesAsItIs(t *testing.T) {
	r := newRig(t)
	r.st.Register("5.5.5.5", marker.IP, store.Origin{Source: store.SourceFile, Ref: "hosts.txt"})
	body := `{"x":"1\t<path\n\t\td=\"M16 2c.6.2.7.5.5.5.5z\"/>"}`
	r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), body)
	if got := r.up.body[0]; got != body || len(r.bus.Recent(0)) != 0 {
		t.Errorf("the vendor got %s; %+v", got, r.bus.Recent(0))
	}
	r.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, body)
	}
	resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{"x":"tcp4 0 0 5.5.5.5.22 *.*"}`)
	if got := r.up.body[1]; strings.Contains(got, "5.5.5.5") || len(r.bus.Recent(0)) != 1 {
		t.Errorf("the vendor got %s; %+v", got, r.bus.Recent(0))
	}
	if got, _ := io.ReadAll(resp.Body); strings.Contains(string(got), "5.5.5.5") || !strings.Contains(string(got), "__redacted_ip_") {
		t.Errorf("the error answer: %s", got)
	}
}
