package llm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

const (
	ghToken  = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxYZ" // built, never literal
	antKey   = "sk-ant-" + "api03-Zq8RtW2pLm5Nx7Kc4Vb1Hs9Dj3Fg6Yu0Ea"
	realKey  = "real-api-key-for-tests"
	dummyKey = "dummy-key-in-the-sandbox"
)

type recorded struct {
	url    string
	header http.Header
	body   []byte
}

type fakeAnthropic struct {
	mu      sync.Mutex
	reqs    []recorded
	respond func(w http.ResponseWriter, body []byte)
}

func (f *fakeAnthropic) last(t *testing.T) recorded {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("upstream received no request")
	}
	return f.reqs[len(f.reqs)-1]
}

func setup(t *testing.T, respond func(w http.ResponseWriter, body []byte)) (*fakeAnthropic, *store.Store, *httptest.Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	fa, proxy := setupWith(t, st, io.Discard, respond)
	return fa, st, proxy
}

// setupWith serves the handler over st, logging to logs.
func setupWith(t *testing.T, st *store.Store, logs io.Writer, respond func(w http.ResponseWriter, body []byte)) (*fakeAnthropic, *httptest.Server) {
	t.Helper()
	fa := &fakeAnthropic{respond: respond}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fa.mu.Lock()
		fa.reqs = append(fa.reqs, recorded{r.URL.String(), r.Header.Clone(), b})
		fa.mu.Unlock()
		fa.respond(w, b)
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	h := New(Config{
		Upstream: u, APIKey: realKey, Client: up.Client(),
		Log: slog.New(slog.NewTextHandler(logs, nil)), DumpLimit: 5,
	}, detect.New(st, detect.Config{}), st)
	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	return fa, proxy
}

func jsonReply(body string) func(http.ResponseWriter, []byte) {
	return func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "tracking=1")
		io.WriteString(w, body)
	}
}

func post(t *testing.T, proxy *httptest.Server, path, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, proxy.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", dummyKey)
	req.Header.Set("Authorization", "Bearer "+dummyKey)
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("X-Custom-Secret", "do-not-forward")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid JSON %s: %v", b, err)
	}
	return m
}

func at(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			v = v.(map[string]any)[k]
		case int:
			v = v.([]any)[k]
		}
	}
	return v
}

const okMessage = `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"done"}],"stop_reason":"end_turn"}`

func TestRequestRedaction(t *testing.T) {
	thinking := `{"type":"thinking","thinking":"the token ` + ghToken + ` is in the prompt","signature":"sig123"}`
	// Anthropic sends the thinking block first; only relayed blocks go back unscanned (D-81).
	fa, st, proxy := setup(t, replies(`{"type":"message","role":"assistant","content":[`+thinking+`]}`, okMessage))
	post(t, proxy, "/v1/messages", `{"model":"claude-x","messages":[{"role":"user","content":"hi"}]}`)
	body := `{"model":"claude-x","max_tokens":1024,"system":"You are Claude Code.","messages":[
		{"role":"user","content":"deploy with token ` + ghToken + ` to 10.0.0.12"},
		{"role":"assistant","content":[` + thinking + `,
			{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"cat .env"}},
			{"type":"tool_use","id":"toolu_2","name":"Read","input":{"file_path":"/repo/shot.png"}}]},
		{"role":"user","content":[
			{"type":"tool_result","tool_use_id":"toolu_1","content":"DB_PASSWORD=hunter2!\nSERVICE_KEY=abc123xyz\nHOME=/root"},
			{"type":"tool_result","tool_use_id":"toolu_2","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}]}]}]}`

	resp := post(t, proxy, "/v1/messages?beta=true", body)
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("upstream Set-Cookie header reached the client")
	}
	got := fa.last(t)
	if got.url != "/v1/messages?beta=true" {
		t.Fatalf("upstream URL %q", got.url)
	}
	if got.header.Get("X-Api-Key") != realKey || got.header.Get("Authorization") != "" ||
		got.header.Get("X-Custom-Secret") != "" || got.header.Get("Anthropic-Version") == "" {
		t.Fatalf("upstream headers wrong: %v", got.header)
	}
	if bytes.Contains(got.body, []byte(dummyKey)) {
		t.Fatal("dummy key forwarded")
	}

	req := decode(t, got.body)
	user := standin.Markers(st, at(req, "messages", 0, "content").(string))
	if strings.Contains(user, ghToken) || strings.Contains(user, "10.0.0.12") ||
		!strings.Contains(user, "__redacted_token_") || !strings.Contains(user, "__redacted_ip_") {
		t.Fatalf("user message not redacted: %q", user)
	}
	th, _ := json.Marshal(at(req, "messages", 1, "content", 0))
	var orig any
	json.Unmarshal([]byte(thinking), &orig)
	want, _ := json.Marshal(orig)
	if !bytes.Equal(th, want) {
		t.Fatalf("thinking block changed:\n got %s\nwant %s", th, want)
	}
	result := at(req, "messages", 2, "content", 0, "content").(string)
	if strings.Contains(result, "hunter2") || strings.Contains(result, "abc123xyz") || !strings.Contains(result, "HOME=/root") {
		t.Fatalf("tool result not redacted with the secret-heavy profile: %q", result)
	}
	img := at(req, "messages", 2, "content", 1, "content", 0).(map[string]any)
	if img["type"] != "text" || !strings.Contains(img["text"].(string), "withheld") {
		t.Fatalf("image not withheld: %v", img)
	}
	if sys := req["system"].(string); !strings.HasPrefix(sys, "You are Claude Code.") || !strings.HasSuffix(sys, systemNote) {
		t.Fatalf("system note missing: %q", sys)
	}

	// The same request again gives byte-identical output (prompt cache, N1).
	post(t, proxy, "/v1/messages?beta=true", body)
	if again := fa.last(t); !bytes.Equal(again.body, got.body) {
		t.Fatal("redacted request differs between identical turns")
	}
}

func TestDeniedRequests(t *testing.T) {
	fa, _, proxy := setup(t, jsonReply(okMessage))
	for _, c := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodGet, "/v1/models", "", 403},
		{http.MethodPost, "/v1/complete", "{}", 403},
		{http.MethodPost, "/v1/messages/batches", "{}", 403},
		{http.MethodPost, "/v1/messages?debug=1", "{}", 403},
		{http.MethodPost, "/v1/messages", "{not json", 400},
		{http.MethodPost, "/v1/messages", `["array"]`, 400},
	} {
		req, _ := http.NewRequest(c.method, proxy.URL+c.path, strings.NewReader(c.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.status || !strings.Contains(string(b), "redaction proxy") {
			t.Errorf("%s %s: status %d body %s, want %d", c.method, c.path, resp.StatusCode, b, c.status)
		}
	}
	if len(fa.reqs) != 0 {
		t.Fatalf("denied requests reached upstream: %d", len(fa.reqs))
	}
}

func TestCountTokensRedacted(t *testing.T) {
	fa, _, proxy := setup(t, jsonReply(`{"input_tokens":12}`))
	resp := post(t, proxy, "/v1/messages/count_tokens?beta=true",
		`{"model":"m","messages":[{"role":"user","content":"mail alice@corp.io about 10.1.2.3"}]}`)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "input_tokens") {
		t.Fatalf("status %d body %s", resp.StatusCode, b)
	}
	got := fa.last(t)
	if bytes.Contains(got.body, []byte("alice@corp.io")) || bytes.Contains(got.body, []byte("10.1.2.3")) {
		t.Fatalf("count_tokens body not redacted: %s", got.body)
	}
}

func TestTaintSweepAcrossBlocks(t *testing.T) {
	fa, _, proxy := setup(t, jsonReply(okMessage))
	post(t, proxy, "/v1/messages", `{"model":"m","messages":[
		{"role":"user","content":"remember hunter2-xyzzy-42 for later"},
		{"role":"assistant","content":"ok"},
		{"role":"user","content":"DB_PASSWORD=hunter2-xyzzy-42"}]}`)
	if got := fa.last(t); bytes.Contains(got.body, []byte("hunter2-xyzzy-42")) {
		t.Fatalf("value learned in a later block left in an earlier one: %s", got.body)
	}
}

func TestDataDumpWithheld(t *testing.T) {
	fa, _, proxy := setup(t, jsonReply(okMessage))
	var rows []string
	for i := 0; i < 6; i++ {
		rows = append(rows, fmt.Sprintf("%d,user%d@corp.io", i, i))
	}
	post(t, proxy, "/v1/messages", `{"model":"m","messages":[
		{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"psql -c 'select * from users'"}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"`+strings.Join(rows, `\n`)+`"}]}]}`)
	got := fa.last(t)
	if bytes.Contains(got.body, []byte("@corp.io")) || !bytes.Contains(got.body, []byte("Output withheld: it contained 6 personal-data values")) {
		t.Fatalf("data dump not withheld: %s", got.body)
	}
}

func TestJSONResponseRedacted(t *testing.T) {
	_, st, proxy := setup(t, jsonReply(`{"type":"message","content":[{"type":"text","text":"connect to 10.20.30.40"},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ssh 10.20.30.40"}}]}`))
	resp := post(t, proxy, "/v1/messages", `{"model":"m","messages":[{"role":"user","content":"hi"}]}`)
	b, _ := io.ReadAll(resp.Body)
	b = []byte(standin.Markers(st, string(b)))
	if bytes.Contains(b, []byte("10.20.30.40")) || bytes.Count(b, []byte("__redacted_ip_")) != 2 {
		t.Fatalf("response not redacted: %s", b)
	}
	if !strings.Contains(string(b), `"name":"Bash"`) || !strings.Contains(string(b), `"id":"toolu_1"`) {
		t.Fatalf("structural fields changed: %s", b)
	}
}

type sse struct{ name, data string }

func sseBody(events []sse) string {
	var b strings.Builder
	for _, e := range events {
		fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", e.name, e.data)
	}
	return b.String()
}

func readEvents(t *testing.T, r io.Reader) []sse {
	t.Helper()
	var out []sse
	var cur sse
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			out = append(out, cur)
			cur = sse{}
		case strings.HasPrefix(line, "event: "):
			cur.name = line[len("event: "):]
		case strings.HasPrefix(line, "data: "):
			cur.data = line[len("data: "):]
		}
	}
	return out
}

func chunks(s string, n int) []string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	return append(out, s)
}

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestStreamRedaction(t *testing.T) {
	text := "Your key is " + ghToken + " and the host 10.0.0.12 is up. " + strings.Repeat("Some filler words to pass the window. ", 4)
	input := `{"command":"curl -H 'Authorization: Bearer ` + antKey + `' https://api.example.com"}`
	thinkingDelta := `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"plan: use 10.0.0.12"}}`

	events := []sse{
		{"message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[],"stop_reason":null,"usage":{"input_tokens":10,"output_tokens":1}}}`},
		{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`},
		{"content_block_delta", thinkingDelta},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"SIG=="}}`},
		{"content_block_stop", `{"type":"content_block_stop","index":0}`},
		{"ping", `{"type":"ping"}`},
		{"content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`},
	}
	for _, c := range chunks(text, 7) {
		events = append(events, sse{"content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":` + jsonStr(c) + `}}`})
	}
	events = append(events,
		sse{"content_block_stop", `{"type":"content_block_stop","index":1}`},
		sse{"content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_9","name":"Bash","input":{}}}`})
	for _, c := range chunks(input, 9) {
		events = append(events, sse{"content_block_delta", `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":` + jsonStr(c) + `}}`})
	}
	events = append(events,
		sse{"content_block_stop", `{"type":"content_block_stop","index":2}`},
		sse{"message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":50}}`},
		sse{"message_stop", `{"type":"message_stop"}`})

	_, st, proxy := setup(t, func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, sseBody(events))
	})
	resp := post(t, proxy, "/v1/messages", `{"model":"m","stream":true,"messages":[{"role":"user","content":"go"}]}`)
	raw, _ := io.ReadAll(resp.Body)
	got := readEvents(t, bytes.NewReader(raw))

	if got[0].name != "message_start" || got[len(got)-1].name != "message_stop" {
		t.Fatalf("event order wrong: first %q last %q", got[0].name, got[len(got)-1].name)
	}
	var gotText, gotInput strings.Builder
	sawThinking := false
	for _, e := range got {
		if e.data == thinkingDelta {
			sawThinking = true
			continue
		}
		if strings.Contains(e.data, ghToken) || strings.Contains(e.data, antKey) || strings.Contains(e.data, "10.0.0.12") {
			t.Fatalf("raw value in client stream: %s", e.data)
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(e.data), &ev); err != nil {
			t.Fatalf("invalid event JSON %q: %v", e.data, err)
		}
		if ev["type"] != "content_block_delta" {
			continue
		}
		d := ev["delta"].(map[string]any)
		switch d["type"] {
		case "text_delta":
			gotText.WriteString(d["text"].(string))
		case "input_json_delta":
			gotInput.WriteString(d["partial_json"].(string))
		}
	}
	if !sawThinking {
		t.Fatal("thinking delta was changed or dropped")
	}
	// Restoring the markers from the store must give back the original text:
	// nothing was lost or reordered by the hold-back window.
	restored := marker.Pattern.ReplaceAllStringFunc(standin.Markers(st, gotText.String()), func(mk string) string {
		e, ok := st.Lookup(marker.FindAll(mk)[0].ID)
		if !ok {
			t.Fatalf("marker %s not registered", mk)
		}
		return e.Value
	})
	if restored != text {
		t.Fatalf("text changed:\n got %q\nwant %q", restored, text)
	}
	var in map[string]any
	if err := json.Unmarshal([]byte(gotInput.String()), &in); err != nil {
		t.Fatalf("tool input is not valid JSON: %q", gotInput.String())
	}
	if cmd := in["command"].(string); !strings.Contains(cmd, "__redacted_apikey_") || !strings.Contains(cmd, "https://api.example.com") {
		t.Fatalf("tool input not redacted: %q", cmd)
	}
}

func TestModelMarkersPassThrough(t *testing.T) {
	var mk string
	_, st, proxy := setup(t, func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, sseBody([]sse{
			{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`},
			{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"use DB_PASSWORD=` + mk + ` now"}}`},
			{"content_block_stop", `{"type":"content_block_stop","index":0}`},
		}))
	})
	mk, _ = st.Register("S3cret-pw-001", marker.Password, store.Origin{Source: store.SourceFile})
	resp := post(t, proxy, "/v1/messages", `{"model":"m","messages":[{"role":"user","content":"hi"}]}`)
	var text strings.Builder
	for _, e := range readEvents(t, resp.Body) {
		var ev map[string]any
		json.Unmarshal([]byte(e.data), &ev)
		if d, ok := ev["delta"].(map[string]any); ok && d["type"] == "text_delta" {
			text.WriteString(d["text"].(string))
		}
	}
	if text.String() != "use DB_PASSWORD="+mk+" now" {
		t.Fatalf("model's marker was altered: %q", text.String())
	}
}

// Debug logging shows what the client sends and asks for, never a
// credential or a value of the body.
func TestDebugLog(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { jsonReply(okMessage)(w, nil) }))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	var logs bytes.Buffer
	h := New(Config{Upstream: u, Client: up.Client(), Log: slog.New(slog.NewTextHandler(&logs, nil)), Debug: true}, detect.New(st, detect.Config{}), st)
	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	send := func(method, path, body string) {
		req, _ := http.NewRequest(method, proxy.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer sk-ant-oat01-SECRETSECRETSECRET")
		req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
		req.Header.Set("User-Agent", "claude-cli/2.1 (external, cli)")
		req.Header.Set("X-Custom-Secret", "do-not-log")
		req.Header.Set("Cookie", "session=abc123")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	send(http.MethodPost, "/v1/messages?beta=true", `{"model":"claude-x","stream":false,"metadata":{"user_id":"u-123"},"messages":[{"role":"user","content":"hello body-value"}]}`)
	send(http.MethodGet, "/api/oauth/profile?token=query-value", "")
	out := logs.String()
	for _, want := range []string{"debug request", "path=/v1/messages", "path=/api/oauth/profile", "anthropic-beta=oauth-2025-04-20",
		"user-agent=claude-cli/2.1", `authorization="oauth token"`, "x_api_key=none", "x-custom-secret", "cookie",
		"debug body", "model=claude-x", "messages", "metadata", "query_keys=[token]"} {
		if !strings.Contains(out, want) {
			t.Errorf("debug log lacks %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"SECRETSECRET", "do-not-log", "abc123", "body-value", "u-123", "query-value"} {
		if strings.Contains(out, leak) {
			t.Errorf("debug log holds %q:\n%s", leak, out)
		}
	}
	// Without it, nothing of this is logged.
	logs.Reset()
	h.cfg.Debug = false
	send(http.MethodGet, "/api/oauth/profile", "")
	if out := logs.String(); strings.Contains(out, "debug") || strings.Contains(out, "/api/oauth/profile") || strings.Contains(out, "claude-cli") {
		t.Errorf("logged without debug:\n%s", out)
	}
}

// With a subscription token the proxy holds, the agent's own credentials
// are dropped and the real token goes to Anthropic, like the API key.
func TestOAuthToken(t *testing.T) {
	const realToken = "sk-ant-oat01-real-token-for-tests"
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		jsonReply(okMessage)(w, nil)
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	var logs bytes.Buffer
	h := New(Config{Upstream: u, OAuthToken: realToken, Client: up.Client(), Log: slog.New(slog.NewTextHandler(&logs, nil)), Debug: true},
		detect.New(st, detect.Config{}), st)
	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	resp := post(t, proxy, "/v1/messages", `{"model":"m","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got.Get("Authorization") != "Bearer "+realToken || got.Get("X-Api-Key") != "" {
		t.Fatalf("upstream credentials: Authorization %q, X-Api-Key %q", got.Get("Authorization"), got.Get("X-Api-Key"))
	}
	if strings.Contains(logs.String(), realToken) {
		t.Fatal("the token is in the log")
	}
}
