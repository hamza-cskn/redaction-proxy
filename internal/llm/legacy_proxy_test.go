package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Request- and stream-level properties from the legacy proxy's
// docs/testing.md rules 1–5: leaks checked on every outbound surface
// (upstream body and headers, client response, logs), availability over
// three replayed turns, and every split of a streamed value. Ported from
// test/redaction-hardening.test.mjs, test/split-boundaries.test.mjs and
// test/debug-diagnostics.test.mjs, for the Anthropic Messages shape only.

type harness struct {
	proxy *httptest.Server
	store *store.Store
	logs  *bytes.Buffer
	mu    sync.Mutex
	up    []recorded
}

func newHarness(t *testing.T, respond func(w http.ResponseWriter, body []byte)) *harness {
	t.Helper()
	h := &harness{logs: &bytes.Buffer{}}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.up = append(h.up, recorded{r.URL.String(), r.Header.Clone(), b})
		h.mu.Unlock()
		respond(w, b)
	}))
	t.Cleanup(up.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{6}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	h.store = st
	u, _ := url.Parse(up.URL)
	handler := New(Config{Upstream: u, APIKey: realKey, Client: up.Client(),
		Log: slog.New(slog.NewJSONHandler(h.logs, nil))}, detect.New(st, detect.Config{}), st)
	h.proxy = httptest.NewServer(handler)
	t.Cleanup(h.proxy.Close)
	return h
}

func (h *harness) send(t *testing.T, body string) (int, string) {
	t.Helper()
	resp, err := http.Post(h.proxy.URL+"/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// surfaces is everything that left the proxy: upstream requests (headers
// and bodies), and the logs.
func (h *harness) surfaces() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var b strings.Builder
	for _, r := range h.up {
		b.WriteString(r.url)
		for k, v := range r.header {
			b.WriteString(k + ": " + strings.Join(v, ",") + "\n")
		}
		b.Write(r.body)
	}
	b.WriteString(h.logs.String())
	return b.String()
}

func history(turn int, text string) string {
	msgs := jsontree.Array{jsontree.Obj("role", "user", "content", text)}
	for i := 1; i < turn; i++ {
		msgs = append(msgs, jsontree.Obj("role", "assistant", "content", "OK"), jsontree.Obj("role", "user", "content", "Continue"))
	}
	return testkit.Stringify(jsontree.Obj("model", "m", "max_tokens", 16, "messages", msgs))
}

func TestLegacyRequestPathNeverForwardsAndStaysAvailable(t *testing.T) {
	k := testkit.Key
	pemBody := "QUJDREVGRw=="
	leaks := []struct {
		name, input string
		fragments   []string
	}{
		{"token with a suffix", "ghp_" + k + "-old", []string{k}},
		{"underscore-prefixed token", "MY_ghp_" + k, []string{k}},
		{"Stripe key with a suffix", "sk_live_" + k + "_old", []string{k}},
		{"five-part JWE", "eyJhbGciOiJSU0EtT0FFUCJ9." + k + "." + k + "x." + k + "y." + k + "z", []string{k}},
		{"PGP private key block", testkit.PEM("BEGIN PGP PRIVATE KEY BLOCK") + "\n\n" + pemBody + "\n" + testkit.PEM("END PGP PRIVATE KEY BLOCK"), []string{pemBody}},
		{"PuTTY private key", "PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n" + pemBody + "\nPrivate-MAC: " + k, []string{pemBody, k}},
		{"unterminated PEM", "before\n" + testkit.PEM("BEGIN RSA PRIVATE KEY") + "\n" + pemBody, []string{pemBody}},
		{"percent-encoded credential URL", "next=postgres%3A%2F%2Falice%3Ahunter2%40db.example%2Fapp", []string{"hunter2"}},
		{"git token as userinfo password", "https://x-access-token:ghs_" + k + "@github.com/org/repo.git", []string{k}},
		{"URL password and host IP", "mongo://alice:hunter2@10.20.30.40:27017/app", []string{"hunter2", "10.20.30.40"}},
		{"token beside IP", "10.20.30.40 ghp_" + k + "-old", []string{k, "10.20.30.40"}},
		{"secret nested in tool arguments", testkit.NestedArgs("deploy with ghp_" + k), []string{k}},
	}
	for _, c := range leaks {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, jsonReply(okMessage))
			for turn := 1; turn <= 3; turn++ {
				status, body := h.send(t, history(turn, c.input))
				if status != 200 {
					t.Fatalf("turn %d: status %d (%s): a rejected history fails every later turn", turn, status, body)
				}
				for _, f := range c.fragments {
					testkit.AssertNoLeak(t, body, "client response", f)
				}
			}
			for _, f := range c.fragments {
				testkit.AssertNoLeak(t, h.surfaces(), "upstream request or logs", f)
			}
			if len(h.up) != 3 {
				t.Fatalf("%d of 3 turns forwarded", len(h.up))
			}
		})
	}
}

func TestLegacyRequestPathForwardsBenignTextUnchanged(t *testing.T) {
	for _, in := range []string{
		"http://${HOST}:${PORT}/api", `f"http://{host}:{port}"`, "task-queue-worker-production-deployment.yaml",
		"git@github.com:org/repo.git", "ssh://git@github.com:22/org/repo", "file:///C:/Users/alice/project",
		"http://localhost:3000/users/@alice", "postgres://alice:<password>@db.example/app",
		"sha256:" + strings.Repeat("ab12cd34", 8), "Deploy at 12:30:45 UTC.", `C:\Users\alice\project`,
		"The token count and password policy are documented.", "mongo://alice:hunter2 see me@example.com",
	} {
		h := newHarness(t, jsonReply(okMessage))
		if status, _ := h.send(t, history(1, in)); status != 200 {
			t.Fatalf("%q: status %d", in, status)
		}
		var req struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		json.Unmarshal(h.up[0].body, &req)
		if req.Messages[0].Content != in {
			t.Errorf("benign text changed:\n  %q\n→ %q", in, req.Messages[0].Content)
		}
	}
}

func TestLegacyRejectedRequestsDoNotEchoSecrets(t *testing.T) {
	h := newHarness(t, jsonReply(okMessage))
	secret := "ghp_" + testkit.Key
	for _, body := range []string{`{"messages":[{"role":"user","content":"` + secret, `["` + secret + `"]`} {
		status, resp := h.send(t, body)
		if status != 400 {
			t.Fatalf("status %d", status)
		}
		testkit.AssertNoLeak(t, resp, "error response", secret)
	}
	testkit.AssertNoLeak(t, h.surfaces(), "logs", secret)
	if len(h.up) != 0 {
		t.Fatal("an unscannable request was forwarded")
	}
}

func sseText(chunks ...string) func(http.ResponseWriter, []byte) {
	return func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		events := []sse{{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`}}
		for _, c := range chunks {
			events = append(events, sse{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":` + jsonStr(c) + `}}`})
		}
		events = append(events, sse{"content_block_stop", `{"type":"content_block_stop","index":0}`})
		io.WriteString(w, sseBody(events))
	}
}

// Every split of a streamed value: the client never sees a fragment, and
// the text with markers restored from the store is exactly the original.
func TestLegacySSESplitBoundaries(t *testing.T) {
	secrets := []string{"ghp_" + testkit.Key, "postgres://alice:S3cr3t-pass@db.example/app", "10.20.30.40"}
	for _, secret := range secrets {
		text := "start " + secret + " end"
		frag := secret
		if strings.HasPrefix(secret, "postgres") {
			frag = "S3cr3t-pass"
		}
		for cut := 0; cut <= len(text); cut++ {
			h := newHarness(t, sseText(text[:cut], text[cut:]))
			_, raw := h.send(t, history(1, "go"))
			var got strings.Builder
			for _, e := range readEvents(t, strings.NewReader(raw)) {
				var ev map[string]any
				json.Unmarshal([]byte(e.data), &ev)
				if d, ok := ev["delta"].(map[string]any); ok && d["type"] == "text_delta" {
					got.WriteString(d["text"].(string))
				}
			}
			testkit.AssertNoLeak(t, got.String(), "client text", frag)
			restored := marker.Pattern.ReplaceAllStringFunc(standin.Markers(h.store, got.String()), func(mk string) string {
				e, _ := h.store.Lookup(marker.FindAll(mk)[0].ID)
				return e.Value
			})
			if restored != text {
				t.Fatalf("cut %d: restored %q, want %q", cut, restored, text)
			}
		}
	}
}

// Exempt data stays byte-identical even when a declared secret occurs
// inside it (legacy rule 7). Thinking blocks Anthropic sent are left whole
// (D-70, D-81).
func TestLegacyExemptDataStaysIdentical(t *testing.T) {
	thinking := `{"type":"thinking","thinking":"plan","signature":"QUJDREVGRw=="}`
	redacted := `{"type":"redacted_thinking","data":"QUJDREVGRw=="}`
	h := newHarness(t, replies(`{"type":"message","role":"assistant","content":[`+thinking+`,`+redacted+`]}`, okMessage))
	if _, err := h.store.Register("QUJD", marker.Declared, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	if status, _ := h.send(t, history(1, "hi")); status != 200 {
		t.Fatalf("status %d", status)
	}
	body := `{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[` + thinking + `,` + redacted + `]}]}`
	if status, _ := h.send(t, body); status != 200 {
		t.Fatalf("status %d", status)
	}
	got := string(h.up[1].body)
	if !strings.Contains(got, thinking) || !strings.Contains(got, redacted) {
		t.Fatalf("exempt blocks changed: %s", got)
	}
}

// Ported from test/private-key-markers.test.mjs: one history with every
// broken key shape. Restoring the client's text (legacy) is superseded by
// D-21, so only the outbound properties are checked.
func TestLegacyBrokenKeysInHistory(t *testing.T) {
	pem := func(line string) string { return testkit.PEM(line) }
	bodies := []string{testkit.Entropy(24, 101), testkit.Entropy(24, 102), testkit.Entropy(24, 103), testkit.Entropy(24, 104)}
	broken := []string{
		"please look at " + pem("BEGIN PRIVATE KEY") + "\n" + bodies[0],
		bodies[1] + "\n" + pem("END RSA PRIVATE KEY") + "\nok",
		"PuTTY-User-Key-File-3: ssh-rsa\n" + bodies[2],
		pem("BEGIN EC PRIVATE KEY") + "\n" + bodies[3] + "\n" + pem("END RSA PRIVATE KEY"),
	}
	conversation := func(turns int) string {
		roles := []string{"user", "assistant"}
		var msgs jsontree.Array
		for i, c := range broken {
			msgs = append(msgs, jsontree.Obj("role", roles[i%2], "content", c))
		}
		for i := 1; i <= turns; i++ {
			msgs = append(msgs, jsontree.Obj("role", "user", "content", fmt.Sprintf("turn %d", i)))
		}
		return testkit.Stringify(jsontree.Obj("model", "m", "max_tokens", 16, "messages", msgs))
	}
	keyHeader := regexp.MustCompile(`-----(?:BEGIN|END) (?:(?:[A-Z0-9]+ )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|\bPuTTY-User-Key-File-\d+:`)

	h := newHarness(t, jsonReply(okMessage))
	for turn := 1; turn <= 3; turn++ {
		if status, body := h.send(t, conversation(turn)); status != 200 {
			t.Fatalf("turn %d: status %d (%s): broken keys must not block later turns", turn, status, body)
		}
	}
	if len(h.up) != 3 {
		t.Fatalf("%d of 3 turns forwarded", len(h.up))
	}
	out := h.surfaces()
	if keyHeader.MatchString(out) {
		t.Fatal("a private key header reached the upstream request or the logs")
	}
	testkit.AssertNoLeak(t, out, "upstream request or logs", bodies...)
}
