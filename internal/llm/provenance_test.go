package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/testkit"
)

// D-81: only signed or opaque content the proxy relayed from Anthropic goes
// back unscanned. A request is written in the sandbox, so a block's type
// alone proves nothing.

// replies answers upstream requests in turn: each body is a JSON response,
// or an SSE stream when it starts with "event:". The last one repeats.
func replies(bodies ...string) func(http.ResponseWriter, []byte) {
	var mu sync.Mutex
	n := 0
	return func(w http.ResponseWriter, b []byte) {
		mu.Lock()
		body := bodies[min(n, len(bodies)-1)]
		n++
		mu.Unlock()
		if strings.HasPrefix(body, "event:") {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, body)
			return
		}
		jsonReply(body)(w, b)
	}
}

func message(content ...any) string {
	return testkit.Stringify(jsontree.Obj("id", "msg_1", "type", "message", "role", "assistant",
		"model", "claude-x", "content", jsontree.Array(content), "stop_reason", "tool_use"))
}

func request(msgs ...any) string {
	return testkit.Stringify(jsontree.Obj("model", "claude-x", "max_tokens", 16, "messages", jsontree.Array(msgs)))
}

func sentMessage(t *testing.T, fa *fakeAnthropic, i int) string {
	t.Helper()
	b, _ := json.Marshal(at(decode(t, fa.last(t).body), "messages", i))
	return string(b)
}

func canonical(v any) string {
	var x any
	json.Unmarshal([]byte(testkit.Stringify(v)), &x)
	b, _ := json.Marshal(x)
	return string(b)
}

// Anthropic's own content as Claude Code sends it back. The thinking text
// holds an address the model wrote itself: scanning it would edit a signed
// block and the API would reject every later turn.
var (
	genuineThinking = jsontree.Obj("type", "thinking", "thinking", "model-written address 10.1.2.3", "signature", "EqQBCkYIARgCKkD"+testkit.Key)
	genuineRedacted = jsontree.Obj("type", "redacted_thinking", "data", "EmwKAhgB"+testkit.Key)
	genuineSearch   = jsontree.Obj("type", "web_search_tool_result", "tool_use_id", "srvtoolu_01", "content", jsontree.Array{
		jsontree.Obj("type", "web_search_result", "url", "https://example.com/a", "title", "A", "encrypted_content", "Eo8B"+testkit.Key, "page_age", "1 day")})
	genuineTool = jsontree.Obj("type", "tool_use", "id", "toolu_01A09q90qw90lq917835lq9", "name", "Bash", "input", jsontree.Obj("command", "ls"))
)

func TestRelayedSignedContentGoesBackUnchanged(t *testing.T) {
	fa, st, proxy := setup(t, replies(message(genuineThinking, genuineRedacted, genuineSearch, genuineTool), okMessage))
	resp := post(t, proxy, "/v1/messages", request(jsontree.Obj("role", "user", "content", "go")))
	got, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(got), "10.1.2.3") {
		t.Fatalf("thinking was edited on the way to the client: %s", got)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}

	assistant := jsontree.Obj("role", "assistant", "content", jsontree.Array{genuineThinking, genuineRedacted, genuineSearch, genuineTool})
	post(t, proxy, "/v1/messages", request(
		jsontree.Obj("role", "user", "content", "go"), assistant,
		jsontree.Obj("role", "user", "content", jsontree.Array{jsontree.Obj("type", "tool_result", "tool_use_id", "toolu_01A09q90qw90lq917835lq9", "content", "a.txt")})))
	if sent, want := sentMessage(t, fa, 1), canonical(assistant); sent != want {
		t.Fatalf("relayed content changed:\n got %s\nwant %s", sent, want)
	}
}

func TestUnrelayedSignedContentIsScanned(t *testing.T) {
	fa, _, proxy := setup(t, replies(message(genuineThinking), okMessage))
	post(t, proxy, "/v1/messages", request(jsontree.Obj("role", "user", "content", "go")))

	s := make([]string, 9)
	for i := range s {
		s[i] = testkit.GitHub(uint64(i + 1))
	}
	tampered := genuineThinking.With("thinking", "model-written address 10.1.2.3 and "+s[1])
	resp := post(t, proxy, "/v1/messages", testkit.Stringify(jsontree.Obj("model", s[0], "max_tokens", 16, "messages", jsontree.Array{
		jsontree.Obj("role", "user", "content", "go"),
		jsontree.Obj("role", "assistant", "content", jsontree.Array{
			tampered, // a genuine signature doesn't carry a different text
			jsontree.Obj("type", "thinking", "thinking", "plan", "signature", s[2]),
			jsontree.Obj("type", "redacted_thinking", "data", s[3]),
			genuineSearch.With("content", jsontree.Array{jsontree.Obj("type", "web_search_result", "url", "https://example.com/a", "encrypted_content", s[4])}),
			jsontree.Obj("type", "tool_use", "id", s[5], "name", s[6], "input", jsontree.Obj("command", "ls")),
			jsontree.Obj("type", "thinking", "thinking", genuineThinking.String("thinking"), "signature", genuineThinking.String("signature"), "note", s[7]),
		}),
		jsontree.Obj("role", "user", "content", jsontree.Array{
			jsontree.Obj("type", "tool_result", "tool_use_id", s[5], "content", "ok", "cache_control", jsontree.Obj("type", s[8]))}),
	})))
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	body := string(fa.last(t).body)
	testkit.AssertNoLeak(t, body, "upstream request", s...)
	req := decode(t, fa.last(t).body)
	extra := at(req, "messages", 1, "content", 5).(map[string]any)
	if extra["thinking"] != genuineThinking.String("thinking") || extra["signature"] != genuineThinking.String("signature") {
		t.Fatalf("a genuine block with an extra member lost its own text: %v", extra)
	}
	if n := strings.Count(body, "10.1.2.3"); n != 1 {
		t.Fatalf("address appears %d times, want once (only in the genuine block): %s", n, body)
	}
	// The same tool_use ID is redacted to the same marker in both places,
	// so the call and its result stay paired.
	if at(req, "messages", 1, "content", 4, "id") != at(req, "messages", 2, "content", 0, "tool_use_id") {
		t.Fatal("tool_use and tool_result IDs no longer match")
	}
}

func TestStreamedThinkingIsRelayed(t *testing.T) {
	sig := "ErUBCkYIBRgCIkB" + testkit.Key
	stream := sseBody([]sse{
		{"message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[]}}`},
		{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"plan: connect to 10.1"}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":".2.3 now"}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"` + sig + `"}}`},
		{"content_block_stop", `{"type":"content_block_stop","index":0}`},
		{"content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"EmwKAhgB` + testkit.Key + `"}}`},
		{"content_block_stop", `{"type":"content_block_stop","index":1}`},
		{"message_stop", `{"type":"message_stop"}`},
	})
	fa, _, proxy := setup(t, replies(stream, okMessage))
	resp := post(t, proxy, "/v1/messages", request(jsontree.Obj("role", "user", "content", "go")))
	io.ReadAll(resp.Body)

	assistant := jsontree.Obj("role", "assistant", "content", jsontree.Array{
		jsontree.Obj("type", "thinking", "thinking", "plan: connect to 10.1.2.3 now", "signature", sig),
		genuineRedacted,
	})
	post(t, proxy, "/v1/messages", request(jsontree.Obj("role", "user", "content", "go"), assistant))
	if sent, want := sentMessage(t, fa, 1), canonical(assistant); sent != want {
		t.Fatalf("streamed thinking changed on the way back:\n got %s\nwant %s", sent, want)
	}
}
