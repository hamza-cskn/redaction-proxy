package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// D-86 (O-7): a marker in the model's tool call becomes the real value again
// when the sandbox already holds that value in real form, so Edit's
// old_string matches the file and a rewritten file keeps its real values.
// Everything the sandbox doesn't hold stays a marker (D-21).

const (
	heldIP = "10.1.2.3"
	heldPw = `pa"ss\word-7Qx` // needs escaping inside the tool input's JSON
)

type heldWorld struct {
	st   *store.Store
	logs *syncBuffer
	// Markers the sandbox holds the value of.
	ip, pw string
	// Markers that must stay markers.
	scrubbed, issued, email, foreign, mismatched, unknown string
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newHeldWorld(t *testing.T) *heldWorld {
	t.Helper()
	path, key := filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32)
	reg := func(st *store.Store, v string, typ marker.Type, o store.Origin) string {
		m, err := st.Register(v, typ, o)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	sandbox := store.Origin{Source: store.SourceSandbox, InSandbox: true}
	// A value another container's sandbox holds.
	other, err := store.Open(path, key, "c2")
	if err != nil {
		t.Fatal(err)
	}
	w := &heldWorld{logs: &syncBuffer{}}
	w.foreign = reg(other, "10.9.9.9", marker.IP, sandbox)
	if err := other.Flush(); err != nil {
		t.Fatal(err)
	}
	if w.st, err = store.Open(path, key, "c1"); err != nil {
		t.Fatal(err)
	}
	w.ip = reg(w.st, heldIP, marker.IP, sandbox)
	w.pw = reg(w.st, heldPw, marker.Password, sandbox)
	w.scrubbed = reg(w.st, "Scrubbed-"+testkit.Entropy(12, 1), marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	w.issued = reg(w.st, "gho_"+testkit.Entropy(36, 2), marker.Token, store.Origin{Source: store.SourceResponse, Ref: "github.com"})
	w.email = reg(w.st, "dev@example.org", marker.Email, sandbox) // personal data: never de-redacted (R6)
	w.mismatched = marker.Format(marker.Password, marker.FindAll(w.ip)[0].ID)
	w.unknown = marker.Format(marker.IP, strings.Repeat("ab", 16))
	return w
}

// edit is the model's Edit call, written with the markers it saw.
func (w *heldWorld) edit() jsontree.Object {
	return jsontree.Obj(
		"file_path", "/workspace/config.yaml",
		"old_string", "host: "+w.ip+"\npassword: "+w.pw+"\nbackup: "+w.foreign,
		"new_string", "host: "+w.ip+"\npassword: "+w.pw+"\nadmin: "+w.email+"\nkey: "+w.scrubbed+
			"\ntoken: "+w.issued+"\nx: "+w.mismatched+"\ny: "+w.unknown,
	)
}

// wantEdit is the same call with the held values restored.
func (w *heldWorld) wantEdit() map[string]any {
	return map[string]any{
		"file_path":  "/workspace/config.yaml",
		"old_string": "host: " + heldIP + "\npassword: " + heldPw + "\nbackup: " + w.foreign,
		"new_string": "host: " + heldIP + "\npassword: " + heldPw + "\nadmin: " + w.email + "\nkey: " + w.scrubbed +
			"\ntoken: " + w.issued + "\nx: " + w.mismatched + "\ny: " + w.unknown,
	}
}

func (w *heldWorld) serve(t *testing.T, respond func(http.ResponseWriter, []byte)) (*fakeAnthropic, string) {
	fa, proxy := setupWith(t, w.st, w.logs, respond)
	return fa, proxy.URL
}

// The other blocks of the reply: text and server tools keep their markers.
// A server tool runs at Anthropic, and nothing is de-redacted toward
// Anthropic (§5 rule 5).
func (w *heldWorld) otherBlocks() []any {
	return []any{
		jsontree.Obj("type", "text", "text", "I'll update "+w.ip+" now."),
		jsontree.Obj("type", "server_tool_use", "id", "srvtoolu_1", "name", "web_search", "input", jsontree.Obj("query", "who is "+w.ip)),
		jsontree.Obj("type", "mcp_tool_use", "id", "mcptoolu_1", "name", "lookup", "server_name", "s", "input", jsontree.Obj("host", w.ip)),
	}
}

func (w *heldWorld) checkOthers(t *testing.T, text, search, mcp string) {
	t.Helper()
	if text != "I'll update "+w.ip+" now." {
		t.Errorf("text block changed: %q", text)
	}
	if !strings.Contains(search, w.ip) || strings.Contains(search, heldIP) {
		t.Errorf("server tool input restored: %s", search)
	}
	if !strings.Contains(mcp, w.ip) || strings.Contains(mcp, heldIP) {
		t.Errorf("MCP tool input restored: %s", mcp)
	}
}

func (w *heldWorld) checkLog(t *testing.T) {
	t.Helper()
	l := w.logs.String()
	if !strings.Contains(l, "tool call values restored") || !strings.Contains(l, "count=4") {
		t.Errorf("restoration not logged: %s", l)
	}
	if strings.Contains(l, heldIP) || strings.Contains(l, "word-7Qx") {
		t.Errorf("log holds a real value: %s", l)
	}
}

func TestToolCallRestoredInJSONResponse(t *testing.T) {
	w := newHeldWorld(t)
	content := append([]any{jsontree.Obj("type", "tool_use", "id", "toolu_1", "name", "Edit", "input", w.edit())}, w.otherBlocks()...)
	_, url := w.serve(t, jsonReply(message(content...)))
	resp, err := http.Post(url+"/v1/messages", "application/json", strings.NewReader(request(jsontree.Obj("role", "user", "content", "fix it"))))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	m := decode(t, b)
	got := at(m, "content", 0, "input").(map[string]any)
	if canon(got) != canon(w.wantEdit()) {
		t.Fatalf("tool input\n got %v\nwant %v", got, w.wantEdit())
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	w.checkOthers(t, at(m, "content", 1, "text").(string), enc(at(m, "content", 2)), enc(at(m, "content", 3)))
	w.checkLog(t)
}

func TestToolCallRestoredInStream(t *testing.T) {
	w := newHeldWorld(t)
	input := testkit.Stringify(w.edit())
	events := []sse{
		{"message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[],"stop_reason":null,"usage":{"input_tokens":1,"output_tokens":1}}}`},
		{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"Edit","input":{}}}`},
	}
	for _, c := range chunks(input, 11) { // markers split across deltas
		events = append(events, sse{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":` + jsonStr(c) + `}}`})
	}
	events = append(events, sse{"content_block_stop", `{"type":"content_block_stop","index":0}`})
	for i, blk := range w.otherBlocks() {
		idx := string(rune('1' + i))
		o := blk.(jsontree.Object)
		if o.String("type") == "text" {
			events = append(events,
				sse{"content_block_start", `{"type":"content_block_start","index":` + idx + `,"content_block":{"type":"text","text":""}}`},
				sse{"content_block_delta", `{"type":"content_block_delta","index":` + idx + `,"delta":{"type":"text_delta","text":` + jsonStr(o.String("text")) + `}}`})
		} else {
			in, _ := o.Get("input")
			events = append(events,
				sse{"content_block_start", `{"type":"content_block_start","index":` + idx + `,"content_block":` + testkit.Stringify(o.With("input", jsontree.Obj())) + `}`},
				sse{"content_block_delta", `{"type":"content_block_delta","index":` + idx + `,"delta":{"type":"input_json_delta","partial_json":` + jsonStr(testkit.Stringify(in)) + `}}`})
		}
		events = append(events, sse{"content_block_stop", `{"type":"content_block_stop","index":` + idx + `}`})
	}
	events = append(events, sse{"message_stop", `{"type":"message_stop"}`})
	_, url := w.serve(t, func(rw http.ResponseWriter, _ []byte) {
		rw.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(rw, sseBody(events))
	})
	resp, err := http.Post(url+"/v1/messages", "application/json", strings.NewReader(request(jsontree.Obj("role", "user", "content", "fix it"))))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	parts := map[float64]*strings.Builder{}
	for _, e := range readEvents(t, resp.Body) {
		var ev map[string]any
		json.Unmarshal([]byte(e.data), &ev)
		d, ok := ev["delta"].(map[string]any)
		if !ok || ev["type"] != "content_block_delta" {
			continue
		}
		i := ev["index"].(float64)
		if parts[i] == nil {
			parts[i] = &strings.Builder{}
		}
		switch d["type"] {
		case "input_json_delta":
			parts[i].WriteString(d["partial_json"].(string))
		case "text_delta":
			parts[i].WriteString(d["text"].(string))
		}
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(parts[0].String()), &got); err != nil {
		t.Fatalf("tool input is not valid JSON: %q", parts[0].String())
	}
	if canon(got) != canon(w.wantEdit()) {
		t.Fatalf("tool input\n got %v\nwant %v", got, w.wantEdit())
	}
	w.checkOthers(t, parts[1].String(), parts[2].String(), parts[3].String())
	w.checkLog(t)
}

// Claude Code sends the restored call back in the next request: Anthropic
// gets exactly the markers the model wrote, so nothing leaks and the
// prompt cache still matches.
func TestRestoredToolCallGoesBackAsMarkers(t *testing.T) {
	w := newHeldWorld(t)
	model := jsontree.Obj("type", "tool_use", "id", "toolu_1", "name", "Edit", "input", w.edit())
	fa, url := w.serve(t, jsonReply(message(model)))
	resp, err := http.Post(url+"/v1/messages", "application/json", strings.NewReader(request(jsontree.Obj("role", "user", "content", "fix it"))))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	rb, _ := json.Marshal(at(decode(t, b), "content", 0))
	received, err := jsontree.Parse(rb)
	if err != nil {
		t.Fatal(err)
	}
	next := request(
		jsontree.Obj("role", "user", "content", "fix it"),
		jsontree.Obj("role", "assistant", "content", jsontree.Array{received}),
		jsontree.Obj("role", "user", "content", jsontree.Array{jsontree.Obj("type", "tool_result", "tool_use_id", "toolu_1", "content", "ok")}),
	)
	if !strings.Contains(next, heldIP) {
		t.Fatal("the client never got the real value")
	}
	resp, err = http.Post(url+"/v1/messages", "application/json", strings.NewReader(next))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	sent := fa.last(t).body
	testkit.AssertNoLeak(t, string(sent), "request to Anthropic", heldIP, "word-7Qx")
	if got := canon(at(decode(t, []byte(standin.Markers(w.st, string(sent)))), "messages", 1, "content", 0)); got != canon(model) {
		t.Fatalf("tool call sent back\n got %s\nwant %s", got, canon(model))
	}
}

// A tool input that isn't valid JSON is redacted as text; nothing in it is
// restored.
func TestBrokenToolInputNotRestored(t *testing.T) {
	w := newHeldWorld(t)
	_, url := w.serve(t, func(rw http.ResponseWriter, _ []byte) {
		rw.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(rw, sseBody([]sse{
			{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}`},
			{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":` + jsonStr(`{"command":"ping `+w.ip) + `}}`},
			{"content_block_stop", `{"type":"content_block_stop","index":0}`},
		}))
	})
	resp, err := http.Post(url+"/v1/messages", "application/json", strings.NewReader(request(jsontree.Obj("role", "user", "content", "go"))))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(b), heldIP) || !strings.Contains(string(b), marker.FindAll(w.ip)[0].ID) {
		t.Fatalf("broken tool input: %s", b)
	}
}

// canon is canonical for decoded JSON as well as jsontree values.
func canon(v any) string {
	switch v.(type) {
	case map[string]any, []any:
		b, _ := json.Marshal(v)
		return string(b)
	}
	return canonical(v)
}

// Values nested in objects and arrays (MultiEdit's edits) are restored too.
func TestNestedToolInputRestored(t *testing.T) {
	w := newHeldWorld(t)
	in := jsontree.Obj("file_path", "/workspace/a.yaml", "edits", jsontree.Array{
		jsontree.Obj("old_string", "ip: "+w.ip, "new_string", "ip: "+w.ip+" # "+w.scrubbed),
		jsontree.Obj("old_string", "pw: "+w.pw, "new_string", "pw: x", "replace_all", true),
	})
	_, url := w.serve(t, jsonReply(message(jsontree.Obj("type", "tool_use", "id", "toolu_1", "name", "MultiEdit", "input", in))))
	resp, err := http.Post(url+"/v1/messages", "application/json", strings.NewReader(request(jsontree.Obj("role", "user", "content", "go"))))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	want := map[string]any{"file_path": "/workspace/a.yaml", "edits": []any{
		map[string]any{"old_string": "ip: " + heldIP, "new_string": "ip: " + heldIP + " # " + w.scrubbed},
		map[string]any{"old_string": "pw: " + heldPw, "new_string": "pw: x", "replace_all": true},
	}}
	if got := at(decode(t, b), "content", 0, "input"); canon(got) != canon(want) {
		t.Fatalf("got %s\nwant %s", canon(got), canon(want))
	}
}
