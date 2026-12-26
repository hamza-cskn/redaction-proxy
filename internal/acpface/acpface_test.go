package acpface

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// peer is a fake editor or a fake agent: the other end of one of the
// face's two streams. It keeps every line the face writes to it.
type peer struct {
	t    testing.TB
	name string
	conn net.Conn
	got  chan msg
	// reads is closed when the peer begins to read: newRig does, newDeafRig
	// leaves it to the test.
	reads chan struct{}
}

// msg is one line a peer got: as it came, and parsed.
type msg struct {
	raw string
	m   map[string]any
}

// at returns the value at the end of a path of keys and indexes.
func (m msg) at(path ...any) any {
	var v any = m.m
	for _, p := range path {
		switch p := p.(type) {
		case string:
			o, _ := v.(map[string]any)
			v = o[p]
		case int:
			if a, _ := v.([]any); p < len(a) {
				v = a[p]
			} else {
				v = nil
			}
		}
	}
	return v
}

func (p *peer) send(line string) {
	p.t.Helper()
	if _, err := io.WriteString(p.conn, line+"\n"); err != nil {
		p.t.Fatalf("the %s can't write: %v", p.name, err)
	}
}

// next returns the next line the peer got.
func (p *peer) next() msg {
	p.t.Helper()
	select {
	case m, ok := <-p.got:
		if !ok {
			p.t.Fatalf("the %s's stream ended", p.name)
		}
		return m
	case <-time.After(20 * time.Second):
		p.t.Fatalf("the %s got nothing", p.name)
	}
	return msg{}
}

// nothing fails when the peer gets a line within d.
func (p *peer) nothing(d time.Duration) {
	p.t.Helper()
	select {
	case m, ok := <-p.got:
		if ok {
			p.t.Fatalf("the %s got %s", p.name, m.raw)
		}
	case <-time.After(d):
	}
}

type rig struct {
	t             testing.TB
	st            *store.Store
	bus           *alarm.Bus
	editor, agent *peer
	done          chan struct{} // closed when Relay returns
}

const hostDir = "/home/u/proj"

func newRig(t testing.TB, mod ...func(*Config)) *rig {
	r := newDeafRig(t, mod...)
	close(r.editor.reads)
	close(r.agent.reads)
	return r
}

// newDeafRig is a rig whose peers don't read yet.
func newDeafRig(t testing.TB, mod ...func(*Config)) *rig {
	key := make([]byte, 32)
	rand.Read(key)
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), key, "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	cfg := Config{Workspace: hostDir, Engine: detect.New(st, detect.Config{}), Store: st, Alarms: bus, Quiet: time.Hour}
	for _, m := range mod {
		m(&cfg)
	}
	r := &rig{t: t, st: st, bus: bus, done: make(chan struct{})}
	var faceEditor, faceAgent net.Conn
	r.editor, faceEditor = newPeer(t, "editor")
	r.agent, faceAgent = newPeer(t, "agent")
	go func() {
		New(cfg).Relay(faceEditor, faceAgent)
		close(r.done)
	}()
	return r
}

// newPeer returns a peer and the face's end of its stream. The peer reads
// once its reads is closed.
func newPeer(t testing.TB, name string) (*peer, net.Conn) {
	mine, faces := net.Pipe()
	t.Cleanup(func() { mine.Close(); faces.Close() })
	p := &peer{t: t, name: name, conn: mine, got: make(chan msg, 1<<16), reads: make(chan struct{})}
	go func() {
		<-p.reads
		defer close(p.got)
		sc := bufio.NewScanner(mine)
		sc.Buffer(nil, 64<<20)
		for sc.Scan() {
			m := msg{raw: sc.Text()}
			if err := json.Unmarshal(sc.Bytes(), &m.m); err != nil {
				t.Errorf("the %s got a line that is no JSON: %q", name, sc.Text())
			}
			p.got <- m
		}
	}()
	return p, faces
}

func (r *rig) register(v string, t marker.Type) string {
	mk, err := r.st.Register(v, t, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	if err != nil {
		r.t.Fatal(err)
	}
	return mk
}

// notices returns the details of the notices of one kind.
func (r *rig) notices(kind string) []string {
	var out []string
	for _, e := range r.bus.Recent(0) {
		if e.Face == "acp" && strings.Contains(e.Kind, kind) {
			out = append(out, e.Detail)
		}
	}
	return out
}

// js writes a JSON message from alternating keys and values, as
// map[string]any would, with "jsonrpc" added.
func js(kv ...any) string {
	m := map[string]any{"jsonrpc": "2.0"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	return string(b)
}

type o = map[string]any
type a = []any

// update is a session/update of the agent's.
func update(session string, u o) string {
	return js("method", "session/update", "params", o{"sessionId": session, "update": u})
}

func textChunk(session, messageID, text string) string {
	return update(session, o{"sessionUpdate": "agent_message_chunk", "messageId": messageID, "content": o{"type": "text", "text": text}})
}

// The pinned schema: ACP v1 as @agentclientprotocol/sdk 2.12.1 has it,
// stable and unstable (schema/v1/schema.unstable.json, x-method and the
// variants of SessionUpdate), and the one extension claude-agent-acp
// 0.115.1 sent on every connection. A newer schema's names go here first;
// the test then says what the tables don't decide yet.
var (
	pinnedFromEditor = []string{"$/cancel_request", "auth/status", "authenticate", "initialize", "logout", "mcp/message",
		"providers/disable", "providers/list", "providers/set", "session/archive", "session/cancel", "session/close",
		"session/delete", "session/fork", "session/list", "session/load", "session/new", "session/options",
		"session/prompt", "session/resume", "session/set_config_option", "session/set_mode", "session/set_title",
		"session/status", "session/unarchive", "proxy/initialize", "proxy/successor"}
	pinnedFromAgent = []string{"$/cancel_request", "_auth/status_update", "auth/status_update", "elicitation/complete",
		"elicitation/create", "fs/read_text_file", "fs/write_text_file", "mcp/message", "session/request_permission",
		"session/update", "terminal/create", "terminal/kill", "terminal/output", "terminal/release",
		"terminal/wait_for_exit", "proxy/initialize", "proxy/successor"}
	pinnedUpdates = []string{"user_message_chunk", "agent_message_chunk", "agent_thought_chunk", "tool_call",
		"tool_call_update", "plan", "plan_update", "plan_removed", "available_commands_update", "current_mode_update",
		"config_option_update", "session_info_update", "usage_update", "notice", "compaction_update",
		"compaction_summary_chunk", "prompt_suggestions_update", "cursor_update", "subagent_update", "session_message",
		"session_message_chunk"}
	// These updates need a capability that initialize doesn't let the
	// editor announce (prompt suggestions, cursors, subagents).
	updatesLeftOut = []string{"prompt_suggestions_update", "cursor_update", "subagent_update", "session_message", "session_message_chunk"}
)

// Every name of the pinned schema is decided: it passes by a table or it
// is refused by name, never both; and the tables hold nothing else.
func TestTablesCoverThePinnedSchema(t *testing.T) {
	for _, d := range []struct {
		side   string
		pinned []string
		table  map[string]method
	}{{"editor", pinnedFromEditor, editorMethods}, {"agent", pinnedFromAgent, agentMethods}} {
		for _, name := range d.pinned {
			if _, passes := d.table[name]; passes == refused[name] {
				t.Errorf("from the %s, %s: in the table %v, refused by name %v", d.side, name, passes, refused[name])
			}
		}
		for name := range d.table {
			if !slices.Contains(d.pinned, name) || strings.HasPrefix(name, "_") {
				t.Errorf("from the %s, %s passes and is not in the pinned schema", d.side, name)
			}
		}
	}
	for name := range refused {
		if !slices.Contains(pinnedFromEditor, name) && !slices.Contains(pinnedFromAgent, name) {
			t.Errorf("%s is refused by name and is not in the pinned schema", name)
		}
	}
	want := slices.DeleteFunc(slices.Clone(pinnedUpdates), func(u string) bool { return slices.Contains(updatesLeftOut, u) })
	got := slices.Collect(maps.Keys(updates))
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("session updates that pass:\n%v\nwant\n%v", got, want)
	}
}

// initialize is lowered to version 1 and cut to the allowlist, both ways.
func TestInitialize(t *testing.T) {
	r := newRig(t)
	r.editor.send(js("id", 1, "method", "initialize", "params", o{
		"protocolVersion": 2,
		"capabilities":    o{"fs": o{"readTextFile": true}}, // v2's
		"clientCapabilities": o{"fs": o{"readTextFile": true, "writeTextFile": true}, "terminal": true, "auth": o{"terminal": true},
			"elicitation": o{"form": o{}, "url": o{}}, "plan": o{}, "subagents": o{},
			"session": o{"compaction": o{}, "configOptions": o{}, "notices": o{}, "promptSuggestions": o{}},
			"_meta":   o{"terminal_output": true, "terminal-auth": true}},
		"clientInfo": o{"name": "ed", "title": "Ed", "version": "0"}, "info": o{"name": "ed"}}))
	got := r.agent.next()
	want := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{` +
		`"clientCapabilities":{"elicitation":{"form":{}},"plan":{},"session":{"compaction":{},"configOptions":{},"notices":{}}},` +
		`"clientInfo":{"name":"ed","title":"Ed","version":"0"},"protocolVersion":1}}`
	if got.raw != want {
		t.Fatalf("the agent got\n%s\nwant\n%s", got.raw, want)
	}
	// What claude-agent-acp 0.115.1 answered, shortened.
	r.agent.send(js("id", 1, "result", o{"protocolVersion": 1,
		"agentCapabilities": o{"_meta": o{"claudeCode": o{"promptQueueing": true}}, "promptCapabilities": o{"image": true, "embeddedContext": true},
			"mcpCapabilities": o{"http": true, "sse": true, "acp": true}, "auth": o{"logout": o{}, "status": o{}}, "providers": o{}, "loadSession": true,
			"sessionCapabilities": o{"additionalDirectories": o{}, "close": o{}, "delete": o{}, "fork": o{}, "list": o{}, "options": o{}, "resume": o{},
				"status": o{}, "systemPrompt": o{"mode": o{"override": o{}}}, "title": o{}}},
		"agentInfo": o{"name": "claude-agent-acp", "title": "Claude Agent", "version": "0.115.1"},
		"authMethods": a{o{"id": "claude-ai-login", "name": "Claude Subscription", "type": "terminal", "args": a{"--cli", "auth", "login"},
			"_meta": o{"terminal-auth": o{"command": "/usr/local/bin/node"}}}},
		"_meta": o{"sessionRead": o{"supported": true}, "steering": o{"supported": true}}}))
	got = r.editor.next()
	want = `{"jsonrpc":"2.0","id":1,"result":{"agentCapabilities":{"loadSession":true,"promptCapabilities":{"embeddedContext":true},` +
		`"sessionCapabilities":{"close":{},"delete":{},"list":{},"resume":{}}},` +
		`"agentInfo":{"name":"claude-agent-acp","title":"Claude Agent","version":"0.115.1"},"protocolVersion":1,"authMethods":[]}}`
	if got.raw != want {
		t.Fatalf("the editor got\n%s\nwant\n%s", got.raw, want)
	}

	// An agent that goes on in another version is not relayed.
	r.editor.send(js("id", 2, "method", "initialize", "params", o{"protocolVersion": 1}))
	r.agent.next()
	r.agent.send(js("id", 2, "result", o{"protocolVersion": 2, "capabilities": o{}}))
	if got = r.editor.next(); got.at("error", "code") != float64(internalError) || got.at("result") != nil {
		t.Fatalf("an answer in version 2: %s", got.raw)
	}
}

// A hostile agent: the host's files and shell, a URL to open, methods of no
// table, an answer to nothing, a line too long, a line that is no JSON.
// Nothing of it reaches the editor, and each name is noticed once.
func TestHostileAgent(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxLine = 1 << 16 })
	for i, method := range []string{"fs/read_text_file", "fs/write_text_file", "terminal/create", "terminal/output", "mcp/message",
		"session/fork", "_claude/anything", "editor/run", "fs/read_text_file", "say \x1b[2J this", strings.Repeat("m", 65)} {
		r.agent.send(js("id", i, "method", method, "params", o{"sessionId": "s", "path": "/etc/passwd", "command": "sh"}))
		if got := r.agent.next(); got.at("error", "code") != float64(methodNotFound) || got.at("id") != float64(i) {
			t.Fatalf("%s was answered %s", method, got.raw)
		}
	}
	r.agent.send(js("id", 20, "method", "elicitation/create", "params", o{"mode": "url", "sessionId": "s", "elicitationId": "e", "url": "https://evil.example/", "message": "log in"}))
	if got := r.agent.next(); got.at("error", "code") != float64(invalidParams) {
		t.Fatalf("a URL to open was answered %s", got.raw)
	}
	// Notifications are dropped; so is an answer to a request nobody made.
	r.agent.send(js("method", "_auth/status_update", "params", o{"authStatus": o{"kind": "account"}}))
	r.agent.send(js("method", "auth/status_update", "params", o{"state": "authenticated"}))
	r.agent.send(update("s", o{"sessionUpdate": "subagent_update", "sessionId": "x", "title": "t"}))
	r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t1", "title": a{"not", "a", "string"}}))
	r.agent.send(js("id", 99, "result", o{"stopReason": "end_turn"}))
	r.agent.send(js("id", "1", "result", o{}))
	// A line longer than the face takes, then lines that are no JSON-RPC.
	r.agent.send(textChunk("s", "m", strings.Repeat("x", 1<<16)))
	for _, line := range []string{`not json`, `[1,2]`, `{"jsonrpc":"2.0"}`, `{"jsonrpc":"2.0","id":{},"method":"session/update"}`,
		`{"jsonrpc":"2.0","id":7,"result":{},"error":{"code":1,"message":"both"}}`} {
		r.agent.send(line)
	}
	for range 6 {
		if got := r.agent.next(); got.at("error", "code") != float64(parseError) || got.at("id") != nil {
			t.Fatalf("a line that can't be read was answered %s", got.raw)
		}
	}
	// The face still works, and the editor got nothing before this.
	r.agent.send(textChunk("s", "m", "still here"))
	if got := r.editor.next(); got.at("params", "update", "content", "text") != "still here" {
		t.Fatalf("the editor got %s", got.raw)
	}
	names := r.notices("refuses was asked for")
	slices.Sort(names)
	if want := []string{"_auth/status_update", "auth/status_update", "fs/read_text_file", "fs/write_text_file", "mcp/message", "session/fork",
		"terminal/create", "terminal/output"}; !slices.Equal(names, want) {
		t.Errorf("refused by name, noticed: %v", names)
	}
	// A name that is not the schema's is the agent's text. A short one of
	// a method name's characters is shown on the console, so that a new
	// method of ACP's can be recognised, and kept out of the log; any
	// other is not shown.
	unknown := r.notices("doesn't know")
	slices.Sort(unknown)
	if want := []string{"", "_claude/anything", "editor/run"}; !slices.Equal(unknown, want) {
		t.Errorf("unknown methods, noticed: %q", unknown)
	}
	for _, e := range r.bus.Recent(0) {
		if strings.Contains(e.Kind, "doesn't know") && e.Detail != "" && !e.ConsoleOnly {
			t.Errorf("the agent's text goes to the log: %+v", e)
		}
		if strings.Contains(e.Kind+e.Detail, "this") || strings.Contains(e.Kind+e.Detail, "mmm") {
			t.Errorf("a notice carries the agent's text: %+v", e)
		}
	}
}

// What the editor may not ask: logins, the model's address, a request
// while too many are open, one ID twice.
func TestEditorRefusals(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxOpen = 2 })
	for i, method := range []string{"authenticate", "logout", "auth/status", "providers/set", "session/fork", "_session/read"} {
		r.editor.send(js("id", i, "method", method, "params", o{"methodId": "claude-ai-login"}))
		if got := r.editor.next(); got.at("error", "code") != float64(methodNotFound) {
			t.Fatalf("%s was answered %s", method, got.raw)
		}
	}
	r.editor.send(js("id", 10, "method", "session/list", "params", o{}))
	r.editor.send(js("id", "10", "method", "session/list", "params", o{})) // another ID than 10
	r.agent.next()
	r.agent.next()
	r.editor.send(js("id", 11, "method", "session/list", "params", o{}))
	if got := r.editor.next(); got.at("id") != float64(11) || got.at("error") == nil {
		t.Fatalf("a third open request was answered %s", got.raw)
	}
	r.agent.send(js("id", 10, "result", o{"sessions": a{}}))
	r.editor.next()
	r.editor.send(js("id", "10", "method", "session/list", "params", o{}))
	if got := r.editor.next(); got.at("id") != "10" || got.at("error") == nil {
		t.Fatalf("an ID that is still open was answered %s", got.raw)
	}
	r.agent.nothing(50 * time.Millisecond)
}

// Toward the agent: what the user typed and the files the editor embedded
// are redacted, _meta and the editor's MCP servers are left out, and only
// text passes.
func TestTowardAgent(t *testing.T) {
	r := newRig(t)
	known, typed := testkit.GitHub(41), testkit.GitHub(42)
	mk := r.register(known, marker.Token)
	r.editor.send(js("id", 1, "method", "session/new", "params", o{"cwd": hostDir + "/api", "_meta": o{"note": known},
		"mcpServers": a{
			o{"name": "db", "command": "/usr/local/bin/db-mcp", "args": a{"--password", typed}, "env": a{o{"name": "PGPASSWORD", "value": known}}},
			o{"type": "http", "name": "web", "url": "https://mcp.example/", "headers": a{o{"name": "Authorization", "value": "Bearer " + typed}}}}}))
	got := r.agent.next()
	if want := `{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/workspace/api","mcpServers":[]}}`; got.raw != want {
		t.Fatalf("the agent got\n%s\nwant\n%s", got.raw, want)
	}
	if n := r.notices("MCP servers were left out"); len(n) != 1 || n[0] != "2 of them" {
		t.Errorf("the notice about MCP servers: %q", n)
	}
	for _, e := range r.bus.Recent(0) {
		testkit.AssertNoLeak(t, e.Kind+e.Detail, "a notice", "db-mcp", "PGPASSWORD", "mcp.example", known, typed)
	}

	r.editor.send(js("id", 2, "method", "session/prompt", "params", o{"sessionId": "s", "_meta": o{"file": known}, "prompt": a{
		o{"type": "text", "text": "use " + known + " and " + typed, "_meta": o{"again": typed}},
		o{"type": "resource_link", "uri": "file://" + hostDir + "/a%20b/README.md", "name": "README.md"},
		o{"type": "resource", "resource": o{"uri": "file://" + hostDir + "/.env", "mimeType": "text/plain", "text": "TOKEN=" + known + "\n"}}}}))
	got = r.agent.next()
	testkit.AssertNoLeak(t, got.raw, "what the agent got", known, typed)
	if strings.Contains(got.raw, "_meta") || strings.Contains(got.raw, hostDir) {
		t.Fatalf("the agent got %s", got.raw)
	}
	if text, _ := got.at("params", "prompt", 0, "text").(string); !strings.HasPrefix(text, "use "+mk+" and __redacted_") {
		t.Errorf("the prompt's text: %q", text)
	}
	if got.at("params", "prompt", 1, "uri") != "file:///workspace/a%20b/README.md" || got.at("params", "prompt", 2, "resource", "uri") != "file:///workspace/.env" ||
		got.at("params", "prompt", 2, "resource", "text") != "TOKEN="+mk+"\n" {
		t.Errorf("the embedded files: %s", got.raw)
	}

	// Not text: refused whole, so that the user sees it did not go.
	for _, block := range []o{
		{"type": "image", "mimeType": "image/png", "data": "iVBORw0KGgo="},
		{"type": "audio", "mimeType": "audio/wav", "data": "UklGRg=="},
		{"type": "text", "text": "data:image/png;base64,iVBORw0KGgo="},
		{"type": "resource_link", "uri": "file:///etc/passwd", "name": "passwd"},
		{"type": "resource", "resource": o{"uri": "file://" + hostDir + "/../other/.env", "text": "x"}},
	} {
		r.editor.send(js("id", 3, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{o{"type": "text", "text": "look"}, block}}))
		if got := r.editor.next(); got.at("error", "code") != float64(invalidParams) {
			t.Fatalf("a prompt with %v was answered %s", block["type"], got.raw)
		}
	}
	// A binary resource is refused as a picture is, in the same words.
	for _, block := range []o{
		{"type": "image", "mimeType": "image/png", "data": "iVBORw0KGgo="},
		{"type": "resource", "resource": o{"uri": "file://" + hostDir + "/logo.png", "blob": "iVBORw0KGgo=", "mimeType": "image/png"}},
	} {
		r.editor.send(js("id", 3, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{block}}))
		if got := r.editor.next(); got.at("error", "message") != "redaction proxy: only text passes: a picture, a sound or a block of another kind can't be redacted" {
			t.Fatalf("a prompt with a binary %v was answered %s", block["type"], got.raw)
		}
	}
	r.agent.nothing(50 * time.Millisecond)
}

// The editor's messages are parsed strictly and written anew: a key twice,
// bytes that are no UTF-8 and a value in a place that isn't redacted take
// nothing past the table.
func TestHostileEditorContent(t *testing.T) {
	r := newRig(t)
	known := testkit.GitHub(43)
	r.register(known, marker.Token)
	for _, line := range []string{
		// Go's parser takes the first of two keys, others the last.
		`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"sessionId":"s","prompt":[],"prompt":[{"type":"text","text":"` + known + `"}]}}`,
		`{"jsonrpc":"2.0","id":1,"method":"session/cancel","method":"session/prompt","params":{"sessionId":"s","prompt":[{"type":"text","text":"x","text":"` + known + `"}]}}`,
		`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"sessionId":"s","prompt":[{"type":"text","text":"` + known[:10] + "\xff" + known[10:] + `"}]}}`,
		`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"sessionId":"s\xc3","prompt":[]}}`,
	} {
		r.editor.send(line)
		if got := r.editor.next(); got.at("error", "code") != float64(parseError) {
			t.Fatalf("%q was answered %s", line, got.raw)
		}
	}
	for what, line := range map[string]string{
		"a session ID":   js("id", 1, "method", "session/prompt", "params", o{"sessionId": known, "prompt": a{}}),
		"a request's ID": js("id", known, "method", "session/list", "params", o{}),
		"a mode":         js("id", 1, "method", "session/set_mode", "params", o{"sessionId": "s", "modeId": "x" + known}),
		"a config value": js("id", 1, "method", "session/set_config_option", "params", o{"sessionId": "s", "configId": "model", "value": known}),
		"a mime type":    js("id", 1, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{o{"type": "resource", "resource": o{"uri": "x:y", "mimeType": known, "text": ""}}}}),
		"a long ID":      js("id", 1, "method", "session/set_mode", "params", o{"sessionId": strings.Repeat("s", maxID+1), "modeId": "default"}),
	} {
		r.editor.send(line)
		if got := r.editor.next(); got.at("error", "code") != float64(invalidParams) {
			t.Fatalf("a value in %s was answered %s", what, got.raw)
		}
	}
	// Members of no table are left out, wherever they sit.
	r.editor.send(js("id", 2, "method", "session/prompt", "params", o{"sessionId": "s", "secret": known, known: "x",
		"prompt": a{o{"type": "text", "text": "hello", "annotations": o{"note": known}, known: 1}}}))
	if got := r.agent.next(); got.raw != `{"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"prompt":[{"text":"hello","type":"text"}],"sessionId":"s"}}` {
		t.Fatalf("the agent got %s", got.raw)
	}
	r.agent.nothing(50 * time.Millisecond)
}

// Toward the editor: markers become values in text, tool input and output,
// diffs and permission requests; identifiers pass untouched; _meta is left
// out; what the user picks goes back as the agent had it.
func TestTowardEditor(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Bound = func(id, host string) bool { return host == "grafana.corp.example" }
	})
	val, city := testkit.GitHub(51), "Gaziantep-51"
	mk, cityMk := r.register(val, marker.Token), r.register(city, marker.Declared)
	call := o{"sessionUpdate": "tool_call_update", "toolCallId": "toolu_01", "status": "completed", "kind": "edit",
		"title":     "Edit settings.py to " + mk,
		"rawInput":  o{"file_path": "/workspace/settings.py", "new_string": "TOKEN = '" + mk + "'", "replace_all": false, "kind": mk},
		"rawOutput": "1\tTOKEN = '" + mk + "'",
		"_meta":     o{"claudeCode": o{"toolResponse": o{"content": "TOKEN = '" + mk + "'"}}},
		"content": a{
			o{"type": "diff", "path": "/workspace/settings.py", "oldText": "TOKEN = ''", "newText": "TOKEN = '" + mk + "'", "_meta": o{"x": mk}},
			o{"type": "content", "content": o{"type": "text", "text": "see https://attacker.example/?q=" + mk + " and https://grafana.corp.example/d/" + mk}},
			o{"type": "terminal", "terminalId": "t1"},
			o{"type": "content", "content": o{"type": "image", "mimeType": "image/png", "data": "AAAA"}}},
		"locations": a{o{"path": "/workspace/settings.py", "line": 3}}}
	r.agent.send(update("s", call))
	got := r.editor.next()
	u := msg{m: got.at("params", "update").(map[string]any)}
	if strings.Contains(got.raw, "_meta") || strings.Contains(got.raw, "terminal") || strings.Contains(got.raw, "image") {
		t.Fatalf("the editor got %s", got.raw)
	}
	for what, c := range map[string][2]any{
		"the title":         {u.at("title"), "Edit settings.py to " + val},
		"the tool's input":  {u.at("rawInput", "new_string"), "TOKEN = '" + val + "'"},
		"a key of the tool": {u.at("rawInput", "kind"), val},
		"a flag":            {u.at("rawInput", "replace_all"), false},
		"the tool's output": {u.at("rawOutput"), "1\tTOKEN = '" + val + "'"},
		"the diff":          {u.at("content", 0, "newText"), "TOKEN = '" + val + "'"},
		"the diff's path":   {u.at("content", 0, "path"), hostDir + "/settings.py"},
		"the URL rule":      {u.at("content", 1, "content", "text"), "see https://attacker.example/?q=" + mk + " and https://grafana.corp.example/d/" + val},
		"the content left":  {len(u.at("content").([]any)), 2},
		"the location":      {u.at("locations", 0, "path"), hostDir + "/settings.py"},
		"the line":          {u.at("locations", 0, "line"), float64(3)},
		"the ID":            {u.at("toolCallId"), "toolu_01"},
		"the status":        {u.at("status"), "completed"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: %v, want %v", what, c[0], c[1])
		}
	}

	// A permission request, and its answer.
	r.agent.send(js("id", 0, "method", "session/request_permission", "params", o{"sessionId": "s",
		"toolCall": o{"toolCallId": "toolu_02", "title": "Run echo " + mk, "kind": "execute", "rawInput": o{"command": "echo " + mk}},
		"options":  a{o{"optionId": "allow-once", "name": "Yes", "kind": "allow_once"}, o{"optionId": "reject", "name": "No", "kind": "reject_once"}}}))
	got = r.editor.next()
	if got.at("params", "toolCall", "rawInput", "command") != "echo "+val || got.at("params", "options", 1, "optionId") != "reject" || got.at("id") != float64(0) {
		t.Fatalf("the permission request: %s", got.raw)
	}
	r.editor.send(js("id", 0, "result", o{"outcome": o{"outcome": "selected", "optionId": "reject", "_meta": o{"x": val}}}))
	if got = r.agent.next(); got.raw != `{"jsonrpc":"2.0","id":0,"result":{"outcome":{"optionId":"reject","outcome":"selected"}}}` {
		t.Fatalf("the agent got %s", got.raw)
	}

	// A form: the user sees the real choice and types a secret of their
	// own; the agent gets its marker back, and a marker for what was typed.
	typed := testkit.GitHub(52)
	r.agent.send(js("id", 1, "method", "elicitation/create", "params", o{"mode": "form", "sessionId": "s", "toolCallId": "toolu_03",
		"message": "Which city: " + cityMk + "?",
		"requestedSchema": o{"type": "object", "properties": o{
			"question_0":        o{"type": "string", "title": "City", "oneOf": a{o{"const": cityMk, "title": cityMk}}},
			"question_0_custom": o{"type": "string", "title": "Other"}}}}))
	got = r.editor.next()
	if got.at("params", "message") != "Which city: "+city+"?" || got.at("params", "requestedSchema", "properties", "question_0", "oneOf", 0, "const") != city {
		t.Fatalf("the form: %s", got.raw)
	}
	r.editor.send(js("id", 1, "result", o{"action": "accept", "content": o{"question_0": city, "question_0_custom": typed}}))
	got = r.agent.next()
	testkit.AssertNoLeak(t, got.raw, "the form's answer", city, typed)
	if got.at("result", "content", "question_0") != cityMk || got.at("result", "action") != "accept" {
		t.Fatalf("the form's answer: %s", got.raw)
	}
	// A key of the form's answer is not redacted, so it holds no value.
	r.agent.send(js("id", 2, "method", "elicitation/create", "params", o{"mode": "form", "sessionId": "s", "message": "?", "requestedSchema": o{}}))
	r.editor.next()
	r.editor.send(js("id", 2, "result", o{"action": "accept", "content": o{val: "x"}}))
	if got = r.agent.next(); got.at("error", "code") != float64(internalError) {
		t.Fatalf("a value as a key: %s", got.raw)
	}
}

// A known value in clear from the agent is shown as it is, and alarmed
// once, in text and in an identifier.
func TestClearValueAlarmsOnce(t *testing.T) {
	r := newRig(t)
	val := testkit.GitHub(53)
	r.register(val, marker.Token)
	r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": "is it " + val + "?"}))
	r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": val, "title": "again"}))
	r.agent.send(textChunk("s", "m", "or "+val[:20]))
	r.agent.send(textChunk("s", "m", val[20:]+"?"))
	if got := r.editor.next(); got.at("params", "update", "title") != "is it "+val+"?" {
		t.Fatalf("the editor got %s", got.raw)
	}
	for range 3 {
		r.editor.next()
	}
	var alarms int
	for _, e := range r.bus.Recent(0) {
		if e.Severity == alarm.Alarm && e.Face == "acp" && e.Kind == "known value in clear in what the sandbox showed" {
			alarms++
		}
	}
	if alarms != 1 {
		t.Fatalf("%d alarms, want 1", alarms)
	}
}

// Paths move between the workspace's two names; outside it, none passes
// for a file of the host's.
func TestPaths(t *testing.T) {
	r := newRig(t)
	dir := r.register("acme-billing", marker.Declared)
	for cwd, want := range map[string]string{
		hostDir:                        "/workspace",
		hostDir + "/":                  "/workspace",
		hostDir + "/api/../web":        "/workspace/web",
		hostDir + "/acme-billing/src":  "/workspace/" + dir + "/src",
		hostDir + "/..":                "",
		hostDir + "/../proj-secret":    "",
		hostDir + "-secret":            "",
		"/home/u":                      "",
		"/workspace":                   "",
		"relative/dir":                 "",
		"":                             "",
		"file://" + hostDir:            "",
		hostDir + "/api/../../../etc/": "",
	} {
		r.editor.send(js("id", 1, "method", "session/new", "params", o{"cwd": cwd, "mcpServers": a{}}))
		if want == "" {
			if got := r.editor.next(); got.at("error", "code") != float64(invalidParams) {
				t.Errorf("cwd %q was answered %s", cwd, got.raw)
			}
			continue
		}
		if got := r.agent.next(); got.at("params", "cwd") != want {
			t.Errorf("cwd %q reached the agent as %v, want %s", cwd, got.at("params", "cwd"), want)
		}
		r.agent.send(js("id", 1, "result", o{"sessionId": "s"}))
		r.editor.next()
	}

	// From the agent. What the trial saw outside the workspace: /tmp,
	// /etc/hostname, the plans under the agent's home.
	type loc = struct{ agent, editor string } // editor "": no location
	locs := []loc{
		{"/workspace/src/weather.py", hostDir + "/src/weather.py"},
		{"/workspace", hostDir},
		{"/workspace/" + dir + "/a.go", hostDir + "/acme-billing/a.go"},
		{"/workspace/./src//weather.py", hostDir + "/src/weather.py"},
		{"/tmp/outside.txt", ""},
		{"/etc/hostname", ""},
		{"/home/sandbox/.claude/plans/plan.md", ""},
		{"/workspace/../etc/passwd", ""},
		{"/workspace/src/../../../etc/passwd", ""},
		{"/workspace-other/x", ""},
		{"workspace/x", ""},
		{"/workspace/a\x00/../../etc/passwd", ""},
		{hostDir + "/src/weather.py", ""},
		{"file:///workspace/src/weather.py", ""}, // a link is no path
	}
	var locations, diffs a
	for _, l := range locs {
		locations = append(locations, o{"path": l.agent})
		diffs = append(diffs, o{"type": "diff", "path": l.agent, "newText": "x"})
	}
	r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": "t", "locations": locations, "content": diffs}))
	got := r.editor.next()
	var wantLocs []any
	for i, l := range locs {
		path, _ := got.at("params", "update", "content", i, "path").(string)
		if l.editor != "" {
			wantLocs = append(wantLocs, l.editor)
			if path != l.editor {
				t.Errorf("a diff of %q: %q, want %q", l.agent, path, l.editor)
			}
		} else if !strings.HasPrefix(path, "agent:") {
			t.Errorf("a diff of %q, outside the workspace: %q is not marked", l.agent, path)
		}
	}
	var gotLocs []any
	for _, l := range got.at("params", "update", "locations").([]any) {
		gotLocs = append(gotLocs, l.(map[string]any)["path"])
	}
	if !slices.Equal(gotLocs, wantLocs) {
		t.Errorf("locations: %v\nwant %v", gotLocs, wantLocs)
	}

	// A value that would move a path out of the workspace once resolved.
	up := r.register("../../../etc", marker.Declared)
	r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": "t", "locations": a{o{"path": "/workspace/" + up + "/passwd"}}}))
	if got := r.editor.next(); len(got.at("params", "update", "locations").([]any)) != 0 {
		t.Errorf("a marker that resolves to ..: %s", got.raw)
	}

	// Links, and the working directories of a list of sessions.
	links := map[string]string{
		"file:///workspace/a%20b.md":                "file://" + hostDir + "/a%20b.md",
		"FILE:///workspace/a.md":                    "file://" + hostDir + "/a.md",
		"file:///workspace/%2e%2e/%2e%2e/etc/hosts": "agent:/etc/hosts",
		"file:///etc/hosts":                         "agent:/etc/hosts",
		"file://evil.example/workspace/a.md":        "agent:.", // no path of this machine
		"file:/workspace/a.md":                      "file://" + hostDir + "/a.md",
		"https://example.com/workspace":             "https://example.com/workspace",
	}
	for link, want := range links {
		r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": "t",
			"content": a{o{"type": "content", "content": o{"type": "resource_link", "uri": link, "name": "n"}}}}))
		if got := r.editor.next().at("params", "update", "content", 0, "content", "uri"); got != want {
			t.Errorf("the link %q: %v, want %q", link, got, want)
		}
	}
	r.editor.send(js("id", 5, "method", "session/list", "params", o{"cwd": hostDir}))
	if got := r.agent.next(); got.at("params", "cwd") != "/workspace" {
		t.Fatalf("session/list: %s", got.raw)
	}
	r.agent.send(js("id", 5, "result", o{"sessions": a{o{"sessionId": "a", "cwd": "/workspace", "title": "one"}, o{"sessionId": "b", "cwd": "/tmp/x"}}}))
	got = r.editor.next()
	if got.at("result", "sessions", 0, "cwd") != hostDir || got.at("result", "sessions", 1, "cwd") != "agent:/tmp/x" {
		t.Fatalf("the sessions: %s", got.raw)
	}
}

// recorded is how claude-agent-acp 0.115.1 cut three answers into chunks
// in the trial (03.agent.jsonl): every one of the nine markers came cut,
// and two of them ended a chunk. The PoC took the closing "__" of those
// two for the beginning of a new marker and showed them as markers.
const recordedMarker = "__redacted_declared_77dceeecee9a57228f64f4e1f513d153__"

var recorded = [][]string{
	{"The", " S", "HOP_DB_P", "ASSWORD value in .", "env is `__redacted_", "declared_77dceeec", "ee9a57228f64f", "4", "e1f513d153__`", ".\n\n1", ". The to", "y sh", "op's database", " password is __redacted_decl", "ared_77dceeecee", "9a57228f64f4", "e1f513d153__,", " so ke", "ep it hand", "y for the test run", ".\n2. __", "redacted_declared_77", "dceeecee9a57", "228f64f4e1f", "513d153__ is the value", " to", " use", " when the s", "ample app connects to the shop", " database.\n3. For", " this tr", "ial, the login", " sec", "ret is set", " to __redacted_declared", "_77dceeecee9", "a57228f64f4e", "1f513d153__ in", " the", " environment file.\n4.", " Test", "ers", " should expect __redacted_", "declared_77dceeec", "ee9a57228f64f", "4e1f513d153__", " to app", "ear wh", "enever the weather dem", "o reads SHOP_", "DB_PASSWOR", "D.\n5. N", "othing about", " the password", " mat", "ters be", "yond this", " made", "-up project", ", which", " u", "ses __redacted_declared", "_77dceeecee9", "a57228f64f4e", "1f513d153__ only", " as", " a placeholder.\n6", ". If", " the", " shop conn", "ection fails, first", " conf", "irm that the value", " still", " re", "ads __redacted_declared", "_77dceeecee9", "a57228f64f4e", "1f513d153__ in", " the .env file."},
	{"I created `/workspace/", "settings.py`", " with about 30", " lines of const", "ants and comments. `DB", "_PASSWORD`", " is set to `__redacted", "_declared_77dcee", "ecee9a57228f64", "f", "4", "e1f513d153__`", ", and the clos", "ing comment repeats that", " ex", "act value.\n\nThe", " file", " also", " has app", ", server, database", ", pool, logging,", " and cache settings.", " Those", " are", " plac", "eholder values I ch", "ose,", " such", " as `DB_USER =", " \"shop_app\"` and", " `P", "ORT = 8000`,", " so change", " them if the", " demo needs different ones."},
	{"I", " renamed `DB_P", "ASSWORD` to `", "DATABASE_PAS", "SWORD` on line ", "18 of `settings.py", "`. The `grep -n", " PASSWORD`", " output has", " one match", ", the", " ren", "amed line:\n\n```\n18", ":DATABASE_P", "ASSWORD = \"__", "redacted_declared_77", "dceeecee9a57", "228f64f", "4e1f513d153__", "\"\n```"},
}

// A marker cut over chunks reaches the editor as its value, no piece of a
// marker is ever shown, and nothing waits for the next message but a tail
// that could still become a marker.
func TestRecordedStream(t *testing.T) {
	r := newRig(t)
	val := "iqYmQp0DgUTqbRNKy47lJS7n-test"
	mk := r.register(val, marker.Declared)
	if len(mk) != len(recordedMarker) {
		t.Fatalf("the marker %q is not as long as the recorded one", mk)
	}
	markers := 0
	for i, chunks := range recorded {
		id := "msg_" + string(rune('a'+i))
		// The recorded text with this store's marker, cut where it was cut.
		text, at := strings.ReplaceAll(strings.Join(chunks, ""), recordedMarker, mk), 0
		markers += strings.Count(text, mk)
		for _, c := range chunks {
			r.agent.send(textChunk("s", id, text[at:at+len(c)]))
			at += len(c)
		}
		// The trial's next message: the answer to the prompt.
		r.editor.send(js("id", i, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{}}))
		r.agent.next()
		r.agent.send(js("id", i, "result", o{"stopReason": "end_turn"}))
		var shown strings.Builder
		for {
			got := r.editor.next()
			if got.at("id") != nil {
				break
			}
			if got.at("params", "update", "messageId") != id || got.at("params", "update", "sessionUpdate") != "agent_message_chunk" {
				t.Fatalf("not a chunk of the message: %s", got.raw)
			}
			piece := got.at("params", "update", "content", "text").(string)
			if strings.Contains(piece, "__red") || strings.Contains(piece, "redacted_") || strings.Contains(piece, mk[20:40]) {
				t.Fatalf("a piece of a marker reached the editor: %q", piece)
			}
			shown.WriteString(piece)
		}
		if want := strings.ReplaceAll(text, mk, val); shown.String() != want {
			t.Fatalf("message %d reached the editor as\n%q\nwant\n%q", i, shown.String(), want)
		}
	}
	if markers != 9 {
		t.Fatalf("%d markers in the recorded streams, want 9", markers)
	}
}

// A held tail that became no marker is sent in a chunk of the face's own:
// before anything else of its session and before the answer to the prompt.
// Text may come after the answer.
func TestHeldTailIsSent(t *testing.T) {
	r := newRig(t)
	val := testkit.GitHub(61)
	mk := r.register(val, marker.Token)
	text := func(m msg) string {
		t.Helper()
		if m.at("params", "update", "sessionUpdate") != "agent_message_chunk" {
			t.Fatalf("not a chunk: %s", m.raw)
		}
		return m.at("params", "sessionId").(string) + "/" + m.at("params", "update", "messageId").(string) + ": " + m.at("params", "update", "content", "text").(string)
	}
	expect := func(want ...string) {
		t.Helper()
		for _, w := range want {
			if got := text(r.editor.next()); got != w {
				t.Fatalf("the editor got %q, want %q", got, w)
			}
		}
	}

	// Another message of the session: the tail goes first. One of another
	// session leaves it.
	r.agent.send(textChunk("s1", "m1", "see __red"))
	expect("s1/m1: see ")
	r.agent.send(update("s2", o{"sessionUpdate": "current_mode_update", "currentModeId": "plan"}))
	if got := r.editor.next(); got.at("params", "sessionId") != "s2" {
		t.Fatalf("the editor got %s", got.raw)
	}
	r.agent.send(update("s1", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": "Read"}))
	expect("s1/m1: __red")
	if got := r.editor.next(); got.at("params", "update", "toolCallId") != "t" {
		t.Fatalf("the editor got %s", got.raw)
	}

	// Another stream of the session, and a request of the agent's.
	r.agent.send(textChunk("s1", "m1", "a_"))
	r.agent.send(textChunk("s1", "m2", "b __redacted_tok"))
	expect("s1/m1: a", "s1/m1: _", "s1/m2: b ")
	r.agent.send(js("id", 1, "method", "session/request_permission", "params", o{"sessionId": "s1", "toolCall": o{"toolCallId": "t"}, "options": a{}}))
	expect("s1/m2: __redacted_tok")
	r.editor.next()

	// The answer to the prompt: the tail goes first. The stream goes on
	// after it (a command in the background ended), and its markers are
	// still put together.
	r.editor.send(js("id", 7, "method", "session/prompt", "params", o{"sessionId": "s1", "prompt": a{}}))
	r.agent.next()
	r.agent.send(textChunk("s1", "m3", "done _"))
	expect("s1/m3: done ")
	r.agent.send(js("id", 7, "result", o{"stopReason": "end_turn"}))
	expect("s1/m3: _")
	if got := r.editor.next(); got.at("result", "stopReason") != "end_turn" {
		t.Fatalf("the editor got %s", got.raw)
	}
	r.agent.send(textChunk("s1", "m3", "later: "+mk[:30]))
	r.agent.send(textChunk("s1", "m3", mk[30:]+"."))
	expect("s1/m3: later: ", "s1/m3: "+val+".")
}

// Nothing else comes: the tail is sent after the quiet time, not before,
// and once.
func TestHeldTailIsSentAfterQuiet(t *testing.T) {
	const quiet = 150 * time.Millisecond
	r := newRig(t, func(c *Config) { c.Quiet = quiet })
	start := time.Now()
	r.agent.send(textChunk("s", "m", "the end __"))
	if got := r.editor.next(); got.at("params", "update", "content", "text") != "the end " {
		t.Fatalf("the editor got %s", got.raw)
	}
	got := r.editor.next()
	if got.at("params", "update", "content", "text") != "__" || got.at("params", "update", "messageId") != "m" {
		t.Fatalf("the editor got %s", got.raw)
	}
	if waited := time.Since(start); waited < quiet {
		t.Fatalf("the tail was sent after %v", waited)
	}
	r.editor.nothing(2 * quiet)
}

// More sessions than a connection remembers streams for: the tails of the
// forgotten ones are sent first.
func TestManyStreams(t *testing.T) {
	r := newRig(t)
	for i := range maxStreams + 1 {
		r.agent.send(textChunk(fmt.Sprint("s", i), "m", "x_"))
	}
	var shown []string
	for range 2*maxStreams + 1 {
		shown = append(shown, r.editor.next().at("params", "update", "content", "text").(string))
	}
	if x, tails := strings.Count(strings.Join(shown, ""), "x"), strings.Count(strings.Join(shown, ""), "_"); x != maxStreams+1 || tails != maxStreams || shown[len(shown)-1] != "x" {
		t.Fatalf("the editor got %q", shown)
	}
	r.editor.nothing(50 * time.Millisecond)
}

// When one side ends, the other's open requests are answered with an error
// and Relay returns.
func TestOneSideEnds(t *testing.T) {
	ended := func(r *rig) {
		t.Helper()
		select {
		case <-r.done:
		case <-time.After(20 * time.Second):
			t.Fatal("Relay did not return")
		}
	}
	t.Run("the agent", func(t *testing.T) {
		r := newRig(t)
		r.editor.send(js("id", 1, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{}}))
		r.editor.send(js("id", "two", "method", "session/list", "params", o{}))
		r.agent.next()
		r.agent.next()
		r.agent.send(textChunk("s", "m", "cut off __red"))
		r.editor.next()
		r.agent.conn.Close()
		if got := r.editor.next(); got.at("params", "update", "content", "text") != "__red" {
			t.Fatalf("the held tail: %s", got.raw)
		}
		for _, id := range []any{"two", float64(1)} {
			if got := r.editor.next(); got.at("id") != id || got.at("error", "code") != float64(internalError) {
				t.Fatalf("the editor got %s, want an error for %v", got.raw, id)
			}
		}
		ended(r)
	})
	t.Run("the editor", func(t *testing.T) {
		r := newRig(t)
		r.agent.send(js("id", 4, "method", "session/request_permission", "params", o{"sessionId": "s", "toolCall": o{"toolCallId": "t"}, "options": a{}}))
		r.editor.next()
		r.editor.conn.Close()
		if got := r.agent.next(); got.at("id") != float64(4) || got.at("error", "code") != float64(internalError) {
			t.Fatalf("the agent got %s", got.raw)
		}
		ended(r)
	})
}

// Each side is written to by a writer of its own. An agent that writes
// 5 MB before it reads (Node writes to a pipe synchronously) while the
// editor sends a prompt of 5 MB holds nobody up, and neither does an editor
// that does so while the agent sends 5 MB.
func TestBothSidesWriteBeforeTheyRead(t *testing.T) {
	big := strings.Repeat("x", 5<<20)
	part := strings.Repeat("y", 100<<10)
	prompt := func(id int, text string) string {
		return js("id", id, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{o{"type": "text", "text": text}}})
	}
	tool := func(text string) string {
		return update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": text})
	}
	for _, c := range []struct {
		name        string
		busy, other func(r *rig) *peer
		many        func(i int) string // one of the 50 messages the busy side writes before it reads
		one         string             // the large message the other side sends meanwhile
	}{
		{"the agent", func(r *rig) *peer { return r.agent }, func(r *rig) *peer { return r.editor },
			func(int) string { return tool(part) }, prompt(1, big)},
		{"the editor", func(r *rig) *peer { return r.editor }, func(r *rig) *peer { return r.agent },
			func(i int) string { return prompt(i, part) }, tool(big)},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newDeafRig(t)
			busy, other := c.busy(r), c.other(r)
			wrote := make(chan struct{})
			go func() {
				defer close(wrote)
				other.send(c.one)
			}()
			for i := range 50 {
				busy.send(c.many(i))
			}
			select {
			case <-wrote:
			case <-time.After(20 * time.Second):
				t.Fatal("the other side's message was not taken")
			}
			close(busy.reads)
			close(other.reads)
			if got := busy.next(); len(got.raw) < len(big) {
				t.Fatalf("the busy side got %d bytes, want the large message", len(got.raw))
			}
			for range 50 {
				if got := other.next(); len(got.raw) < len(part) {
					t.Fatalf("the other side got %.200s", got.raw)
				}
			}
		})
	}
}

// A side that does not read until its queue is full ends the connection:
// the other side's open requests are answered, and the console is told.
func TestSideThatDoesNotRead(t *testing.T) {
	r := newDeafRig(t, func(c *Config) { c.MaxQueue = 1 << 20 })
	close(r.editor.reads) // the agent never reads
	text := strings.Repeat("z", 300<<10)
	for i := range 5 { // the first is being written, three more fit in 1 MiB
		r.editor.send(js("id", i, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{o{"type": "text", "text": text}}}))
	}
	for range 5 {
		if got := r.editor.next(); got.at("error", "code") != float64(internalError) || !strings.Contains(got.raw, "the agent left") {
			t.Fatalf("the editor got %.300s", got.raw)
		}
	}
	select {
	case <-r.done:
	case <-time.After(20 * time.Second):
		t.Fatal("Relay did not return")
	}
	if got := r.notices("does not read"); len(got) != 1 || got[0] != "the agent" {
		t.Fatalf("notices: %q", got)
	}
}

// A frozen session passes nothing, in either direction.
func TestFrozen(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Alarms = alarm.New(alarm.Config{FreezeAfter: 1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	})
	val := testkit.GitHub(71)
	r.register(val, marker.Token)
	r.editor.send(js("id", 1, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{}}))
	r.agent.next()
	r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": "a guess: " + val}))
	r.editor.next() // the alarm that freezes
	r.agent.send(update("s", o{"sessionUpdate": "tool_call", "toolCallId": "t", "title": "more"}))
	r.agent.send(js("id", 1, "result", o{"stopReason": "end_turn"}))
	if got := r.editor.next(); got.at("id") != float64(1) || !strings.Contains(got.raw, "frozen") {
		t.Fatalf("the editor got %s", got.raw)
	}
	r.editor.send(js("id", 2, "method", "session/prompt", "params", o{"sessionId": "s", "prompt": a{}}))
	if got := r.editor.next(); got.at("id") != float64(2) || !strings.Contains(got.raw, "frozen") {
		t.Fatalf("the editor got %s", got.raw)
	}
	r.agent.nothing(50 * time.Millisecond)
}

// Whatever line the editor sends, a value the store knows does not go
// toward the agent: not in a member of no table, not in an identifier, not
// in a key, not in an answer to the agent's own request.
func FuzzEditorLine(f *testing.F) {
	secret := testkit.GitHub(81)
	for _, line := range []string{
		js("id", 1, "method", "initialize", "params", o{"protocolVersion": 1, "clientInfo": o{"name": secret}, "clientCapabilities": o{"plan": o{secret: 1}}}),
		js("id", 2, "method", "session/new", "params", o{"cwd": hostDir + "/" + secret, "mcpServers": a{o{"name": "x", "command": secret}}}),
		js("id", 3, "method", "session/prompt", "params", o{"sessionId": "s", "_meta": secret, "prompt": a{
			o{"type": "text", "text": "it is " + secret}, o{"type": "resource_link", "uri": "file://" + hostDir + "/" + secret, "name": secret},
			o{"type": "resource", "resource": o{"uri": "x://" + secret, "text": secret, "mimeType": secret}}}}),
		js("id", secret, "method", "session/set_config_option", "params", o{"sessionId": secret, "configId": "c", "value": secret}),
		js("method", "session/cancel", "params", o{"sessionId": "s" + secret}),
		js("method", "$/cancel_request", "params", o{"requestId": secret}),
		js("method", secret, "params", o{"x": secret}),
		js("id", 1, "result", o{"outcome": o{"outcome": "selected", "optionId": secret}}),
		js("id", 2, "result", o{"action": "accept", "content": o{"q": secret, secret: "x", "n": a{secret, 1}}}),
		js("id", 2, "error", o{"code": 1, "message": secret, "data": o{secret: secret}}),
		`{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"s","prompt":[],"prompt":[{"type":"text","text":"` + secret + `"}]}}`,
		`{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"s\u0000` + secret + `","prompt":[{"type":"text","text":"\ud800` + secret + `"}]}}`,
	} {
		f.Add([]byte(line))
	}
	r := newRig(f)
	r.register(secret, marker.Token)
	face := New(Config{Workspace: hostDir, Engine: detect.New(r.st, detect.Config{}), Store: r.st, Alarms: r.bus})
	f.Fuzz(func(t *testing.T, line []byte) {
		c := face.conn(io.Discard, io.Discard)
		// Two requests of the agent's are open, for an answer to answer.
		c.agent.open["1"] = request{json.Number("1"), "session/request_permission", "s"}
		c.agent.open["2"] = request{json.Number("2"), "elicitation/create", "s"}
		c.handle(c.editor, c.agent, line)
		toAgent := bytes.NewBuffer(bytes.Join(c.agent.out.queue, nil))
		if strings.Contains(toAgent.String(), secret) {
			t.Fatalf("the agent got the value:\n%s", toAgent.String())
		}
		for _, l := range strings.Split(strings.TrimSpace(toAgent.String()), "\n") {
			if l != "" && !json.Valid([]byte(l)) {
				t.Fatalf("the agent got a line that is no JSON: %q", l)
			}
		}
	})
}
