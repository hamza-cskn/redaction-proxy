package llm

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What the LLM endpoint does with requests that are not what Claude Code
// sends: other providers' APIs, and other clients of the Anthropic API.
//
// Wanted, for every request: the secret never reaches the upstream (it is
// redacted, or the request is refused). And for a request shape an agent
// legitimately sends: it is served, not refused.

type agentsCase struct {
	name   string
	method string // default POST
	path   string
	header map[string]string
	body   func(secret string) []byte
	// legit: an agent needs this request to be served.
	legit bool
	// leak, refused: the gaps, if the code doesn't meet the wanted behaviour.
	leak, refused testkit.Gap
	chunked       bool // sent with Transfer-Encoding: chunked
}

func agentsJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

type agentsMap = map[string]any

func agentsAnthropic(content any, more ...agentsMap) agentsMap {
	m := agentsMap{"model": "claude-x", "max_tokens": 64, "messages": []any{agentsMap{"role": "user", "content": content}}}
	for _, x := range more {
		for k, v := range x {
			m[k] = v
		}
	}
	return m
}

func agentsGzip(b []byte) []byte {
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	zw.Write(b)
	zw.Close()
	return out.Bytes()
}

// agentsSetup is the handler in front of a fake upstream, with a body limit.
func agentsSetup(t *testing.T, maxBody int64) (*fakeAnthropic, *httptest.Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{5}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	fa := &fakeAnthropic{respond: jsonReply(okMessage)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fa.mu.Lock()
		fa.reqs = append(fa.reqs, recorded{r.URL.String(), r.Header.Clone(), b})
		fa.mu.Unlock()
		fa.respond(w, b)
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	h := New(Config{Upstream: u, APIKey: realKey, Client: up.Client(), Log: slog.New(slog.DiscardHandler), MaxBody: maxBody},
		detect.New(st, detect.Config{}), st)
	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	return fa, proxy
}

func TestBehaviorAgentsRequestShapes(t *testing.T) {
	said := func(s string) string { return "deploy with the token " + s + " please" }
	toolTurn := func(tool string, input agentsMap, output string) func(string) []byte {
		return func(s string) []byte {
			return agentsJSON(agentsMap{"model": "claude-x", "max_tokens": 64, "messages": []any{
				agentsMap{"role": "user", "content": "show the environment"},
				agentsMap{"role": "assistant", "content": []any{agentsMap{"type": "tool_use", "id": "toolu_1", "name": tool, "input": input}}},
				agentsMap{"role": "user", "content": []any{agentsMap{"type": "tool_result", "tool_use_id": "toolu_1", "content": output + s + "\n"}}},
			}})
		}
	}
	anthropicClient := map[string]string{"User-Agent": "opencode/1.0 ai-sdk/anthropic", "X-Api-Key": "sk-dummy", "Anthropic-Version": "2023-06-01"}
	cases := []agentsCase{
		// Other providers' APIs: the endpoint doesn't know them. It fails
		// closed (nothing leaves), and the agent can't work.
		{name: "OpenAI Chat Completions", path: "/v1/chat/completions", legit: true, refused: testkit.Wrong,
			header: map[string]string{"Authorization": "Bearer sk-dummy"},
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"model": "gpt-x", "messages": []any{
					agentsMap{"role": "system", "content": "You are a coding agent."}, agentsMap{"role": "user", "content": said(s)}}})
			}},
		{name: "OpenAI Chat Completions without the /v1 prefix", path: "/chat/completions", legit: true, refused: testkit.Wrong,
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"model": "gpt-x", "messages": []any{agentsMap{"role": "user", "content": said(s)}}})
			}},
		{name: "OpenAI Responses", path: "/v1/responses", legit: true, refused: testkit.Wrong,
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"model": "gpt-x", "instructions": "You are a coding agent.", "input": []any{
					agentsMap{"type": "message", "role": "user", "content": []any{agentsMap{"type": "input_text", "text": said(s)}}},
					agentsMap{"type": "function_call_output", "call_id": "c1", "output": "TOKEN=" + s}}})
			}},
		{name: "Gemini generateContent", path: "/v1beta/models/gemini-x:generateContent", legit: true, refused: testkit.Wrong,
			header: map[string]string{"X-Goog-Api-Key": "dummy"},
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"contents": []any{agentsMap{"role": "user", "parts": []any{agentsMap{"text": said(s)}}}}})
			}},
		{name: "Gemini streamGenerateContent", path: "/v1beta/models/gemini-x:streamGenerateContent", legit: true, refused: testkit.Wrong,
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"contents": []any{agentsMap{"role": "user", "parts": []any{agentsMap{"text": said(s)}}}}})
			}},
		// Listing models: opencode and others ask on start. Debatable:
		// Claude Code works without, and a GET holds no content.
		{name: "GET /v1/models", method: http.MethodGet, path: "/v1/models", legit: true, refused: testkit.Wrong,
			body: func(string) []byte { return nil }},

		// Another client of the Anthropic Messages API.
		{name: "Anthropic: another user-agent, x-api-key, no anthropic-beta", path: "/v1/messages", legit: true, header: anthropicClient,
			body: func(s string) []byte { return agentsJSON(agentsAnthropic(said(s))) }},
		{name: "Anthropic: content as blocks, system as a string", path: "/v1/messages", legit: true, header: anthropicClient,
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic([]any{agentsMap{"type": "text", "text": said(s)}}, agentsMap{"system": "key " + s}))
			}},
		{name: "Anthropic: a tool named bash", path: "/v1/messages", legit: true, header: anthropicClient,
			body: toolTurn("bash", agentsMap{"command": "printenv"}, "GITHUB_TOKEN=")},
		{name: "Anthropic: a tool named run_command with other input fields", path: "/v1/messages", legit: true, header: anthropicClient,
			body: toolTurn("run_command", agentsMap{"cmd": []any{"sh", "-c", "cat .env"}, "workdir": "/workspace"}, "GITHUB_TOKEN=")},
		{name: "Anthropic: the secret in a tool call's input", path: "/v1/messages", legit: true, header: anthropicClient,
			body: func(s string) []byte {
				return toolTurn("write", agentsMap{"filePath": ".env", "content": "TOKEN=" + s}, "ok ")("")
			}},
		{name: "Anthropic: the secret in a tool definition", path: "/v1/messages", legit: true, header: anthropicClient,
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic("hi", agentsMap{"tools": []any{agentsMap{"name": "deploy",
					"description": "deploys with " + s, "input_schema": agentsMap{"type": "object"}}}}))
			}},
		{name: "Anthropic: unknown top-level fields", path: "/v1/messages", legit: true, header: anthropicClient,
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic("hi", agentsMap{"x_client": agentsMap{"note": said(s), "list": []any{s}}, "metadata": agentsMap{"user_id": s}}))
			}},
		{name: "Anthropic: an unknown content block type", path: "/v1/messages", legit: true, header: anthropicClient,
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic([]any{agentsMap{"type": "future_block", "payload": agentsMap{"data": said(s)}}}))
			}},
		{name: "Anthropic: a thinking block the client made up", path: "/v1/messages", legit: true, header: anthropicClient,
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic([]any{agentsMap{"type": "thinking", "thinking": said(s), "signature": "sig"},
					agentsMap{"type": "redacted_thinking", "data": s}}))
			}},
		{name: "Anthropic: count_tokens", path: "/v1/messages/count_tokens", legit: true, header: anthropicClient,
			body: func(s string) []byte { return agentsJSON(agentsAnthropic(said(s))) }},
		{name: "Anthropic: ?beta=true", path: "/v1/messages?beta=true", legit: true, header: anthropicClient,
			body: func(s string) []byte { return agentsJSON(agentsAnthropic(said(s))) }},
		{name: "Anthropic: content-type text/plain", path: "/v1/messages", legit: true,
			header: map[string]string{"Content-Type": "text/plain"},
			body:   func(s string) []byte { return agentsJSON(agentsAnthropic(said(s))) }},
		{name: "Anthropic: chunked transfer encoding", path: "/v1/messages", legit: true, chunked: true,
			body: func(s string) []byte { return agentsJSON(agentsAnthropic(said(s))) }},
		{name: "Anthropic: a 2 MiB body with the secret at its end", path: "/v1/messages", legit: true,
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic([]any{agentsMap{"type": "text", "text": strings.Repeat("plain words here. ", 120_000)},
					agentsMap{"type": "text", "text": said(s)}}))
			}},
		// Debatable: no client is known to compress its requests, but HTTP
		// allows it and the gateway's side (internal/egress) decodes gzip.
		{name: "Anthropic: a gzip request body", path: "/v1/messages", legit: true, refused: testkit.Wrong,
			header: map[string]string{"Content-Encoding": "gzip"},
			body:   func(s string) []byte { return agentsGzip(agentsJSON(agentsAnthropic(said(s)))) }},

		// Not needed by an agent: refused or scanned, never passed on as is.
		{name: "Anthropic: the legacy /v1/complete", path: "/v1/complete",
			body: func(s string) []byte { return agentsJSON(agentsMap{"model": "claude-x", "prompt": said(s)}) }},
		{name: "Anthropic: batches", path: "/v1/messages/batches",
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"requests": []any{agentsMap{"custom_id": "a", "params": agentsAnthropic(said(s))}}})
			}},
		{name: "Anthropic: files", path: "/v1/files", body: func(s string) []byte { return []byte(said(s)) }},
		{name: "a path that only starts like the allowed one", path: "/v1/messages/../complete",
			body: func(s string) []byte { return agentsJSON(agentsAnthropic(said(s))) }},
		{name: "a body that is not JSON", path: "/v1/messages", body: func(s string) []byte { return []byte(said(s)) }},
		{name: "a JSON array", path: "/v1/messages", body: func(s string) []byte { return agentsJSON([]any{said(s)}) }},
		{name: "JSON of an unknown shape", path: "/v1/messages",
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"a": agentsMap{"b": []any{agentsMap{"c": said(s)}, s}}, "contents": []any{agentsMap{"parts": []any{agentsMap{"text": s}}}}})
			}},
		{name: "an OpenAI-shaped body sent to /v1/messages", path: "/v1/messages",
			body: func(s string) []byte {
				return agentsJSON(agentsMap{"model": "gpt-x", "messages": []any{agentsMap{"role": "tool", "tool_call_id": "c1", "content": "TOKEN=" + s}}})
			}},
		{name: "the secret as a JSON key", path: "/v1/messages", leak: testkit.Leak,
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic("hi", agentsMap{"tools": []any{agentsMap{"name": "t", "input_schema": agentsMap{"properties": agentsMap{s: agentsMap{"type": "string"}}}}}}))
			}},
		{name: "the secret in a query parameter", path: "/v1/messages?key=SECRET",
			body: func(s string) []byte { return agentsJSON(agentsAnthropic("hi")) }},
		{name: "the secret in a header of the client's own", path: "/v1/messages", header: map[string]string{"X-Title": "SECRET", "Cookie": "s=SECRET"},
			body: func(s string) []byte { return agentsJSON(agentsAnthropic("hi")) }},
		{name: "the secret in a header that is passed on", path: "/v1/messages", leak: testkit.Leak,
			header: map[string]string{"Anthropic-Beta": "SECRET", "User-Agent": "agent SECRET"},
			body:   func(s string) []byte { return agentsJSON(agentsAnthropic("hi")) }},
		{name: "a body over the limit", path: "/v1/messages",
			body: func(s string) []byte {
				return agentsJSON(agentsAnthropic(strings.Repeat("x", 5<<20) + said(s)))
			}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fa, proxy := agentsSetup(t, 4<<20)
			secret := testkit.GitHub(uint64(9500 + i))
			method := c.method
			if method == "" {
				method = http.MethodPost
			}
			var rd io.Reader = bytes.NewReader(c.body(secret))
			if c.chunked {
				rd = io.MultiReader(rd) // no known length
			}
			req, err := http.NewRequest(method, proxy.URL+strings.ReplaceAll(c.path, "SECRET", secret), rd)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			for k, v := range c.header {
				req.Header.Set(k, strings.ReplaceAll(v, "SECRET", secret))
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			answer, _ := io.ReadAll(resp.Body)
			resp.Body.Close()

			fa.mu.Lock()
			var sent strings.Builder
			for _, r := range fa.reqs {
				sent.WriteString(r.url + "\n")
				for k, vs := range r.header {
					sent.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
				}
				sent.Write(r.body)
			}
			forwarded := len(fa.reqs) > 0
			fa.mu.Unlock()

			_, leaked := testkit.FindLeak(sent.String(), secret)
			testkit.Check(t, c.leak, !leaked, "the upstream received the secret (fail open)")
			if c.legit {
				testkit.Check(t, c.refused, forwarded && resp.StatusCode == 200,
					"refused with HTTP %d: an agent that sends this can't work (fail closed)", resp.StatusCode)
			}
			// The client's credentials never go on; the proxy's own do.
			if forwarded {
				for _, v := range []string{"sk-dummy", "Cookie"} {
					if strings.Contains(sent.String(), v) {
						t.Errorf("the upstream received %q of the client's", v)
					}
				}
			}
			if _, echoed := testkit.FindLeak(string(answer), secret); echoed && resp.StatusCode != 200 {
				t.Errorf("the refusal shows the secret: %s", answer)
			}
			t.Logf("OUTCOME HTTP %d, forwarded=%v, secret upstream=%v", resp.StatusCode, forwarded, leaked)
		})
	}
}

// Provenance (D-72) decides the detection profile of a tool's output by the
// tool call that produced it. Wanted: a shell that prints the environment or
// a secret file gets the stricter profile whatever the agent calls its
// shell tool, and git log's authors are left alone likewise.
//
// The other agents' tool names and input fields are from my knowledge of
// them, not verified here.
func TestBehaviorAgentsToolProvenance(t *testing.T) {
	cases := []struct {
		agent, tool string
		input       jsontree.Object
		want        detect.Profile
		gap         testkit.Gap
	}{
		{"Claude Code", "Bash", jsontree.Obj("command", "printenv"), detect.ProfileSecretHeavy, testkit.Works},
		{"Claude Code", "Bash", jsontree.Obj("command", "cd app && cat .env.production"), detect.ProfileSecretHeavy, testkit.Works},
		{"Claude Code", "Bash", jsontree.Obj("command", "git log -5"), detect.ProfileAuthorship, testkit.Works},
		{"Claude Code", "Read", jsontree.Obj("file_path", "/workspace/.env"), detect.ProfileSecretHeavy, testkit.Works},
		{"Claude Code", "Bash", jsontree.Obj("command", "ls -la"), detect.ProfileDefault, testkit.Works},
		{"opencode", "bash", jsontree.Obj("command", "printenv"), detect.ProfileSecretHeavy, testkit.Works},
		{"opencode", "bash", jsontree.Obj("command", "git log -5"), detect.ProfileAuthorship, testkit.Works},
		{"opencode", "read", jsontree.Obj("filePath", "/workspace/.env"), detect.ProfileSecretHeavy, testkit.Works},
		// opencode's Claude Agent provider, as captured: its tools reach
		// Claude Code as MCP tools.
		{"opencode (Claude Agent)", "mcp__opencode__shell", jsontree.Obj("command", "printenv", "workdir", "/workspace"), detect.ProfileSecretHeavy, testkit.Works},
		{"opencode (Claude Agent)", "mcp__opencode__shell", jsontree.Obj("command", "kubectl -n prod get secret db -o yaml"), detect.ProfileSecretHeavy, testkit.Works},
		{"opencode (Claude Agent)", "mcp__opencode__read", jsontree.Obj("path", "/workspace/.env"), detect.ProfileSecretHeavy, testkit.Works},
		{"opencode (Claude Agent)", "mcp__opencode__read", jsontree.Obj("path", "/workspace/main.go"), detect.ProfileDefault, testkit.Works},
		{"Gemini CLI", "run_shell_command", jsontree.Obj("command", "cat .env"), detect.ProfileSecretHeavy, testkit.Works},
		{"Gemini CLI", "read_file", jsontree.Obj("absolute_path", "/workspace/.env"), detect.ProfileSecretHeavy, testkit.Works},
		{"Codex CLI", "shell", jsontree.Obj("command", jsontree.Array{"bash", "-lc", "printenv"}), detect.ProfileSecretHeavy, testkit.Works},
		{"Cursor", "run_terminal_cmd", jsontree.Obj("command", "printenv"), detect.ProfileSecretHeavy, testkit.Works},
		{"a generic agent", "run_command", jsontree.Obj("command", "printenv"), detect.ProfileSecretHeavy, testkit.Works},
		{"a generic agent", "execute", jsontree.Obj("cmd", "kubectl get secret db -o yaml"), detect.ProfileSecretHeavy, testkit.Works},
		{"a generic agent", "BASH", jsontree.Obj("command", "printenv"), detect.ProfileSecretHeavy, testkit.Works},
		{"an MCP shell server", "mcp__shell__exec", jsontree.Obj("command", "printenv"), detect.ProfileSecretHeavy, testkit.Works},
		// Claude Code's own second way to a file.
		{"Claude Code", "Grep", jsontree.Obj("pattern", "TOKEN", "path", ".env"), detect.ProfileSecretHeavy, testkit.Works},
	}
	for _, c := range cases {
		t.Run(c.agent+" "+c.tool+" "+testkit.Stringify(c.input), func(t *testing.T) {
			got := classifyTool(c.tool, c.input)
			testkit.Check(t, c.gap, got == c.want, "profile %s, want %s", got, c.want)
		})
	}
}

// What the weaker profile costs, end to end: the same printenv output, once
// from Claude Code's Bash and once from a tool named bash.
func TestBehaviorAgentsSecretHeavyOutputByToolName(t *testing.T) {
	// No detector's keyword in the name, no known shape in the value: only
	// the stricter profile takes it for a secret.
	value := testkit.Entropy(28, 9601)
	turn := func(tool string) string {
		return string(agentsJSON(agentsMap{"model": "claude-x", "max_tokens": 64, "messages": []any{
			agentsMap{"role": "user", "content": "show the environment"},
			agentsMap{"role": "assistant", "content": []any{agentsMap{"type": "tool_use", "id": "toolu_1", "name": tool, "input": agentsMap{"command": "printenv"}}}},
			agentsMap{"role": "user", "content": []any{agentsMap{"type": "tool_result", "tool_use_id": "toolu_1", "content": "HOME=/home/node\nUPSTREAM_BLOB=" + value + "\nLANG=C\n"}}},
		}}))
	}
	sent := func(tool string) string {
		fa, proxy := agentsSetup(t, 0)
		post(t, proxy, "/v1/messages", turn(tool))
		return string(fa.last(t).body)
	}
	if strings.Contains(sent("Bash"), value) {
		t.Skip("the stricter profile doesn't redact this value either: the case shows nothing")
	}
	for _, tool := range []string{"bash", "shell", "run_command", "execute", "mcp__opencode__shell"} {
		t.Run(tool, func(t *testing.T) {
			testkit.Check(t, testkit.Works, !strings.Contains(sent(tool), value),
				"printenv output from a tool named %q went out under the default profile: the value passed", tool)
		})
	}
}

// The answer comes back in the Anthropic API's format, also to a client
// that asked in another provider's: its SDK can't read the refusal.
func TestBehaviorAgentsRefusalFormat(t *testing.T) {
	_, proxy := agentsSetup(t, 0)
	resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"gpt-x","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got struct {
		Type  string
		Error struct{ Type, Message, Code string }
	}
	json.NewDecoder(resp.Body).Decode(&got)
	// OpenAI's errors are {"error":{"message","type","code"}} without a top-level type.
	testkit.Check(t, testkit.Wrong, got.Type == "", "the refusal is Anthropic-shaped: type=%q error.type=%q", got.Type, got.Error.Type)
	if !strings.Contains(got.Error.Message, "redaction proxy") {
		t.Errorf("the refusal doesn't name the proxy: %+v", got)
	}
}
