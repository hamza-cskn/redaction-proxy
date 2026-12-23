package launch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/acplink"
)

const claudeMarker = "__redacted_apikey_0123456789abcdef0123456789abcdef__"

// A sandbox that runs Claude Code: the proxy serves the ACP face in front
// of the agent's bridge, with a password of its own, and the sandbox has
// the bridge's password, the key's marker and the vendor face's address,
// and nothing of OpenCode's.
func TestComposeForClaude(t *testing.T) {
	p := project()
	p.Agent, p.ClaudeToken, p.SandboxEnv = "claude", claudeMarker, []string{"ANTHROPIC_API_KEY=the-users", "ANTHROPIC_MODEL=haiku"}
	m := composeOf(t, p)
	var cmd []string
	for _, c := range svc(m, "proxy")["command"].([]any) {
		cmd = append(cmd, c.(string))
	}
	for _, want := range []string{"-acp-bridge=sandbox:4096", "-acp-password-file=/run/secrets/acp_password", "-sandbox-password-file=/run/secrets/sandbox_password", "-host-workspace=/home/u/ws"} {
		if !slices.Contains(cmd, want) {
			t.Errorf("the proxy runs without %s: %v", want, cmd)
		}
	}
	if s := strings.Join(cmd, " "); strings.Contains(s, "sandbox-url") || strings.Contains(s, "ui-password") {
		t.Errorf("the proxy serves the UI face too: %s", s)
	}
	sec := m["secrets"].(map[string]any)
	if sec["ui_password"] != nil || sec["acp_password"].(map[string]any)["environment"] != ACPPasswordEnv {
		t.Errorf("secrets: %v", sec)
	}
	env := svc(m, "sandbox")["environment"].(map[string]any)
	for k, want := range map[string]any{
		acplink.PasswordEnv: p.SandboxPassword, "CLAUDE_CODE_OAUTH_TOKEN": claudeMarker,
		"ANTHROPIC_BASE_URL": "http://192.0.2.1:8080/v/claude-agent", "ANTHROPIC_MODEL": "haiku",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1", "DISABLE_AUTOUPDATER": "1",
	} {
		if env[k] != want {
			t.Errorf("the sandbox's %s is %v, want %v", k, env[k], want)
		}
	}
	for k := range env {
		if strings.HasPrefix(k, "OPENCODE_") {
			t.Errorf("the sandbox has %s", k)
		}
	}

	// With an Anthropic key and no subscription: the key's marker, and
	// the vendor face's row for keys. The user's environment doesn't
	// stand in front of it.
	p.ClaudeToken, p.AnthropicKey = "", claudeMarker
	env = svc(composeOf(t, p), "sandbox")["environment"].(map[string]any)
	if env["ANTHROPIC_API_KEY"] != claudeMarker || env["ANTHROPIC_BASE_URL"] != "http://192.0.2.1:8080/v/anthropic" || env["CLAUDE_CODE_OAUTH_TOKEN"] != nil {
		t.Errorf("with an Anthropic key: %v", env)
	}

	// OpenCode's sandbox is as it was, and no other agent is known.
	env = svc(composeOf(t, project()), "sandbox")["environment"].(map[string]any)
	if env["OPENCODE_PASSWORD"] != p.SandboxPassword || env[acplink.PasswordEnv] != nil || env["ANTHROPIC_BASE_URL"] != nil {
		t.Errorf("OpenCode's sandbox: %v", env)
	}
	p.Agent = "gemini"
	if _, err := p.Compose(); err == nil {
		t.Error("an agent of no row was composed")
	}
	p.Agent, p.SandboxEnv = "claude", []string{acplink.PasswordEnv + "=mine"}
	if _, err := p.Compose(); err == nil {
		t.Error("the user's environment set the bridge's password")
	}
}

// fakeEditorPort is the proxy's host listener as a launch's last check
// finds it: it opens a link for the password of the project's acp.json and
// answers an initialize as the ACP face would.
func fakeEditorPort(t *testing.T, state string) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var link Link
		b, _ := os.ReadFile(filepath.Join(state, linkFile))
		json.Unmarshal(b, &link)
		if r.URL.Path != acplink.Path || link.Password == "" || r.Header.Get("Authorization") != "Bearer "+link.Password {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		conn, _, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: redactproxy-acp\r\n\r\n")
		if line, _ := bufio.NewReader(conn).ReadString('\n'); strings.Contains(line, `"initialize"`) {
			io.WriteString(conn, `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":1,"agentInfo":{"name":"fake"},"authMethods":[]}}`+"\n")
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

// launch -agent claude: without a key it says so and starts nothing; with
// one, the sandbox's entrypoint starts the bridge, the self-test asks the
// bridge and the agent, the link for "redactproxy acp" is written, and the
// user is told what to give the editor. The agent is remembered, and a
// launch of OpenCode takes the link away again.
func TestLaunchClaude(t *testing.T) {
	ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state")
	write(t, ws+"/README.md", "hello\n")
	docker := &fakeDocker{}
	var log bytes.Buffer
	env := map[string]string{}
	d := Deps{Run: docker.run, Log: &log, Getenv: func(k string) string { return env[k] }, Keys: &memKeys{}}
	cfg := Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", HostPort: fakeEditorPort(t, state),
		Agent: "claude", Given: map[string]bool{"agent": true, "port": true}}

	_, err := Launch(context.Background(), cfg, d)
	if err == nil || !strings.Contains(err.Error(), "CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY") || strings.Contains(err.Error(), "\n") {
		t.Fatalf("without a key: %v", err)
	}
	if slices.ContainsFunc(docker.cmds, func(c string) bool { return strings.Contains(c, " build ") || strings.Contains(c, " up ") }) {
		t.Fatalf("without a key, Docker ran: %v", docker.cmds)
	}

	const token = "sk-ant-oat01-made-up-for-the-test-0123456789abcdefghij"
	env["CLAUDE_CODE_OAUTH_TOKEN"] = token
	if _, err := Launch(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(docker.dockerfile, "FROM proxy:t AS proxy\nFROM redactproxy-claude-base:0.115.1\n") {
		t.Errorf("the sandbox's image: %.80s", docker.dockerfile)
	}
	if !strings.HasSuffix(docker.entrypoint, "\ncd /workspace\nexec redactproxy-selftest acp-bridge -listen 0.0.0.0:4096 -- claude-agent-acp\n") {
		t.Errorf("the sandbox's entrypoint:\n%s", docker.entrypoint)
	}
	if !slices.ContainsFunc(docker.cmds, func(c string) bool { return strings.HasSuffix(c, " selftest -bridge 127.0.0.1:4096") }) {
		t.Errorf("the self-test did not ask the bridge: %v", docker.cmds)
	}
	link, err := ReadLink(ws, state)
	if err != nil || link.Port != cfg.HostPort || len(link.Password) != 48 || link.Workspace != ws {
		t.Fatalf("the link: %+v, %v", link, err)
	}
	if fi, _ := os.Stat(filepath.Join(state, linkFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("the link's file is %v", fi.Mode())
	}
	if strings.Contains(strings.Join(docker.cmds, "\n"), "network create") {
		t.Error("an editor's sandbox has a network for the TUI")
	}
	if _, err := os.Stat(filepath.Join(state, uiPasswordFile)); err == nil {
		t.Error("a TUI password was written")
	}
	compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
	if !strings.Contains(string(compose), `"ANTHROPIC_BASE_URL": "http://192.0.2.1:8080/v/claude-agent"`) || !strings.Contains(string(compose), `"CLAUDE_CODE_OAUTH_TOKEN": "__redacted_`) {
		t.Errorf("the sandbox's environment:\n%s", compose)
	}
	grepState(t, state, token)
	exe, _ := os.Executable()
	for _, want := range []string{"Self-test passed: 2 checks.\n", `"agent_servers": {`, fmt.Sprintf(`"command": %q,`, exe),
		fmt.Sprintf(`"args": ["acp","-workspace",%q,"-state-dir",%q]`, ws, state), "stay in this terminal", `"auto" mode`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the launcher did not print %s:\n%s", want, log.String())
		}
	}
	if strings.Contains(log.String(), "opencode") {
		t.Errorf("the launcher speaks of OpenCode:\n%s", log.String())
	}

	// The next launch, without -agent: Claude Code again.
	cfg.Agent, cfg.Given = "", map[string]bool{"port": true}
	docker.dockerfile = ""
	if _, err := Launch(context.Background(), cfg, d); err != nil || !strings.Contains(docker.dockerfile, "FROM redactproxy-claude-base:0.115.1\n") {
		t.Fatalf("the agent was not remembered: %v\n%.80s", err, docker.dockerfile)
	}
	// An agent that doesn't answer stops the launch.
	cfg.HostPort = fakeEditorPort(t, t.TempDir())
	if _, err := Launch(context.Background(), cfg, d); err == nil || !strings.Contains(err.Error(), "Claude Code in it doesn't answer: ") || !strings.Contains(strings.Join(docker.cmds, "\n"), " down -t 5") {
		t.Fatalf("an agent that doesn't answer: %v; %s", err, strings.Join(docker.cmds, "\n"))
	}

	// OpenCode again: its own image, its TUI's password, and no link.
	cfg.Agent, cfg.Given = "opencode", map[string]bool{"agent": true}
	log.Reset()
	r, err := Launch(context.Background(), cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(docker.dockerfile, "FROM redactproxy-opencode-base:2.2.7\n") || !strings.HasSuffix(docker.entrypoint, "\nexec opencode serve --hostname 0.0.0.0 --port 4096\n") {
		t.Errorf("OpenCode's sandbox: %.80s\n%s", docker.dockerfile, docker.entrypoint)
	}
	if _, err := ReadLink(ws, state); err == nil || !strings.Contains(err.Error(), StartForEditor) {
		t.Errorf("the link after a launch of OpenCode: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, uiPasswordFile)); err != nil || strings.Join(r.TUI, " ") != "tui -workspace "+ws+" -state-dir "+state {
		t.Errorf("OpenCode's launch: %v\n%s", err, log.String())
	}

	cfg.Agent = "gemini"
	if _, err := Launch(context.Background(), cfg, d); err == nil || !strings.Contains(err.Error(), "opencode and claude") {
		t.Errorf("an agent of no row: %v", err)
	}
}

func TestReadLink(t *testing.T) {
	state := t.TempDir()
	if _, err := ReadLink("/home/u/proj", state); err == nil || !strings.Contains(err.Error(), "/home/u/proj") || !strings.Contains(err.Error(), StartForEditor) {
		t.Errorf("no link: %v", err)
	}
	for _, content := range []string{"", "{", `{"port":7100}`, `{"password":"x"}`} {
		write(t, filepath.Join(state, linkFile), content)
		if _, err := ReadLink("/home/u/proj", state); err == nil || !strings.Contains(err.Error(), "can't be read") {
			t.Errorf("%q: %v", content, err)
		}
	}
}
