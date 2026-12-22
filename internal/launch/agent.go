package launch

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"redactproxy/internal/acplink"
	"redactproxy/internal/selftest"
)

// agent is what the launcher knows of an agent the sandbox can run. Adding
// one is a row in agents.
type agent struct {
	name string // in plain words
	base string // the sandbox's base image, without -sandbox-base
	// start is the last line of the sandbox's entrypoint: the server the
	// proxy reaches on the sandbox's port.
	start string
	// acp: an editor on the host talks ACP to it (docs/acp.md). The
	// others are OpenCode's server, with the TUI on the host.
	acp bool
	// keys are the variables of the launcher's environment one of which
	// the agent needs (vendor.Vendors); none: it starts without a key.
	keys []string
	// env is the agent's own environment in the sandbox.
	env func(p Project) map[string]string
	// ready is what the launcher prints once the sandbox runs: how an
	// editor gets to the agent. OpenCode's TUI is the caller's to open
	// (Running.TUI).
	ready func(workspace, stateDir string, port int) string
}

var agents = map[string]agent{
	"opencode": {
		name: "OpenCode", base: opencodeBase,
		start: fmt.Sprintf("exec opencode serve --hostname 0.0.0.0 --port %d", sandboxPort),
		env: func(p Project) map[string]string {
			return map[string]string{
				"OPENCODE_CONFIG_CONTENT": p.OpenCode,
				"OPENCODE_PASSWORD":       p.SandboxPassword,
				// OpenCode's own calls out: none (§8 of the brief).
				"OPENCODE_DISABLE_AUTOUPDATE":     "1",
				"OPENCODE_DISABLE_MODELS_FETCH":   "1",
				"OPENCODE_DISABLE_FREE_MODELS":    "1",
				"OPENCODE_DISABLE_CLAUDE_CODE":    "1",
				"OPENCODE_DISABLE_PROJECT_CONFIG": "1",
			}
		},
	},
	// Claude Code, through the adapter that speaks ACP for it. It takes
	// its key and the model's address from its environment: the key's
	// marker and the vendor face.
	"claude": {
		name: "Claude Code", base: claudeBase, acp: true,
		start: fmt.Sprintf("exec redactproxy-selftest acp-bridge -listen 0.0.0.0:%d -- claude-agent-acp", sandboxPort),
		keys:  []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
		env: func(p Project) map[string]string {
			env := map[string]string{acplink.PasswordEnv: p.SandboxPassword, "ANTHROPIC_BASE_URL": VendorBase("claude-agent", "")}
			if p.ClaudeToken == "" { // no subscription: an Anthropic key
				env["ANTHROPIC_BASE_URL"], env["ANTHROPIC_API_KEY"] = VendorBase("anthropic", ""), p.AnthropicKey
			}
			return env
		},
		ready: func(workspace, stateDir string, port int) string {
			args := append([]string{"acp"}, Target(workspace, stateDir)...)
			exe, err := os.Executable()
			if err != nil {
				exe = "redactproxy"
			}
			command, _ := json.Marshal(exe)
			quoted, _ := json.Marshal(args)
			return fmt.Sprintf(`Claude Code waits in the sandbox for an editor that speaks ACP (docs/acp.md). For Zed, add to its settings.json:
  "agent_servers": {
    "Claude Code (redaction proxy)": {
      "type": "custom",
      "command": %s,
      "args": %s
    }
  }
then open %s in Zed and start a thread with that agent. Alarms and requests for approval stay in this terminal:
the editor does not show them. Claude Code starts in its own "auto" mode, in which it runs commands without asking.`,
				command, quoted, workspace)
		},
	},
}

// Target are the flags that name a workspace's sandbox to another command,
// from any folder.
func Target(workspace, stateDir string) []string {
	args := []string{"-workspace", workspace}
	if def, err := StateDir(workspace); err != nil || def != stateDir {
		args = append(args, "-state-dir", stateDir)
	}
	return args
}

// Window are the arguments of TUI for a window that opens by itself. Its
// environment is not this one but that of a running tmux, or of the desktop,
// so they say in any case where the state is.
func (r *Running) Window() []string {
	if slices.Contains(r.TUI, "-state-dir") {
		return r.TUI
	}
	return append(slices.Clone(r.TUI), "-state-dir", r.stateDir)
}

// StartForEditor is the command that starts a sandbox an editor can
// connect to.
const StartForEditor = "redactproxy launch -agent claude"

// Link is what the host's "redactproxy acp" needs to reach the project's
// sandbox: acp.json in the state directory, 0600, written by each launch
// of an agent that speaks ACP and removed by a launch of any other.
type Link struct {
	Port      int    `json:"port"`
	Password  string `json:"password"`
	Workspace string `json:"workspace"` // as the launcher spelled it
}

const (
	linkFile       = "acp.json"
	uiPasswordFile = "ui-password"
)

// ReadLink returns the link to the sandbox of a workspace.
func ReadLink(workspace, stateDir string) (Link, error) {
	var l Link
	if stateDir == "" {
		var err error
		if stateDir, err = StateDir(workspace); err != nil {
			return l, err
		}
	}
	b, err := os.ReadFile(filepath.Join(stateDir, linkFile))
	if errors.Is(err, os.ErrNotExist) {
		return l, fmt.Errorf("no sandbox of %s was started for an editor (its last launch, if any, was with another agent). Start one in a terminal: %s", workspace, StartForEditor)
	}
	if err == nil {
		err = json.Unmarshal(b, &l)
	}
	if err != nil || l.Port == 0 || l.Password == "" {
		return l, fmt.Errorf("%s can't be read; start the sandbox again: %s", filepath.Join(stateDir, linkFile), StartForEditor)
	}
	return l, nil
}

// UI is what "redactproxy tui" needs of a project's sandbox: the port of
// its UI face, the TUI's password, and the sandbox's base image, whose
// OpenCode the TUI runs or must match.
type UI struct {
	Port     int
	Password string
	Base     string
	Project  string
	StateDir string
}

// ReadUI reads what the project's last launch kept for the TUI.
func ReadUI(workspace, stateDir string) (UI, error) {
	if stateDir == "" {
		var err error
		if stateDir, err = StateDir(workspace); err != nil {
			return UI{}, err
		}
	}
	if _, err := os.Stat(filepath.Join(stateDir, linkFile)); err == nil {
		return UI{}, fmt.Errorf("the sandbox of %s runs Claude Code for an editor (docs/acp.md); the TUI is for OpenCode: redactproxy launch -agent opencode", workspace)
	}
	b, err := os.ReadFile(filepath.Join(stateDir, uiPasswordFile))
	if errors.Is(err, os.ErrNotExist) {
		return UI{}, fmt.Errorf("no sandbox was started for %s; start it first, in another window, in that folder: redactproxy", workspace)
	} else if err != nil {
		return UI{}, err
	}
	s, err := readSaved(stateDir)
	if err != nil {
		return UI{}, err
	}
	return UI{Port: cmp.Or(s.HostPort, 7100), Password: strings.TrimSpace(string(b)), Base: cmp.Or(s.SandboxBase, agents["opencode"].base),
		Project: projectOf(workspace), StateDir: stateDir}, nil
}

// announces checks that the agent answers an editor: one initialize, the
// whole way an editor's goes, and no session, so no call to a model.
func announces(ctx context.Context, l Link) selftest.Result {
	r := selftest.Result{Check: "agent-initialize", Required: true}
	conn, err := acplink.Dial(ctx, fmt.Sprintf("127.0.0.1:%d", l.Port), l.Password)
	if err != nil {
		r.Detail = "no link to the agent: " + err.Error()
		return r
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	fmt.Fprintln(conn, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":1,"clientInfo":{"name":"redactproxy-launch","version":"0"}}}`)
	sc := bufio.NewScanner(conn)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var m struct {
			ID     *int
			Result struct{ ProtocolVersion int }
		}
		if json.Unmarshal(sc.Bytes(), &m) == nil && m.ID != nil {
			r.OK = m.Result.ProtocolVersion == 1
			break
		}
	}
	if !r.OK {
		r.Detail = "the agent did not answer an initialize in ACP version 1: " + clean(strings.TrimSpace(sc.Text()))
	}
	return r
}
