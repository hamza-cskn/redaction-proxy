package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tui opens the host's OpenCode on the project's sandbox, in the project,
// with the password in its environment; it says what to do, in one line
// and without the password, when there is no sandbox, when the sandbox is
// for an editor, and when OpenCode is missing or another version.
func TestTUI(t *testing.T) {
	const pw = "f00dfeedcafe"
	sandbox, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sandbox.Close()
	port := sandbox.Addr().(*net.TCPAddr).Port
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	opencode := func(version string) string {
		return `case "$1" in --version) echo ` + version + ` ;; *) echo "$OPENCODE_PASSWORD $* $(pwd -P)" > "$TUI_OUT" ;; esac`
	}
	for _, c := range []struct {
		name, opencode string
		port           int
		files          map[string]string
		want           string // in the error; "": none
	}{
		{"never launched", opencode("2.2.7"), port, nil, "no sandbox was started for "},
		{"stopped", opencode("2.2.7"), closedPort, map[string]string{"ui-password": pw}, "start it in another terminal, in this folder: redactproxy launch"},
		{"for an editor", opencode("2.2.7"), port, map[string]string{"ui-password": pw, "acp.json": "{}"}, "for an editor"},
		{"another OpenCode", opencode("2.3.1"), port, map[string]string{"ui-password": pw},
			"OpenCode on this machine is 2.3.1; the sandbox's is 2.2.7, and the TUI must be the same; install it with: npm install -g @opencode/cli@2.2.7"},
		{"no OpenCode", "", port, map[string]string{"ui-password": pw}, "OpenCode is not installed on this machine; the TUI needs 2.2.7; install it with: npm install -g @opencode/cli@2.2.7"},
		{"ready", opencode("2.2.7"), port, map[string]string{"ui-password": pw + "\n"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeTools(t, "", c.opencode)
			ws, state := t.TempDir(), t.TempDir()
			out := filepath.Join(t.TempDir(), "out")
			t.Setenv("TUI_OUT", out)
			c.files = map[string]string{"launch.json": fmt.Sprintf(`{"port":%d}`, c.port), "ui-password": c.files["ui-password"], "acp.json": c.files["acp.json"]}
			for name, body := range c.files {
				if body != "" {
					os.WriteFile(filepath.Join(state, name), []byte(body), 0o600)
				}
			}
			err := tuiCmd([]string{"-workspace", ws, "-state-dir", state})
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), pw) || strings.Contains(err.Error(), "\n") {
					t.Fatalf("error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(out)
			real, _ := filepath.EvalSymlinks(ws)
			if want := fmt.Sprintf("%s --server http://127.0.0.1:%d %s\n", pw, port, real); string(b) != want {
				t.Errorf("opencode ran as %q, want %q", b, want)
			}
		})
	}
}
