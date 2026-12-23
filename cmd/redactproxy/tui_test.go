package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"redactproxy/internal/launch"
)

// openUI is a project whose sandbox's UI face listens on port, with files
// in its state directory; it returns the two folders.
func openUI(t *testing.T, port int, files map[string]string) (ws, state string) {
	t.Helper()
	ws, state = launch.OnDisk(t.TempDir()), t.TempDir()
	os.WriteFile(filepath.Join(state, "launch.json"), fmt.Appendf(nil, `{"port":%d}`, port), 0o600)
	for name, body := range files {
		os.WriteFile(filepath.Join(state, name), []byte(body), 0o600)
	}
	return ws, state
}

// ports are one that somebody listens on, and one that is free.
func ports(t *testing.T) (open, closed int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	c, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	return l.Addr().(*net.TCPAddr).Port, c.Addr().(*net.TCPAddr).Port
}

// tui runs OpenCode from the sandbox's image, with nothing installed here:
// the password goes by the environment, never on a command line or on
// screen. What goes wrong is said in one line, with what to do.
func TestTUI(t *testing.T) {
	const pw = "f00dfeedcafe"
	open, closed := ports(t)
	// It keeps how it was called, then ends as told.
	docker := func(end string) string {
		return `case "$1" in run) echo "$OPENCODE_PASSWORD $*" > "$TUI_OUT"; ` + end + ` ;; *) echo "$*" >> "$TUI_OUT" ;; esac`
	}
	has := map[string]string{"ui-password": pw + "\n"}
	for _, c := range []struct {
		name, docker string
		port         int
		files        map[string]string
		tty          bool
		code         int
		want         string // what is said; what comes last
	}{
		{"never launched", docker(""), open, nil, true, 1, "no sandbox was started for "},
		{"stopped", docker(""), closed, has, true, 1, "is running; start it first, in another window, in that folder: redactproxy\n"},
		{"for an editor", docker(""), open, map[string]string{"ui-password": pw, "acp.json": "{}"}, true, 1, "for an editor"},
		{"no terminal", docker(""), open, has, false, 1, "needs a terminal window"},
		{"ready", docker(""), open, has, true, 0, "OpenCode is closed. The sandbox still runs: open it again with"},
		{"the sandbox stops meanwhile", docker("exit 143"), open, has, true, 0, "The sandbox was stopped, and OpenCode with it."},
		{"a sandbox of an older launcher", docker(`echo 'docker: Error response from daemon: failed to set up container networking: network rp-x-tui not found' >&2; exit 125`), open, has, true, 1,
			"the sandbox was started by an older version of redactproxy\n  fix: redactproxy stop"},
		{"the image is gone", docker(`echo 'docker: Error response from daemon: No such image: redactproxy-opencode-base:2.2.7' >&2; exit 125`), open, has, true, 1,
			"Docker's image redactproxy-opencode-base:2.2.7 is gone\n  fix: start it again"},
		{"OpenCode fails", docker("exit 7"), open, has, true, 1, "OpenCode ended with an error: exit status 7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeTools(t, c.docker, "")
			out := filepath.Join(t.TempDir(), "out")
			t.Setenv("TUI_OUT", out)
			ws, state := openUI(t, c.port, c.files)
			code, said := atTerminal(t, c.tty, "linux", "tui", "-workspace", ws, "-state-dir", state)
			if code != c.code || !strings.Contains(said, c.want) || strings.Contains(said, pw) {
				t.Fatalf("exit %d, said:\n%q", code, said)
			}
			b, _ := os.ReadFile(out)
			ran := string(b)
			if c.name == "ready" {
				if !strings.HasPrefix(ran, pw+" run --rm -it ") || !strings.HasSuffix(ran, " --entrypoint opencode redactproxy-opencode-base:2.2.7 --server http://proxy:7100\n") || strings.Count(ran, pw) != 1 {
					t.Errorf("docker %s", ran)
				}
			} else if gone := strings.Contains(ran, "rm -f rp-"); gone != (strings.Contains(ran, " run ") && c.name != "ready") {
				t.Errorf("a container may be left: %s", ran)
			}
		})
	}
}

// In a window that opened by itself, a closed OpenCode is one Enter away. That
// window goes when the sandbox does.
func TestTUIOpensAgain(t *testing.T) {
	fakeTools(t, `echo "$1" >> "$TUI_OUT"`, "")
	out := filepath.Join(t.TempDir(), "out")
	t.Setenv("TUI_OUT", out)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ws, state := openUI(t, l.Addr().(*net.TCPAddr).Port, map[string]string{"ui-password": "f00d"})
	types(t, "\n")
	code, said := atTerminal(t, true, "linux", "tui", "-workspace", ws, "-state-dir", state, "-hold")
	if b, _ := os.ReadFile(out); code != 0 || string(b) != "run\nrun\n" || strings.Count(said, "Press Enter to open OpenCode again, or close this window. ") != 2 {
		t.Errorf("exit %d, docker ran %q, said:\n%s", code, b, said)
	}
	r, w, err := os.Pipe() // nobody presses anything
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer func(f *os.File) { os.Stdin = f }(os.Stdin)
	os.Stdin = r
	time.AfterFunc(300*time.Millisecond, func() { l.Close() })
	if code, said := atTerminal(t, true, "linux", "tui", "-workspace", ws, "-state-dir", state, "-hold"); code != 0 || strings.Count(said, "Press Enter to open") != 1 {
		t.Errorf("exit %d\n%s", code, said)
	}
}

// A window that is closed takes the TUI's container with it.
func TestTUIWindowClosed(t *testing.T) {
	open, _ := ports(t)
	fakeTools(t, `case "$1" in run) echo up > "$TUI_OUT"; exec /bin/sleep 20 ;; *) echo "$*" >> "$TUI_OUT" ;; esac`, "")
	out := filepath.Join(t.TempDir(), "out")
	t.Setenv("TUI_OUT", out)
	ws, state := openUI(t, open, map[string]string{"ui-password": "f00d"})
	go func() {
		for range 200 {
			if b, _ := os.ReadFile(out); len(b) > 0 { // the shell makes the file before it writes
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		me, _ := os.FindProcess(os.Getpid())
		me.Signal(syscall.SIGHUP) // syscall.Kill isn't there on Windows, where this is only compiled
	}()
	if code, said := atTerminal(t, true, "linux", "tui", "-workspace", ws, "-state-dir", state); code != 1 || !strings.Contains(said, "this window was closed") {
		t.Errorf("exit %d\n%s", code, said)
	}
	if b, _ := os.ReadFile(out); !strings.Contains(string(b), "\nrm -f rp-") {
		t.Errorf("docker: %s", b)
	}
}

// tui -host opens the computer's own OpenCode on the project's sandbox, in
// the project, with the password in its environment; it says what to do, in
// one line and without the password, when OpenCode is missing or another
// version.
func TestTUIOfTheHost(t *testing.T) {
	const pw = "f00dfeedcafe"
	port, _ := ports(t)
	opencode := func(version string) string {
		return `case "$1" in --version) echo ` + version + ` ;; *) echo "$OPENCODE_PASSWORD $* $(pwd -P)" > "$TUI_OUT" ;; esac`
	}
	for _, c := range []struct{ name, opencode, want string }{
		{"another OpenCode", opencode("2.3.1"), "OpenCode on this machine is 2.3.1; the sandbox's is 2.2.7, and the TUI must be the same; leave -host out, or install it with: npm install -g @opencode/cli@2.2.7"},
		{"no OpenCode", "", "OpenCode is not installed on this machine; the TUI needs 2.2.7; leave -host out, or install it with: npm install -g @opencode/cli@2.2.7"},
		{"ready", opencode("2.2.7"), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeTools(t, "", c.opencode)
			out := filepath.Join(t.TempDir(), "out")
			t.Setenv("TUI_OUT", out)
			ws, state := openUI(t, port, map[string]string{"ui-password": pw + "\n"})
			err := tuiCmd([]string{"-workspace", ws, "-state-dir", state, "-host"})
			if c.want != "" {
				if err == nil || err.Error() != c.want {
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
