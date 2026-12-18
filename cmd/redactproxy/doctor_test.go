package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/launch"
	"redactproxy/internal/vendor"
)

// fakeTools puts scripts named docker and opencode, as given, on a PATH of
// their own; "" leaves that tool out. HOME and the model keys are emptied.
func fakeTools(t *testing.T, docker, opencode string) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{"docker": docker, "opencode": opencode} {
		if body != "" {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("PATH", bin)
	t.Setenv("HOME", t.TempDir())
	for _, v := range vendor.Vendors {
		t.Setenv(v.Env, "")
	}
}

// A Docker that answers and has the proxy's image only.
const dockerUp = `case "$*" in
"version --format {{.Server.Version}}") echo 27.3.1 ;;
"compose version") echo v2.30.0 ;;
"compose -p "*) ;;
"image inspect --format {{.Id}} redactproxy-proxy:latest") echo sha256:1 ;;
"image inspect"*) echo "Error: No such image" >&2; exit 1 ;;
esac`

// doctor names each missing piece with the line that fixes it: an image
// not built, the wrong OpenCode, no key, a port in use; Docker not
// running or not there; and says ok to each that is there.
func TestDoctor(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	freePort := free.Addr().(*net.TCPAddr).Port
	free.Close()
	state := func(port int) string {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "launch.json"), []byte(fmt.Sprintf(`{"port":%d}`, port)), 0o600)
		return dir
	}
	for _, c := range []struct {
		name, docker, opencode, key string
		port                        int
		want                        []string
		ok                          bool
	}{
		{"missing pieces", dockerUp, "echo 2.3.1", "", busy.Addr().(*net.TCPAddr).Port, []string{
			"docker     ok\n", "compose    ok\n",
			"images     redactproxy-opencode-base:2.2.7 not built\n           fix: in the redaction-proxy checkout: make images\n",
			"opencode   OpenCode on this machine is 2.3.1; the sandbox's is 2.2.7, and the TUI must be the same\n           fix: npm install -g @opencode/cli@2.2.7\n",
			"model key  no model key in this terminal's environment\n           fix: export one of ANTHROPIC_API_KEY, ",
			fmt.Sprintf("%-10s in use, by another project's sandbox or another program\n", fmt.Sprint("port ", busy.Addr().(*net.TCPAddr).Port)),
			"fix: redactproxy launch -port ",
		}, false},
		{"all there", strings.Replace(dockerUp, `"image inspect"*) echo "Error: No such image" >&2; exit 1 ;;`, "", 1), "echo 2.2.7", "k", freePort,
			[]string{"docker     ok\n", "compose    ok\n", "images     ok\n", "opencode   ok\n", "model key  ok\n", fmt.Sprintf("%-10s ok\n", fmt.Sprint("port ", freePort))}, true},
		{"Docker not running", "echo 'Cannot connect to the Docker daemon. Is the docker daemon running?' >&2; exit 1", "echo 2.2.7", "k", freePort, []string{
			"docker     Docker doesn't answer: Cannot connect to the Docker daemon. Is the docker daemon running?\n           fix: start Docker Desktop, or on Linux: sudo systemctl start docker\n",
		}, false},
		{"nothing installed", "", "", "k", freePort, []string{
			"docker     Docker is not installed\n           fix: install Docker Desktop (macOS) or Docker Engine (Linux)",
			"opencode   OpenCode is not installed on this machine; the TUI needs 2.2.7\n           fix: npm install -g @opencode/cli@2.2.7\n",
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeTools(t, c.docker, c.opencode)
			t.Setenv("ANTHROPIC_API_KEY", c.key)
			var out strings.Builder
			err := doctorCmd([]string{"-workspace", t.TempDir(), "-state-dir", state(c.port)}, &out, launch.Exec)
			if (err == nil) != c.ok {
				t.Errorf("error: %v", err)
			}
			for _, w := range c.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("no %q in:\n%s", w, out.String())
				}
			}
			if strings.Contains(c.name, "not") && strings.Contains(out.String(), "compose") {
				t.Errorf("checks Compose without Docker:\n%s", out.String())
			}
		})
	}
}

// launch runs the same checks first: with an image missing it stops before
// it asks, builds or writes anything.
func TestLaunchChecksFirst(t *testing.T) {
	fakeTools(t, dockerUp, "echo 2.2.7")
	t.Setenv("ANTHROPIC_API_KEY", "k")
	err := launchCmd([]string{"-workspace", t.TempDir(), "-port", "0"})
	if err == nil || !strings.Contains(err.Error(), "redactproxy doctor") {
		t.Fatalf("launch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".redactproxy")); !os.IsNotExist(err) {
		t.Errorf("launch wrote its state: %v", err)
	}
}
