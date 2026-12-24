package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/launch"
	"redactproxy/internal/linuxbuild"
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
	for _, v := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"} {
		t.Setenv(v, "")
	}
	// The program under test may or may not be linked to a C library.
	old, om, of, ot := linuxBuild, machine, freeSpace, tryModel
	linuxBuild = func() ([]byte, error) { return nil, linuxbuild.ErrNone }
	machine = func() launch.Machine { return launch.Machine{OS: "linux"} }
	freeSpace = func(string) (int64, bool) { return 1 << 40, true }
	tryModel = false
	t.Cleanup(func() { linuxBuild, machine, freeSpace, tryModel = old, om, of, ot })
}

// A Docker that answers and has the proxy's image only.
const dockerUp = `case "$*" in
"info --format {{json .}}") echo '{"ServerVersion":"29.0.1","OSType":"linux","DockerRootDir":"/","ClientInfo":{"Plugins":[{"Name":"buildx"},{"Name":"compose"}]}}' ;;
"compose -p "*) ;;
"image inspect --format {{json .Config.Labels}} redactproxy-proxy:latest") echo null ;;
"image inspect"*) echo "Error: No such image" >&2; exit 1 ;;
*"-A /try") echo main.go ;;
esac`

// doctor names each missing piece with the line that fixes it, says what
// the launch sees to by itself, and ok to each that is there.
func TestDoctor(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	taken := busy.Addr().(*net.TCPAddr).Port
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	freePort := free.Addr().(*net.TCPAddr).Port
	free.Close()
	for _, c := range []struct {
		name, docker, key string
		port              int
		want              []string
		last              string
	}{
		{"missing pieces", dockerUp, "", taken, []string{
			"docker     ok\n", "compose    ok\n", "network    ok\n", "files      ok\n", "internet   ok\n",
			"images     the next start makes them: some minutes, about 2.5 GB, once\n",
			"model key  no model key in this terminal's environment\n           fix: export one of ANTHROPIC_API_KEY, ",
			fmt.Sprintf("%-10s in use by another program or project: ", fmt.Sprint("port ", taken)),
		}, "one thing to fix"},
		{"all there", strings.Replace(dockerUp, `"image inspect"*) echo "Error: No such image" >&2; exit 1 ;;`, `"image inspect"*) echo null ;;`, 1), "k", freePort,
			[]string{"docker     ok\n", "compose    ok\n", "images     ok\n", "network    ok\n", "model key  ok\n", fmt.Sprintf("%-10s ok\n", fmt.Sprint("port ", freePort))}, ""},
		{"Docker not running", "echo 'Cannot connect to the Docker daemon. Is the docker daemon running?' >&2; exit 1", "k", freePort, []string{
			"docker     Docker is not running\n           fix: sudo systemctl start docker",
		}, "one thing to fix"},
		{"Docker not there, nor a key", "", "", freePort, []string{
			"docker     Docker is not installed\n           fix: install Docker Engine: https://docs.docker.com/engine/install/\n",
			"model key  no model key",
		}, "2 things to fix"},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeTools(t, c.docker, "")
			t.Setenv("ANTHROPIC_API_KEY", c.key)
			state, ws := t.TempDir(), t.TempDir()
			os.WriteFile(filepath.Join(state, "launch.json"), fmt.Appendf(nil, `{"port":%d}`, c.port), 0o600)
			var out strings.Builder
			err := doctorCmd([]string{"-workspace", ws, "-state-dir", state}, &out, launch.Exec)
			if (err == nil) != (c.last == "") || err != nil && err.Error() != c.last {
				t.Errorf("error: %v, want %q", err, c.last)
			}
			for _, w := range c.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("no %q in:\n%s", w, out.String())
				}
			}
			if strings.Contains(c.name, "not") && strings.Contains(out.String(), "compose") {
				t.Errorf("checks Compose without Docker:\n%s", out.String())
			}
			if left, _ := os.ReadDir(ws); len(left) > 0 {
				t.Errorf("left in the workspace: %v", left)
			}
		})
	}
}

// The installer ends with doctor -computer: it says nothing of the folder it
// was started in, and a script's input is no terminal, yet the key isn't
// missing: the start asks for it.
func TestDoctorOfTheComputer(t *testing.T) {
	fakeTools(t, "", "")
	machine = func() launch.Machine {
		return launch.Machine{OS: "linux", Distro: "ubuntu", Name: "Ubuntu 24.04.3 LTS"}
	}
	t.Chdir(os.Getenv("HOME")) // no project
	var out strings.Builder
	err := doctorCmd([]string{"-computer"}, &out, launch.Exec)
	if err == nil || err.Error() != "one thing to fix" {
		t.Errorf("error: %v", err)
	}
	for _, w := range []string{
		"docker     Docker is not installed\n           fix: install Docker Engine: https://docs.docker.com/engine/install/ubuntu/\n           or with",
		"\n             sudo sh get-docker.sh\n", "model key  the start asks for it\n",
	} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("no %q in:\n%s", w, out.String())
		}
	}
	if strings.Contains(out.String(), "folder ") {
		t.Errorf("it speaks of a folder:\n%s", out.String())
	}
	if left, _ := os.ReadDir(os.Getenv("HOME")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// launch runs the same checks first: with Docker stopped it ends before it
// asks, makes or writes anything.
func TestLaunchChecksFirst(t *testing.T) {
	fakeTools(t, "echo 'Cannot connect to the Docker daemon' >&2; exit 1", "")
	t.Setenv("ANTHROPIC_API_KEY", "k")
	code, said := atTerminal(t, false, "linux", "launch", "-workspace", t.TempDir())
	if code != 1 || !strings.HasPrefix(said, "docker     Docker is not running\n           fix: ") || !strings.HasSuffix(said, "type the same again\n") {
		t.Fatalf("exit %d\n%s", code, said)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".redactproxy")); !os.IsNotExist(err) {
		t.Errorf("launch wrote its state: %v", err)
	}
}

// On a Mac, launch offers to start Docker Desktop, waits for it, and goes on;
// whoever says no is told how.
func TestLaunchStartsDocker(t *testing.T) {
	defer func(d time.Duration) { again = d }(again)
	again = time.Millisecond
	for _, c := range []struct {
		typed string
		opens bool
	}{{"\n", true}, {"y\n", true}, {"n\n", false}, {"", false}} {
		mark := filepath.Join(t.TempDir(), "up")
		// Docker answers from its third question on.
		docker := `if [ ! -e ` + mark + ` ] || [ $(/usr/bin/wc -c < ` + mark + `) -lt 3 ]; then
	[ -e ` + mark + ` ] && printf x >> ` + mark + `
	echo 'Cannot connect to the Docker daemon' >&2; exit 1
fi
` + dockerUp
		fakeTools(t, docker, "")
		os.WriteFile(filepath.Join(os.Getenv("PATH"), "open"), []byte("#!/bin/sh\n[ \"$*\" = '-a Docker' ] && : > "+mark+"\n"), 0o755)
		machine = func() launch.Machine { return launch.Machine{OS: "darwin", Desktop: true} }
		t.Setenv("ANTHROPIC_API_KEY", "")
		types(t, c.typed)
		code, said := atTerminal(t, true, "darwin", "launch", "-workspace", t.TempDir())
		_, err := os.Stat(mark)
		if opened := err == nil; opened != c.opens || code != 1 || !strings.HasPrefix(said, "Docker is not running. Start it now? [Y/n] ") {
			t.Errorf("%q: exit %d, opened %v\n%s", c.typed, code, opened, said)
		}
		if c.opens && (!strings.Contains(said, "Waiting for Docker") || strings.Contains(said, "fix: open -a Docker") || !strings.Contains(said, "there is no key")) ||
			!c.opens && !strings.Contains(said, "docker     Docker is not running\n           fix: open -a Docker") {
			t.Errorf("%q said:\n%s", c.typed, said)
		}
	}
}
