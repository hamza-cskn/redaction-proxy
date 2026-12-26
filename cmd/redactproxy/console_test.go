package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/launch"
	"redactproxy/internal/window"
)

// workingDocker is a Docker on which a whole launch goes through; what ran
// is in $DOCKER_LOG.
const workingDocker = `echo "$*" >> "$DOCKER_LOG"
case "$*" in
"info --format {{json .}}") echo '{"ServerVersion":"29.0.1","OSType":"linux","DockerRootDir":"/","ClientInfo":{"Plugins":[{"Name":"buildx"},{"Name":"compose"}]}}' ;;
*" ps -q proxy") echo 0123456789ab ;;
*" selftest"*) echo '{"check":"dns-synthetic","ok":true,"required":true}' ;;
esac`

// project is a folder with a Docker on which a launch works, a model key,
// and a kitty that keeps what it was told.
func project(t *testing.T) (ws, log, kitty string) {
	t.Helper()
	fakeTools(t, workingDocker, "")
	dir := t.TempDir()
	log, kitty = filepath.Join(dir, "docker"), filepath.Join(dir, "kitty")
	t.Setenv("DOCKER_LOG", log)
	t.Setenv("ANTHROPIC_API_KEY", "k")
	os.WriteFile(filepath.Join(os.Getenv("PATH"), "kitty"), []byte("#!/bin/sh\necho \"$*\" >> "+kitty+"\n"), 0o755)
	old := here
	here = func() window.Here {
		h := old()
		h.Getenv = func(k string) string { return map[string]string{"DISPLAY": ":0"}[k] }
		return h
	}
	t.Cleanup(func() { here = old })
	ws = filepath.Join(t.TempDir(), "shop")
	os.MkdirAll(ws, 0o755)
	os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module shop\n"), 0o644)
	t.Chdir(ws)
	return ws, log, kitty
}

// The whole way of a beginner: the name is typed in the project's folder,
// OpenCode opens in a second window, and "stop" ends it all. -no-window
// leaves the second window to the user, from then on.
func TestLaunchOpensAWindow(t *testing.T) {
	ws, log, kitty := project(t)
	exe, _ := os.Executable()
	run := func(args ...string) string {
		t.Helper()
		types(t, "stop\n")
		os.Remove(log)
		os.Remove(kitty)
		code, said := atTerminal(t, true, "linux", args...)
		ran, _ := os.ReadFile(log)
		if code != 0 || !strings.HasSuffix(said, "\nStopping the sandbox ...\nStopped. Your project stays as it is.\n") || !strings.Contains(string(ran), " down -t 10") {
			t.Fatalf("exit %d\n%s\ndocker ran:\n%s", code, said, ran)
		}
		if strings.Contains(said, "docker") || strings.Contains(said, "{") {
			t.Errorf("not in plain words:\n%s", said)
		}
		return said
	}
	line := exe + " tui -workspace " + ws
	state, err := launch.StateDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	opened := func() string { b, _ := os.ReadFile(kitty); return string(b) }
	if said := run(); !strings.Contains(said, "\nReady. Work with OpenCode in a new window of kitty, which opens now. ") || !strings.Contains(said, "\n\n  "+line+"\n\n") || opened() != line+" -state-dir "+state+" -hold\n" {
		t.Errorf("said:\n%s\nkitty was told: %q", said, opened())
	}
	for _, args := range [][]string{{"launch", "-no-window"}, nil} { // told once, and remembered
		if said := run(args...); !strings.Contains(said, "\nReady. To work with OpenCode, open a new terminal window and type:\n\n  "+line+"\n\n") || opened() != "" {
			t.Errorf("%q said:\n%s\nkitty was told: %q", args, said, opened())
		}
	}
	if run("launch", "-no-window=false"); opened() == "" {
		t.Error("-no-window=false opens none")
	}
	// The flag alone starts the sandbox too, for this once.
	for _, c := range []struct {
		args []string
		on   bool
	}{{[]string{"-paranoid"}, true}, {[]string{"launch", "-paranoid"}, true}, {[]string{"--paranoid", "-no-window=false"}, true}, {nil, false}} {
		if said := run(c.args...); strings.Contains(said, "\nParanoid mode is on: ") != c.on {
			t.Errorf("%q said:\n%s", c.args, said)
		}
	}
}

// The new window has another environment: which Docker is meant goes along.
func TestWindowKnowsTheDocker(t *testing.T) {
	exe, _ := os.Executable()
	r := &launch.Running{TUI: []string{"tui", "-workspace", "/w", "-state-dir", "/s"}}
	for _, c := range []struct {
		env  map[string]string
		want []string
	}{
		{nil, []string{exe, "tui", "-workspace", "/w", "-state-dir", "/s", "-hold"}},
		{map[string]string{"DOCKER_CONTEXT": "colima", "DOCKER_HOST": "unix:///run/x y.sock", "ANTHROPIC_API_KEY": "k"},
			[]string{"env", "DOCKER_HOST=unix:///run/x y.sock", "DOCKER_CONTEXT=colima", exe, "tui", "-workspace", "/w", "-state-dir", "/s", "-hold"}},
	} {
		if got := forWindow(r, func(k string) string { return c.env[k] }); !slices.Equal(got, c.want) {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

// A window that closes with the TUI stays until the user has read why.
func TestTUIHolds(t *testing.T) {
	fakeTools(t, "exit 1", "")
	types(t, "\n")
	ws := t.TempDir()
	code, said := atTerminal(t, true, "linux", "tui", "-workspace", ws, "-hold")
	if code != 1 || !strings.Contains(said, "no sandbox was started for ") || !strings.HasSuffix(said, "\nPress Enter to close this window. ") {
		t.Errorf("exit %d\n%q", code, said)
	}
}
