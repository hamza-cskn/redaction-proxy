package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// atTerminal runs a command line as a person's, or as a program's, and
// returns the exit status and what was printed.
func atTerminal(t *testing.T, tty bool, goos string, args ...string) (int, string) {
	t.Helper()
	defer func(f func(*os.File) bool, o, e *os.File) { terminal, os.Stdout, os.Stderr = f, o, e }(terminal, os.Stdout, os.Stderr)
	terminal = func(*os.File) bool { return tty }
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = w, w
	said := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		said <- string(b)
	}()
	code := start(args, goos)
	w.Close()
	return code, <-said
}

// The name alone starts the sandbox of the folder one is in. Where nobody
// sits, in a script or a pipe, it prints the usage, as "help" does.
func TestNameAlone(t *testing.T) {
	fakeTools(t, "echo asked >&2; exit 1", "")
	home := os.Getenv("HOME")
	t.Chdir(home)
	if code, said := atTerminal(t, true, "linux"); code != 1 || !strings.HasPrefix(said, "redactproxy: "+home+" is your home folder") {
		t.Errorf("in a terminal: exit %d\n%s", code, said)
	}
	if code, said := atTerminal(t, false, "linux"); code != 2 || said != usage {
		t.Errorf("in a script: exit %d\n%s", code, said)
	}
	if code, said := atTerminal(t, true, "linux", "help"); code != 0 || said != usage {
		t.Errorf("help: exit %d\n%s", code, said)
	}
}

// In a Windows window every command that needs the sandbox says, in one
// sentence, where it runs and how to get there; the others work.
func TestOnWindows(t *testing.T) {
	fakeTools(t, "echo asked >&2; exit 1", "")
	t.Chdir(t.TempDir())
	for _, args := range [][]string{nil, {"launch"}, {"tui"}, {"doctor"}, {"reset"}} {
		code, said := atTerminal(t, true, "windows", args...)
		if code != 1 || said != "redactproxy: "+onWindows+"\n" {
			t.Errorf("%q: exit %d\n%s", args, code, said)
		}
	}
	for _, args := range [][]string{{"version"}, {"help"}, {"discover"}} {
		if code, said := atTerminal(t, true, "windows", args...); code != 0 || strings.Contains(said, "WSL") {
			t.Errorf("%q: exit %d\n%s", args, code, said)
		}
	}
}

// A person never reads a log line; a container's log is JSON.
func TestErrorsInPlainWords(t *testing.T) {
	if code, said := atTerminal(t, true, "linux", "-no-such-flag"); code != 1 || said != "redactproxy: flag provided but not defined: -no-such-flag\n" {
		t.Errorf("a person: exit %d\n%s", code, said)
	}
	if code, said := atTerminal(t, false, "linux", "-no-such-flag"); code != 1 || !strings.HasPrefix(said, `{"time":`) {
		t.Errorf("a container: exit %d\n%s", code, said)
	}
}
