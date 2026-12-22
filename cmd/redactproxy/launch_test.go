package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/launch"
)

// Started in the home, launch says in one sentence why not and what to do,
// before it looks for anything else; doctor says the same.
func TestLaunchInTheHome(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	fakeTools(t, "echo \"$*\" >> "+ran, "")
	home := os.Getenv("HOME")
	want := home + " is your home folder, not a project: cd into your project's folder and start redactproxy there"
	t.Chdir(home)
	if err := launchCmd(nil); err == nil || err.Error() != want {
		t.Errorf("launch: %v", err)
	}
	if b, err := os.ReadFile(ran); err == nil {
		t.Errorf("Docker was asked: %s", b)
	}
	if _, err := os.Stat(filepath.Join(home, ".redactproxy")); err == nil {
		t.Error("launch wrote its state")
	}
	var out strings.Builder
	if err := doctorCmd(nil, &out, launch.Exec); err == nil || !strings.HasPrefix(out.String(), "folder     "+home+" is your home folder, not a project\n           fix: cd into ") {
		t.Errorf("doctor: %v\n%s", err, out.String())
	}
}

// A question is answered with yes by a yes alone; the console reads on
// behind the answer, and Ctrl-C ends the wait for one.
func TestYes(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, "YES \n": true, "yes": true, "\n": false, "": false, "n\ny\n": false, "sure\n": false} {
		var out strings.Builder
		if got := (lines{bufio.NewReader(strings.NewReader(in))}).yes(context.Background(), &out, "Go on?"); got != want || !strings.HasPrefix(out.String(), "Go on? [y/N] ") {
			t.Errorf("%q: %v, printed %q", in, got, out.String())
		}
	}
	typed := lines{bufio.NewReader(strings.NewReader("y\nlist\napprove 1"))}
	typed.yes(context.Background(), io.Discard, "")
	for _, want := range []string{"list", "approve 1"} {
		if got, ok := typed.next(context.Background()); got != want || !ok {
			t.Errorf("%q %v, want %q", got, ok, want)
		}
	}
	if got, ok := typed.next(context.Background()); ok {
		t.Errorf("behind the end: %q", got)
	}
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if (lines{bufio.NewReader(r)}).yes(ctx, io.Discard, "") {
		t.Error("Ctrl-C was a yes")
	}
}
