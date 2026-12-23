//go:build unix

package window

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A program that fails at once is passed over for the next; one that runs
// on, or ends well, has opened the window. None of them hears this
// terminal's Ctrl-C.
func TestOpen(t *testing.T) {
	defer func(d time.Duration) { settle = d }(settle)
	settle = 300 * time.Millisecond
	dir := t.TempDir()
	for name, body := range map[string]string{
		"kitty":     "exit 1",
		"wezterm":   `echo "$*" > ` + dir + `/ran; echo $$ > ` + dir + `/pid; exec sleep 5`,
		"alacritty": "echo no > " + dir + "/ran",
		"ghostty":   "exit 0",
	} {
		os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	has := func(names ...string) Here {
		return Here{OS: "linux", Getenv: func(k string) string { return map[string]string{"DISPLAY": ":0"}[k] }, Has: func(p string) bool { return slices.Contains(names, p) }}
	}
	w, err := Open(context.Background(), has("kitty", "wezterm", "alacritty"), []string{"redactproxy", "tui"})
	ran, _ := os.ReadFile(dir + "/ran")
	if err != nil || w.Name != "a new window of WezTerm" || string(ran) != "start -- redactproxy tui\n" {
		t.Errorf("%+v, %v, ran %q", w, err, ran)
	}
	b, _ := os.ReadFile(dir + "/pid")
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	mine, err := unix.Getsid(0)
	if its, err2 := unix.Getsid(pid); pid == 0 || err != nil || err2 != nil || its == mine { // ps of a Mac's doesn't know sessions
		t.Errorf("it is in this terminal's session: %d, this one %d (%v, %v)", its, mine, err, err2)
	}
	if w, err := Open(context.Background(), has("ghostty"), command); err != nil || w.Name != "a new window of Ghostty" {
		t.Errorf("%+v, %v", w, err)
	}
	if _, err := Open(context.Background(), has("kitty"), command); err == nil {
		t.Error("a program that failed passed for a window")
	}
	if _, err := Open(context.Background(), has(), command); err == nil {
		t.Error("a window without a program")
	}
}
