package window

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var command = []string{"/opt/red proxy/redactproxy", "tui", "-workspace", "/home/me/it's; mine"}

const typed = `'/opt/red proxy/redactproxy' tui -workspace '/home/me/it'\''s; mine'`

// Each terminal is asked in its own way, the one the user is in first; the
// command stays whole, whatever is in a path.
func TestWays(t *testing.T) {
	desktop := map[string]string{"DISPLAY": ":0"}
	with := func(env map[string]string, more ...string) map[string]string {
		out := map[string]string{}
		for k, v := range env {
			out[k] = v
		}
		for i := 0; i < len(more); i += 2 {
			out[more[i]] = more[i+1]
		}
		return out
	}
	args := func(before ...string) []string { return append(before, command...) }
	for name, c := range map[string]struct {
		os, wsl string
		env     map[string]string
		has     []string
		want    [][]string
	}{
		"tmux":                  {"linux", "", with(desktop, "TMUX", "/tmp/x,1,0"), []string{"tmux", "xterm"}, [][]string{{"tmux", "split-window", "-v", "-b", "-p", "75", typed}, args("xterm", "-e")}},
		"tmux over SSH":         {"linux", "", map[string]string{"TMUX": "x", "SSH_CONNECTION": "1 2 3 4"}, []string{"tmux", "xterm"}, [][]string{{"tmux", "split-window", "-v", "-b", "-p", "75", typed}}},
		"screen":                {"linux", "", map[string]string{"STY": "1.pts"}, []string{"screen"}, [][]string{args("sh", "-c", `screen -X split && screen -X focus && screen -X screen "$@"`, "sh")}},
		"SSH":                   {"linux", "", with(desktop, "SSH_TTY", "/dev/pts/1"), []string{"xterm"}, nil},
		"SSH into a Mac":        {"darwin", "", map[string]string{"SSH_CONNECTION": "1 2 3 4"}, []string{"osascript"}, nil},
		"a server":              {"linux", "", nil, []string{"xterm"}, nil},
		"Terminal":              {"darwin", "", map[string]string{"TERM_PROGRAM": "Apple_Terminal"}, nil, [][]string{{"osascript", "-e", "on run argv", "-e", `tell application "Terminal"`, "-e", "activate", "-e", "do script (item 1 of argv)", "-e", "end tell", "-e", "end run", "--", "clear; " + typed}}},
		"WSL":                   {"linux", "Ubuntu-24.04", desktop, []string{"wt.exe", "xterm"}, [][]string{{"wt.exe", "-w", "0", "new-tab", "wsl.exe", "-d", "Ubuntu-24.04", "--exec", "/opt/red proxy/redactproxy", "tui", "-workspace", `/home/me/it's\; mine`}}},
		"WSL without wt":        {"linux", "Ubuntu-24.04", desktop, nil, nil},
		"the user's choice":     {"linux", "", with(desktop, "TERMINAL", "gnome-terminal", "KITTY_WINDOW_ID", "1"), []string{"gnome-terminal", "kitty"}, [][]string{args("gnome-terminal", "--"), args("kitty")}},
		"a choice not known":    {"linux", "", with(desktop, "TERMINAL", "/usr/bin/st"), []string{"/usr/bin/st"}, [][]string{args("/usr/bin/st", "-e")}},
		"a choice not there":    {"linux", "", with(desktop, "TERMINAL", "st"), []string{"xterm"}, [][]string{args("xterm", "-e")}},
		"in Konsole":            {"linux", "", with(desktop, "KONSOLE_VERSION", "240500"), []string{"x-terminal-emulator", "gnome-terminal", "konsole"}, [][]string{args("konsole", "-e"), args("gnome-terminal", "--"), args("x-terminal-emulator", "-e")}},
		"in Ghostty, Wayland":   {"linux", "", map[string]string{"WAYLAND_DISPLAY": "wayland-0", "TERM_PROGRAM": "ghostty"}, []string{"ghostty"}, [][]string{args("ghostty", "-e")}},
		"in another's, ghostty": {"linux", "", with(desktop, "TERM_PROGRAM", "vscode"), []string{"wezterm", "xfce4-terminal"}, [][]string{args("wezterm", "start", "--"), args("xfce4-terminal", "-x")}},
	} {
		t.Run(name, func(t *testing.T) {
			h := Here{OS: c.os, WSL: c.wsl, Getenv: func(k string) string { return c.env[k] }, Has: func(p string) bool { return slices.Contains(c.has, p) }}
			ways := Ways(h, command)
			if len(ways) != len(c.want) {
				t.Fatalf("%d ways, want %d: %q", len(ways), len(c.want), ways)
			}
			for i, w := range ways {
				if !slices.Equal(w.Args, c.want[i]) {
					t.Errorf("way %d:\n%q, want\n%q", i, w.Args, c.want[i])
				}
				if w.Name == "" || strings.Contains(w.Name, "  ") {
					t.Errorf("it is called %q", w.Name)
				}
			}
		})
	}
	// iTerm's own window, and Terminal's when that fails.
	h := Here{OS: "darwin", Getenv: func(k string) string { return map[string]string{"TERM_PROGRAM": "iTerm.app"}[k] }, Has: func(string) bool { return false }}
	if ways := Ways(h, command); len(ways) != 2 || ways[0].Name != "a new window of iTerm" || ways[0].Args[len(ways[0].Args)-1] != "clear; "+typed || strings.Contains(strings.Join(ways[0].Args[:len(ways[0].Args)-1], " "), "mine") {
		t.Errorf("iTerm: %q", ways)
	}
}

// The line that is typed is the command again for a shell.
func TestShellLine(t *testing.T) {
	for _, words := range [][]string{command, {"a", "", "$HOME `id` \"x\" \\ * ~ é =b"}, {"~/x", "a=b", "!x", "#x"}} {
		out, err := exec.Command("sh", "-c", `printf '%s\n' `+ShellLine(words)).Output()
		if err != nil || string(out) != strings.Join(words, "\n")+"\n" {
			t.Errorf("%q: %q, %v", words, out, err)
		}
	}
}

// A program that fails at once is passed over for the next; one that runs
// on, or ends well, has opened the window. None of them hears this
// terminal's Ctrl-C.
func TestOpen(t *testing.T) {
	defer func(d time.Duration) { settle = d }(settle)
	settle = 300 * time.Millisecond
	dir := t.TempDir()
	for name, body := range map[string]string{
		"kitty":     "exit 1",
		"wezterm":   `echo "$*" > ` + dir + `/ran; ps -o sid= -p $$ > ` + dir + `/session; exec sleep 5`,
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
	mine, _ := exec.Command("ps", "-o", "sid=", "-p", strconv.Itoa(os.Getpid())).Output()
	if its, err := os.ReadFile(dir + "/session"); err != nil || len(mine) == 0 || strings.TrimSpace(string(its)) == strings.TrimSpace(string(mine)) {
		t.Errorf("it is in this terminal's session: %q, %v", its, err)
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
