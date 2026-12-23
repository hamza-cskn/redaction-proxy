package window

import (
	"context"
	"fmt"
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

// The tmux that is installed splits the console's window, not the one that is
// looked at, and runs the command in the larger, upper part. (tmux 3.4 of
// Ubuntu 24.04 takes no "-p 75" any more, which other versions want.)
func TestInTmux(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("no tmux here")
	}
	dir := t.TempDir()
	t.Setenv("TMUX", "")
	tmux := func(args ...string) string {
		out, err := exec.Command("tmux", append([]string{"-S", filepath.Join(dir, "s"), "-f", os.DevNull}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("tmux %q: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	tmux("new-session", "-d", "-x", "120", "-y", "40", "sleep 60")
	defer tmux("kill-server")
	pane := tmux("display", "-p", "#{pane_id}")
	tmux("new-window", "sleep 60")
	t.Setenv("TMUX", filepath.Join(dir, "s")+",1,0")
	t.Setenv("TMUX_PANE", pane)
	said := filepath.Join(dir, "it's said")
	h := Here{OS: "linux", Getenv: os.Getenv, Has: func(p string) bool { return p == "tmux" }}
	if w, err := Open(context.Background(), h, []string{"sh", "-c", `echo "$1" > "$2"; sleep 60`, "sh", "a b; c", said}); err != nil || w.Name != "the upper part of this window" || w.Back != "Ctrl-b, then the arrow key down" {
		t.Fatalf("%q, %v", w, err)
	}
	parts := func(pane string) (upper, under int) {
		if _, err := fmt.Sscan(tmux("list-panes", "-t", pane, "-F", "#{pane_height}"), &upper, &under); err != nil {
			t.Error(err)
		}
		return upper, under
	}
	if upper, under := parts(pane); upper < 2*under {
		t.Errorf("the parts are %d and %d lines high", upper, under)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if b, _ := os.ReadFile(said); string(b) == "a b; c\n" {
			break
		} else if time.Now().After(end) {
			t.Fatalf("the command wrote %q", b)
		}
	}
	// A question of the console's fits into its part, in the usual small
	// window too; and the way there is the one of this user's tmux.
	tmux("set-option", "-g", "prefix", "C-Space")
	tmux("set-option", "-g", "status", "off") // it would take one of the lines
	for size, want := range map[[2]int]int{{80, 23}: 9, {80, 24}: 9, {80, 40}: 10, {80, 80}: 20, {80, 12}: 4, {50, 30}: 12, {50, 40}: 13, {50, 24}: 9, {50, 80}: 20} {
		rows, name := size[1], fmt.Sprintf("s%dx%d", size[0], size[1])
		tmux("new-session", "-d", "-s", name, "-x", fmt.Sprint(size[0]), "-y", fmt.Sprint(rows), "sleep 60")
		pane := tmux("display", "-p", "-t", name, "#{pane_id}")
		fmt.Sscan(tmux("display", "-p", "-t", pane, "#{pane_width} #{pane_height}"), &h.Cols, &h.Rows)
		if h.Cols != size[0] || h.Rows != rows {
			t.Fatalf("the test's window has %dx%d, not %v", h.Cols, h.Rows, size)
		}
		t.Setenv("TMUX_PANE", pane)
		if w, err := Open(context.Background(), h, []string{"sleep", "60"}); err != nil || w.Back != "Ctrl-Space, then the arrow key down" {
			t.Fatalf("%d lines: %q, %v", rows, w, err)
		}
		if upper, under := parts(pane); under != want || upper+1+under != rows {
			t.Errorf("of %v the parts have %d and %d lines, the lower should have %d", size, upper, under, want)
		}
		// The keys lead to the console's part, and once more back.
		for _, console := range []string{"1", "0"} {
			tmux("select-pane", "-D", "-t", name)
			if active := tmux("display", "-p", "-t", pane, "#{pane_active}"); active != console {
				t.Errorf("of %v: the console's part is active: %s, want %s", size, active, console)
			}
		}
	}
}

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
		"tmux":                  {"linux", "", with(desktop, "TMUX", "/tmp/x,1,0", "TMUX_PANE", "%7"), []string{"tmux", "xterm"}, [][]string{{"tmux", "split-window", "-v", "-b", "-t", "%7", "-l", "75%", typed}, {"tmux", "split-window", "-v", "-b", "-t", "%7", typed}, args("xterm", "-e")}},
		"tmux over SSH":         {"linux", "", map[string]string{"TMUX": "x", "SSH_CONNECTION": "1 2 3 4"}, []string{"tmux", "xterm"}, [][]string{{"tmux", "split-window", "-v", "-b", "-l", "75%", typed}, {"tmux", "split-window", "-v", "-b", typed}}},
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
				if shared := strings.Contains(w.Name, "part of this window"); shared != (w.Back != "") {
					t.Errorf("%s: the way back is %q", w.Name, w.Back)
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
