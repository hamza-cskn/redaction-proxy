// Package window opens a second terminal window that runs a command: the
// TUI's, beside the console that stays where the user started. Which
// program does that depends on the computer and on the terminal one is in,
// so there is a list of ways, and the first that works is taken.
package window

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"slices"
	"strings"
	"time"
)

// Here is what tells how a window is opened on this computer.
type Here struct {
	OS     string // runtime.GOOS
	WSL    string // the name of the Linux inside Windows; "": none
	Getenv func(string) string
	Has    func(program string) bool // it is on the PATH
	Rows   int                       // how many lines this terminal has; 0: unknown
	Cols   int                       // and how wide it is
}

// Way is one way to open a window.
type Way struct {
	Name string // "a new window of Terminal"
	Args []string
	// Back are the keys that lead from there to the part of this window that
	// stays as it is, and from here to there; "" for a window of its own.
	Back string
}

// terminals are the terminal programs of a Linux desktop: how each is given
// a command, word by word, and the variable that its own windows have.
var terminals = []struct {
	program, name string
	before        []string
	mark          string // NAME, or NAME=value
}{
	{"kitty", "kitty", nil, "KITTY_WINDOW_ID"},
	{"wezterm", "WezTerm", []string{"start", "--"}, "WEZTERM_PANE"},
	{"ghostty", "Ghostty", []string{"-e"}, "TERM_PROGRAM=ghostty"},
	{"alacritty", "Alacritty", []string{"-e"}, "ALACRITTY_WINDOW_ID"},
	{"ptyxis", "Ptyxis", []string{"--new-window", "--"}, "PTYXIS_VERSION"},
	{"gnome-terminal", "GNOME Terminal", []string{"--"}, "GNOME_TERMINAL_SCREEN"},
	{"konsole", "Konsole", []string{"-e"}, "KONSOLE_VERSION"},
	{"terminator", "Terminator", []string{"-x"}, "TERMINATOR_UUID"},
	{"xterm", "xterm", []string{"-e"}, "XTERM_VERSION"},
	// These leave no mark of their own.
	{"x-terminal-emulator", "your terminal program", []string{"-e"}, ""}, // Debian's name for the one chosen
	{"kgx", "GNOME's Console", []string{"--"}, ""},
	{"xfce4-terminal", "Xfce's Terminal", []string{"-x"}, ""},
	{"foot", "foot", nil, ""},
}

// Ways are the ways to open a window that runs command, the best first; none
// where there is no screen to open one on: a login over SSH, a server.
func Ways(h Here, command []string) []Way {
	var ways []Way
	add := func(name string, args ...string) { ways = append(ways, Way{Name: name, Args: args}) }
	// Inside tmux or screen the window is split, also on another computer:
	// the TUI above, and the console stays in sight below it.
	if h.Getenv("TMUX") != "" && h.Has("tmux") {
		split := []string{"tmux", "split-window", "-v", "-b"}
		if pane := h.Getenv("TMUX_PANE"); pane != "" {
			split = append(split, "-t", pane) // the console's, whatever the user looks at meanwhile
		}
		// A share of the window is known since tmux 3.1. The older way to say
		// it (-p 75) fails in 3.4, so where this one does it is halves.
		upper := "75%"
		if h.Rows > 0 {
			// The console's part holds a whole question, as far as the window
			// has room for it. In a narrow one its lines break.
			question := 9
			if h.Cols > 0 && h.Cols < 80 {
				question = 13
			}
			upper = fmt.Sprint(h.Rows - 1 - max(h.Rows/4, min(question, h.Rows*2/5)))
		}
		for _, size := range [][]string{{"-l", upper}, nil} {
			add("the upper part of this window", slices.Concat(split, size, one(command))...)
			ways[len(ways)-1].Back = prefix + ", then the arrow key down"
		}
	}
	if h.Getenv("STY") != "" && h.Has("screen") {
		add("the lower part of this window",
			append([]string{"sh", "-c", `screen -X split && screen -X focus && screen -X screen "$@"`, "sh"}, command...)...)
		ways[len(ways)-1].Back = "Ctrl-a, then Tab"
	}
	if h.Getenv("SSH_CONNECTION") != "" || h.Getenv("SSH_TTY") != "" {
		return ways // any other window would open where nobody sits
	}
	switch {
	case h.OS == "darwin":
		// osascript gets the command as an argument, not as a part of the
		// script: nothing in a path can become one.
		script := func(lines ...string) []string {
			args := []string{"osascript"}
			for _, l := range append(append([]string{"on run argv"}, lines...), "end run") {
				args = append(args, "-e", l)
			}
			return append(args, "--", "clear; "+ShellLine(command))
		}
		if h.Getenv("TERM_PROGRAM") == "iTerm.app" {
			add("a new window of iTerm", script(`tell application "iTerm"`, "activate", "set w to (create window with default profile)",
				"tell current session of w to write text (item 1 of argv)", "end tell")...)
		}
		add("a new window of Terminal", script(`tell application "Terminal"`, "activate", "do script (item 1 of argv)", "end tell")...)
	case h.WSL != "":
		if h.Has("wt.exe") {
			args := []string{"wt.exe", "-w", "0", "new-tab", "wsl.exe", "-d", h.WSL, "--exec"}
			for _, c := range command {
				args = append(args, strings.ReplaceAll(c, ";", `\;`)) // Windows Terminal parts its commands with it
			}
			add("a new tab of Windows Terminal", args...)
		}
	case h.Getenv("DISPLAY") != "" || h.Getenv("WAYLAND_DISPLAY") != "":
		with := func(program, name string, before []string) {
			if h.Has(program) && !slices.ContainsFunc(ways, func(w Way) bool { return w.Args[0] == program }) {
				add("a new window of "+name, append(append([]string{program}, before...), command...)...)
			}
		}
		// The user's choice, then the program this window is of, then what
		// there is.
		if own := h.Getenv("TERMINAL"); own != "" {
			before, name := []string{"-e"}, path.Base(own)
			for _, t := range terminals {
				if t.program == name {
					before, name = t.before, t.name
				}
			}
			with(own, name, before)
		}
		for _, marked := range []bool{true, false} {
			for _, t := range terminals {
				if !marked || is(h.Getenv, t.mark) {
					with(t.program, t.name, t.before)
				}
			}
		}
	}
	return ways
}

// is reports whether the environment has the mark: a name, or name=value.
func is(getenv func(string) string, mark string) bool {
	name, value, exact := strings.Cut(mark, "=")
	if name == "" {
		return false
	}
	return exact && getenv(name) == value || !exact && getenv(name) != ""
}

// one is the command as tmux takes it on every version: several words are
// joined by some and run as they are by others, one word is a shell's line
// for all.
func one(command []string) []string { return []string{ShellLine(command)} }

// Open opens a window that runs command, and returns how; the error says
// that none could be opened. It returns while the window is open.
func Open(ctx context.Context, h Here, command []string) (Way, error) {
	err := errors.New("no terminal program that could be told to open a window")
	for _, w := range Ways(h, command) {
		if err = start(ctx, w.Args); err == nil {
			if w.Args[0] == "tmux" {
				w.Back = strings.Replace(w.Back, prefix, ownPrefix(ctx), 1)
			}
			return w, nil
		}
	}
	return Way{}, err
}

// prefix is the key before each of tmux's own, where the user chose no other.
const prefix = "Ctrl-b"

// ownPrefix asks tmux for it.
func ownPrefix(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "tmux", "show-options", "-gv", "prefix").Output()
	key := strings.TrimSpace(string(out))
	if err != nil || key == "" || key == "None" || len(key) > 12 {
		return prefix
	}
	return strings.NewReplacer("C-", "Ctrl-", "M-", "Alt-").Replace(key)
}

// settle is how long a program has to fail: one that runs on is the window,
// one that ends well has handed the command to another.
var settle = 1500 * time.Millisecond

// start runs a program apart from this terminal: Ctrl-C here is not for it.
func start(ctx context.Context, args []string) error {
	cmd := exec.Command(args[0], args[1:]...)
	apart(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case err := <-ended:
		if err != nil {
			return fmt.Errorf("%s: %w", args[0], err)
		}
	case <-time.After(settle):
	case <-ctx.Done():
	}
	return nil
}

// ShellLine is a command as one types it in a shell.
func ShellLine(words []string) string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = w
		if w == "" || strings.ContainsFunc(w, special) {
			out[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}

// special is a character that a shell may take for something else.
func special(c rune) bool {
	return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.ContainsRune("_@%+:,./-", c))
}
