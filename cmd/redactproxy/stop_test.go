package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/launch"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// types answers what a command asks: its standard input is what is typed.
func types(t *testing.T, s string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString(s)
	w.Close()
	old, oh := os.Stdin, hidden
	os.Stdin = r
	hidden = func(int) ([]byte, error) { // a pipe has nothing to hide
		var line []byte
		for b := make([]byte, 1); ; {
			if n, err := r.Read(b); n == 0 || b[0] == '\n' {
				return line, err
			}
			line = append(line, b[0])
		}
	}
	t.Cleanup(func() { os.Stdin, hidden = old, oh; r.Close() })
}

// stop, typed in the project's folder, takes the sandbox down that lost its
// window, and says in one line what it did or that there was none.
func TestStopCommand(t *testing.T) {
	for _, c := range []struct{ docker, want string }{
		{`case "$*" in *" ps -aq") echo 0123456789ab;; *" down -t 10") ;; *) exit 9;; esac`, "Stopped the sandbox of WS. Its sessions are there again at the next start.\n"},
		{`case "$*" in *" ps -aq") ;; *) exit 9;; esac`, "No sandbox of WS is running. For another project: cd into its folder first.\n"},
	} {
		fakeTools(t, c.docker, "")
		ws := launch.OnDisk(t.TempDir())
		t.Chdir(ws)
		if code, said := atTerminal(t, true, "linux", "stop"); code != 0 || said != strings.ReplaceAll(c.want, "WS", ws) {
			t.Errorf("exit %d, said %q, want %q", code, said, c.want)
		}
	}
}

// reset names what goes, the user's own files among it, and asks: Enter
// alone removes nothing. A script isn't asked, nor is who says -yes.
func TestResetAsks(t *testing.T) {
	for _, c := range []struct {
		typed   string
		tty     bool
		args    []string
		removed bool
	}{
		{"\n", true, nil, false},
		{"n\n", true, nil, false},
		{"", true, nil, false},
		{"y\n", true, nil, true},
		{"", true, []string{"-yes"}, true},
		{"", false, nil, true},
	} {
		fakeTools(t, "exit 0", "")
		ws := launch.OnDisk(t.TempDir())
		t.Chdir(ws)
		state, err := launch.StateDir(ws)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(state, "trash", "shop"), 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(state, "trash", "shop", "a.txt"), []byte("mine"), 0o600)
		types(t, c.typed)
		code, said := atTerminal(t, c.tty, "linux", append([]string{"reset"}, c.args...)...)
		_, gone := os.Stat(state)
		if (code == 0) != c.removed || os.IsNotExist(gone) != c.removed {
			t.Errorf("%+v: exit %d, %v\n%s", c, code, gone, said)
		}
		asked := c.tty && c.args == nil
		if strings.Contains(said, "Remove it? [y/N]") != asked || strings.Contains(said, "1 of your files") != asked || strings.Contains(said, state) != asked {
			t.Errorf("%+v said:\n%s", c, said)
		}
		if strings.Contains(said, "Removed the sandbox of "+ws+", with its sessions and settings.\n") != c.removed || strings.Contains(said, "nothing was removed") == c.removed {
			t.Errorf("%+v said:\n%s", c, said)
		}
	}
}

// The ready line has what to type next in full: another window's shell may
// have neither the folder nor the program on its PATH.
func TestReadyLine(t *testing.T) {
	r := &launch.Running{TUI: []string{"tui", "-workspace", "/home/me/my shop's"}}
	exe, _ := os.Executable()
	for _, opened := range []string{"", "a new window of Terminal"} {
		got := ready(r, opened)
		if want := "\n  " + exe + ` tui -workspace '/home/me/my shop'\''s'` + "\n"; !strings.Contains(got, want) || strings.Count(got, "\n") > 6 ||
			!strings.Contains(got, "Leave this window open") || opened != "" && !strings.Contains(got, "in "+opened+",") {
			t.Errorf("said:%s\nwant the line%s", got, want)
		}
	}
	if got := ready(&launch.Running{}, ""); strings.Contains(got, "OpenCode") {
		t.Errorf("an editor's agent: %s", got)
	}
}

// reset says in one line what stays hidden of what the agent moved, and where
// the store can't be opened what that means, whether or not it asks.
func TestResetSaysWhatStays(t *testing.T) {
	const stays, lost = "and that stay hidden there: 2 (redactproxy reset -forget: no longer).\n", "the next sandbox will read it there"
	key := strings.Repeat("0a", 32)
	for _, c := range []struct {
		name, key string
		args      []string
		says      string
		kept      bool
	}{
		{"the store can be opened", key, []string{"-yes"}, stays, true},
		{"it is to be forgotten", key, []string{"-yes", "-forget"}, "", false},
		{"with another key", strings.Repeat("0b", 32), []string{"-yes"}, lost, false},
		{"with another key, asked", strings.Repeat("0b", 32), nil, lost, false},
		{"with another key, to be forgotten", strings.Repeat("0b", 32), []string{"-yes", "-forget"}, "", false},
	} {
		fakeTools(t, "exit 0", "")
		t.Setenv(launch.StoreKeyEnv, c.key)
		ws := launch.OnDisk(t.TempDir())
		t.Chdir(ws)
		state, err := launch.StateDir(ws)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		b, _ := hex.DecodeString(key)
		st, err := store.Open(filepath.Join(state, "store.bin"), b, "rp-abc123")
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{"one of them", "the other one", "a third one"} {
			mk, err := st.Register(v, marker.Password, store.Origin{Source: store.SourceFile, Ref: "compose.yml"})
			if err != nil {
				t.Fatal(err)
			}
			if v != "a third one" {
				st.SetMoved(marker.FindAll(mk)[0].ID)
			}
		}
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		types(t, "y\n")
		code, said := atTerminal(t, true, "linux", append([]string{"reset"}, c.args...)...)
		_, gone := os.Stat(state)
		if code != 0 || os.IsNotExist(gone) == c.kept {
			t.Errorf("%s: exit %d, %v\n%s", c.name, code, gone, said)
		}
		for _, line := range []string{stays, lost} {
			if strings.Contains(said, line) != (line == c.says) {
				t.Errorf("%s: it said\n%s", c.name, said)
			}
		}
		if at := strings.Index(said, "Remove it?"); (at >= 0) != (c.args == nil) || at >= 0 && strings.Index(said, lost) > at {
			t.Errorf("%s: it asked\n%s", c.name, said)
		}
	}
}
