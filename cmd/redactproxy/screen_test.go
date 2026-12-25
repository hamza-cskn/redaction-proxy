package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"redactproxy/internal/console"
	"redactproxy/internal/launch"
	"redactproxy/internal/store"
)

// Text breaks at words in a narrow window, and what is to be copied in no
// place at all.
func TestFold(t *testing.T) {
	question := console.Question(store.Approval{ID: "x", Host: "registry.npmjs.org", Position: "auth",
		Secret: "your secret STRIPE_API_KEY (in .env)", Known: "It looks like a Stripe key: those belong to api.stripe.com, not there."}, "Ctrl-b, then the arrow key down")
	for name, c := range map[string]struct {
		width      int
		text, want string
	}{
		"no terminal":      {0, question, question},
		"it fits":          {40, "one two\nthree " + strings.Repeat("x", 34), "one two\nthree " + strings.Repeat("x", 34)},
		"a letter more":    {40, "one two\nthree " + strings.Repeat("x", 35), "one two\nthree\n" + strings.Repeat("x", 35)},
		"a question":       {60, question, "QUESTION 0: may the agent send your secret STRIPE_API_KEY\n(in .env) to registry.npmjs.org?\nIt looks like a Stripe key: those belong to api.stripe.com,\nnot there.\n  deny 0     if you are not sure: it stays here, and you are\n             not asked again\n  approve 0  only if it belongs there: it may go now and at\n             later starts\nNothing was sent yet. Type one of the two here and press\nEnter. From OpenCode you get here with Ctrl-b, then the\narrow key down; the same keys lead back."},
		"a question's [ ]": {30, "Do you want to have it started now? [Y/n] ", "Do you want to have it started\nnow? [Y/n] "},
		"to be copied":     {30, "Type:\n\n  cd ~/webapp && redactproxy tui -state-dir /a/b/c\n\nand wait", "Type:\n\n  cd ~/webapp && redactproxy tui -state-dir /a/b/c\n\nand wait"},
		"a long word":      {20, "see " + strings.Repeat("y", 30) + " and then more", "see\n" + strings.Repeat("y", 30) + "\nand then more"},
		"one long word":    {20, strings.Repeat("y", 30), strings.Repeat("y", 30)},
		"a check": {50, "docker     Docker doesn't answer: permission denied\n           fix: sudo systemctl start docker, then wait until it says that it runs",
			"docker     Docker doesn't answer: permission\n           denied\n           fix: sudo systemctl start docker, then\n                wait until it says that it runs"},
		"a command in advice": {60, "  fix: do it once more; if it fails again: redactproxy launch -forget, which starts it over",
			"  fix: do it once more; if it fails again:\n       redactproxy launch -forget, which starts it over"},
		"letters of two bytes": {20, "ğüş ğüş ğüş ğüş ğüşi ğ", "ğüş ğüş ğüş ğüş ğüşi\nğ"},
		"a step": {40, "  12 of 14  the base system (debian:bookworm-slim): 14 s",
			"  12 of 14  the base system\n            (debian:bookworm-slim): 14 s"},
		"what was answered": {40, "Denied:\n  12: send your secret A (in .env) to registry.npmjs.org",
			"Denied:\n  12: send your secret A (in .env) to\n      registry.npmjs.org"},
		"a line that draws": {20, "\x1b[1mone two three four five six\x1b[0m", "\x1b[1mone two three four five six\x1b[0m"},
	} {
		got := fold(c.text, c.width)
		if got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, c.want)
		}
		if strings.Join(strings.Fields(got), " ") != strings.Join(strings.Fields(c.text), " ") {
			t.Errorf("%s: other words:\n%s", name, got)
		}
	}
	for width := 20; width < 130; width++ {
		for _, line := range strings.Split(fold(question, width), "\n") {
			if n := utf8.RuneCountInString(line); n > width || strings.HasSuffix(line, " ") {
				t.Fatalf("%d wide, a line of %d: %q", width, n, line)
			}
		}
	}
}

// The line for a second window is short where the name is enough: the shell
// finds this very program by it, and the folder says which project.
func TestByHand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("its shells take && differently")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home, bin, other := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Symlink(exe, filepath.Join(bin, "redactproxy")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "redactproxy"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shop := filepath.Join(home, "my shop's")
	for name, c := range map[string]struct {
		path, ws string
		more     []string
		want     string
	}{
		"installed":              {bin, filepath.Join(home, "webapp"), nil, "cd ~/webapp && redactproxy tui"},
		"a name with a space":    {bin, shop, nil, `cd ~/'my shop'\''s' && redactproxy tui`},
		"not below the home":     {bin, "/srv/web app", nil, "cd '/srv/web app' && redactproxy tui"},
		"beside the home":        {bin, home + "2", nil, "cd " + home + "2 && redactproxy tui"},
		"another state":          {bin, filepath.Join(home, "webapp"), []string{"-state-dir", "/s t"}, "cd ~/webapp && redactproxy tui -state-dir '/s t'"},
		"with one's own program": {bin, filepath.Join(home, "webapp"), []string{"-host"}, "cd ~/webapp && redactproxy tui -host"},
		"not installed":          {"/nonexistent", filepath.Join(home, "webapp"), nil, exe + " tui -workspace " + filepath.Join(home, "webapp")},
		"another program's name": {other, filepath.Join(home, "webapp"), nil, exe + " tui -workspace " + filepath.Join(home, "webapp")},
		"another one first":      {other + string(os.PathListSeparator) + bin, filepath.Join(home, "webapp"), nil, exe + " tui -workspace " + filepath.Join(home, "webapp")},
	} {
		t.Setenv("PATH", c.path)
		got := byHand(append([]string{"tui", "-workspace", c.ws}, c.more...))
		if got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, c.want)
		}
		if c.path == bin {
			said := ready(&launch.Running{TUI: append([]string{"tui", "-workspace", c.ws}, c.more...)}, "")
			if !strings.Contains(said, "\n  "+c.want+"\n") {
				t.Errorf("%s: %s", name, said)
			}
		}
	}
	// A shell goes where the line says.
	if err := os.Mkdir(shop, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	cd, _, _ := strings.Cut(byHand([]string{"tui", "-workspace", shop}), " && ")
	real, err := filepath.EvalSymlinks(shop)
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range []string{"/bin/sh", "/bin/bash", "/bin/zsh"} {
		if _, err := os.Stat(sh); err != nil {
			continue
		}
		out, err := exec.Command(sh, "-c", cd+` && printf %s "$PWD"`).Output()
		if err != nil || !slices.Contains([]string{shop, real}, string(out)) {
			t.Errorf("%s: %q, %v", sh, out, err)
		}
	}
}
