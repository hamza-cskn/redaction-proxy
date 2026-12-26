package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// atTerminal runs install.sh as "curl ... | sh" does in a terminal, where
// somebody types, and returns what is on the screen.
func (c *computer) atTerminal(from, typed string) string {
	c.t.Helper()
	user, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		c.t.Skip(err)
	}
	defer user.Close()
	n, err := unix.IoctlGetInt(int(user.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(user.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err != nil {
		c.t.Skip(err)
	}
	screen, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		c.t.Skip(err)
	}
	cmd := exec.Command("/bin/sh")
	cmd.Stdin = strings.NewReader(c.script)
	cmd.Stdout, cmd.Stderr = screen, screen
	cmd.Dir = c.home
	cmd.Env = append([]string{"HOME=" + c.home, "PATH=" + c.path, "TMPDIR=" + c.tmp, "SHELL=/bin/bash", "REDACTPROXY_FROM=" + from}, c.env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
	io.WriteString(user, typed)
	if err := cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	screen.Close()
	stuck := time.AfterFunc(time.Minute, func() { cmd.Process.Kill() })
	defer stuck.Stop()
	b, _ := io.ReadAll(user) // ends in an error once nobody has the terminal open
	if err := cmd.Wait(); err != nil {
		c.t.Errorf("%v:\n%s", err, b)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// The line for the PATH is offered, and written only for who says yes. What
// it says to paste then works.
func TestInstallAsksForThePath(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	const line = `export PATH="$HOME/.local/bin:$PATH"`
	const paste = `echo '` + line + `' >> ~/`
	for name, x := range map[string]struct {
		system, shell, rc, had, typed string
		added                         bool
		says                          string
	}{
		"yes":                        {"Linux", "/bin/bash", ".bashrc", "", "y\n", true, "For this one, paste:\n\n  " + line + "\n"},
		"a file without a last line": {"Linux", "/bin/bash", ".bashrc", "alias a=b", "yes\n", true, "It is in ~/.bashrc now"},
		"Enter":                      {"Linux", "/bin/bash", ".bashrc", "alias a=b\n", "\n", false, "~/.bashrc stays as it is"},
		"no":                         {"Linux", "/bin/bash", ".bashrc", "alias a=b\n", "n\n", false, paste + ".bashrc; " + line},
		"another word":               {"Linux", "/bin/bash", ".bashrc", "", "what?\n", false, paste},
		"Ctrl-D":                     {"Linux", "/bin/bash", ".bashrc", "", "\x04", false, paste},
		"zsh on a Mac":               {"Darwin", "/bin/zsh", ".zshrc", "", "y\n", true, "It is in ~/.zshrc now"},
		"bash on a Mac":              {"Darwin", "/bin/bash", ".bash_profile", "", "y\n", true, "It is in ~/.bash_profile now"},
		"a Mac's bash with .profile": {"Darwin", "/bin/bash", ".profile", "# mine\n", "y\n", true, "It is in ~/.profile now"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newComputer(t, dist)
			c.uname(x.system, "x86_64")
			c.env = []string{"SHELL=" + x.shell}
			rc := c.home + "/" + x.rc
			if x.had != "" {
				if err := os.WriteFile(rc, []byte(x.had), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out := c.atTerminal(dist, x.typed)
			if !strings.Contains(out, "Add it? [y/N] ") || !strings.Contains(out, x.says) || !strings.HasSuffix(out, "\n  redactproxy\n") {
				t.Errorf("it said:\n%s", out)
			}
			b, _ := os.ReadFile(rc)
			want := x.had
			if x.added {
				want += "\n" + line + "\n"
			}
			if string(b) != want {
				t.Errorf("%s holds %q, want %q", x.rc, b, want)
			}
			if !x.added {
				return
			}
			// It finds the program from now on, and a second run asks nothing.
			if bash, err := exec.LookPath("bash"); err == nil {
				cmd := exec.Command(bash, "-c", ". "+rc+"; redactproxy version")
				cmd.Env = []string{"HOME=" + c.home, "PATH=/usr/bin:/bin"}
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%v\n%s", err, b)
				}
			}
			if out := c.atTerminal(dist, "y\n"); strings.Contains(out, "[y/N]") || !strings.Contains(out, "A new terminal window finds redactproxy") {
				t.Errorf("again:\n%s", out)
			}
			if b, _ := os.ReadFile(rc); string(b) != want {
				t.Errorf("again: %q", b)
			}
		})
	}

	// Nothing is asked where the terminal looks into the folder already, or
	// where no line of ours belongs.
	c := newComputer(t, dist)
	c.path += ":" + c.home + "/.local/bin"
	if out := c.atTerminal(dist, "y\n"); strings.Contains(out, "[y/N]") {
		t.Error(out)
	}
	c = newComputer(t, dist)
	c.env = []string{"SHELL=/usr/bin/fish"}
	if out := c.atTerminal(dist, "y\n"); strings.Contains(out, "[y/N]") || !strings.Contains(out, "fish_add_path") {
		t.Error(out)
	}
}
