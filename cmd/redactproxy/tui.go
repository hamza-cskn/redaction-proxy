package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"redactproxy/internal/launch"
	"redactproxy/internal/window"
)

// tuiCmd opens OpenCode's TUI on the project's running sandbox, with its
// password in OpenCode's environment, never on screen. OpenCode comes from
// the sandbox's own image and runs in a container of its own; with -host it
// is the one installed on this computer.
func tuiCmd(args []string) error {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	arg := fs.String("workspace", ".", "the project whose sandbox the TUI opens")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	host := fs.Bool("host", false, "use the OpenCode installed on this computer, with your own settings and clipboard; it must be the sandbox's version")
	hold := fs.Bool("hold", false, "for a window that closes when this ends: wait for Enter after an error, and to open OpenCode again")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	ws, err := workspaceArg(*arg) // as the launcher told it to the proxy
	if err != nil {
		return err
	}
	if *state != "" {
		if *state, err = filepath.Abs(*state); err != nil {
			return err
		}
	}
	ui, err := launch.ReadUI(ws, *state)
	if err != nil {
		return err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", ui.Port)
	if !answers(addr) {
		return fmt.Errorf("no sandbox of %s is running; start it first, in another window, in that folder: redactproxy", ws)
	}
	// Ctrl-C is the TUI's to take. Not ignored: that would be handed down.
	signal.Notify(make(chan os.Signal, 1), os.Interrupt)
	for more := true; more; more = *hold && openAgain(addr) {
		if *host {
			err = hostTUI(ui, ws, addr)
		} else {
			err = boxedTUI(ui, ws)
		}
		if err != nil {
			fmt.Print(sane)
			if errors.Is(err, errTold) || !answers(addr) {
				fmt.Println("The sandbox was stopped, and OpenCode with it. To start it again, in the project's folder: redactproxy")
				return nil
			}
			return err
		}
	}
	if *hold {
		return nil
	}
	again := append([]string{self(), "tui"}, launch.Target(ws, ui.StateDir)...)
	if *host {
		again = append(again, "-host")
	}
	fmt.Printf("OpenCode is closed. The sandbox still runs: open it again with\n\n  %s\n\nor stop the sandbox with Ctrl-C in its own window.\n", window.ShellLine(again))
	return nil
}

func isHold(arg string) bool { return arg == "-hold" }

// openAgain waits in a window that would close with OpenCode. One Ctrl-C too
// many closes OpenCode, and with the window the way back would be gone. It
// returns true when the user pressed Enter, false when there is nothing to
// wait for any more: the sandbox was stopped.
func openAgain(addr string) bool {
	fmt.Print("OpenCode is closed. The sandbox still runs.\n\nPress Enter to open OpenCode again, or close this window. ")
	enter := make(chan bool, 1)
	go func() {
		_, err := bufio.NewReader(os.Stdin).ReadString('\n')
		enter <- err == nil
	}()
	for {
		select {
		case ok := <-enter:
			return ok
		case <-time.After(time.Second):
			if !answers(addr) {
				return false
			}
		}
	}
}

// errTold: the TUI ended because it was told to: its sandbox is stopped.
var errTold = errors.New("told to end")

// sane puts a terminal right that a TUI left without cleaning up: the main
// screen, a cursor, no mouse reports, no bracketed paste, plain letters.
const sane = "\x1b[?1049l\x1b[?25h\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[<u\x1b[0m"

func answers(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}

// boxedTUI runs the TUI in its container until it ends or this window is
// closed; neither leaves the container behind.
func boxedTUI(ui launch.UI, ws string) error {
	if !terminal(os.Stdin) || !terminal(os.Stdout) {
		return errors.New("OpenCode needs a terminal window: type this in one")
	}
	t, err := ui.Container(ws, os.Getuid(), os.Getgid(), os.Getenv)
	if err != nil {
		return err
	}
	closed, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	var said bytes.Buffer // docker's own words: the TUI's go to the terminal
	cmd := exec.Command("docker", t.Args...)
	cmd.Env = append(os.Environ(), t.Env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, &said
	if err := cmd.Start(); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case err = <-ended:
	case <-closed.Done():
		err = errors.New("this window was closed")
	}
	if err == nil {
		return nil
	}
	exec.Command("docker", "rm", "-f", t.Name).Run()
	cmd.Process.Kill() // no more than its window was: it ended with the container
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case 128 + int(syscall.SIGTERM):
			return errTold
		case 125: // docker's own failure
			if why := deps(launch.Exec, io.Discard).TUIFailed(said.String()); why != nil {
				return why
			}
		}
	}
	return fmt.Errorf("OpenCode ended with an error: %w %s", err, bytes.TrimSpace(said.Bytes()))
}

// hostTUI runs the computer's own OpenCode as the TUI. It must be the
// sandbox's version, and is never installed here.
func hostTUI(ui launch.UI, ws, addr string) error {
	if c := launch.OpenCodeCheck(context.Background(), launch.Exec, ui.Base); c.Problem != "" {
		return fmt.Errorf("%s; leave -host out, or install it with: %s", c.Problem, c.Fix)
	}
	cmd := exec.Command("opencode", "--server", "http://"+addr)
	cmd.Dir, cmd.Env = ws, append(os.Environ(), "OPENCODE_PASSWORD="+ui.Password)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("opencode: %w", err)
	}
	return nil
}
