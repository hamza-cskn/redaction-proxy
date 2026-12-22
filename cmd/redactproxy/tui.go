package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"

	"redactproxy/internal/launch"
)

// tuiCmd starts the host's OpenCode as the TUI of the project's running
// sandbox, with its password in OpenCode's environment, never on screen.
// The host's OpenCode must be the sandbox's version; it is never installed
// here.
func tuiCmd(args []string) error {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ws := fs.String("workspace", ".", "the project whose sandbox the TUI opens")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	abs, err := filepath.Abs(*ws)
	if err != nil {
		return err
	}
	abs = launch.OnDisk(abs) // as the launcher told it to the proxy
	ui, err := launch.ReadUI(abs, *state)
	if err != nil {
		return err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", ui.Port)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err != nil {
		return fmt.Errorf("no sandbox of %s answers on port %d; start it in another terminal, in this folder: redactproxy launch", abs, ui.Port)
	} else {
		c.Close()
	}
	if c := launch.OpenCodeCheck(context.Background(), launch.Exec, ui.Base); c.Problem != "" {
		return fmt.Errorf("%s; install it with: %s", c.Problem, c.Fix)
	}
	cmd := exec.Command("opencode", "--server", "http://"+addr)
	cmd.Dir, cmd.Env = abs, append(os.Environ(), "OPENCODE_PASSWORD="+ui.Password)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // the TUI's to take
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("opencode: %w", err)
	}
	return nil
}
