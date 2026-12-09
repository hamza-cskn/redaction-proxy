package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"redactproxy/internal/acplink"
	"redactproxy/internal/launch"
)

// acpCmd is what an editor starts as its agent: it carries the editor's
// ACP, on standard input and output, to the agent in the project's running
// sandbox (internal/acplink). It never starts a sandbox: "launch" does, and
// stays as its console.
func acpCmd(args []string) error {
	fs := flag.NewFlagSet("acp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ws := fs.String("workspace", ".", "the project whose sandbox the agent runs in")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	abs, err := filepath.Abs(*ws)
	if err != nil {
		return err
	}
	link, err := launch.ReadLink(abs, *state)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // to connect
	defer cancel()
	err = acplink.Host(ctx, fmt.Sprintf("127.0.0.1:%d", link.Port), link.Password, link.Workspace, os.Stdin, os.Stdout)
	var refused *acplink.Refused
	var dial *net.OpError
	switch {
	case errors.As(err, &refused) && refused.Status == http.StatusUnauthorized:
		return fmt.Errorf("the proxy on port %d did not let this editor in: %s. Another project's sandbox may be the one running there; this project's is started with: %s",
			link.Port, refused.Reason, launch.StartForEditor)
	case errors.As(err, &refused):
		return fmt.Errorf("the proxy on port %d did not let this editor in: %s", link.Port, refused.Reason)
	case errors.As(err, &dial) && dial.Op == "dial":
		return fmt.Errorf("the sandbox of %s is not running (nothing listens on port %d). Start it in a terminal: %s", link.Workspace, link.Port, launch.StartForEditor)
	}
	return err
}

// acpBridgeCmd runs in the sandbox: it listens for the proxy, and starts
// the agent, the command after the flags, for each of its links. With
// -one it is the process of one link (acplink.ServeOne).
func acpBridgeCmd(args []string) error {
	fs := flag.NewFlagSet("acp-bridge", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", ":4096", "the address the proxy reaches the bridge at")
	one := fs.Bool("one", false, "serve one link, on standard input and output (the bridge starts this itself)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	agent := fs.Args()
	if len(agent) == 0 {
		return errors.New("usage: acp-bridge [-listen addr] -- agent [args]")
	}
	if *one {
		return acplink.ServeOne(agent)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return acplink.Bridge(*listen, os.Getenv(acplink.PasswordEnv), []string{self, "acp-bridge", "-one", "--"}, agent)
}
