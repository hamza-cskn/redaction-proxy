package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"redactproxy/internal/launch"
)

// workspaceArg is the project a command is about, as -workspace names it.
func workspaceArg(p string) (string, error) {
	abs, err := filepath.Abs(p)
	return launch.OnDisk(abs), err
}

// stopCmd takes down a project's sandbox from outside its console, for when
// that window is gone. The agent's sessions stay for the next start.
func stopCmd(args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	arg := fs.String("workspace", ".", "the project whose sandbox is stopped")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	ws, err := workspaceArg(*arg)
	if err != nil {
		return err
	}
	was, err := launch.Stop(context.Background(), ws, launch.Deps{Run: launch.Exec})
	if err != nil {
		return err
	}
	if !was {
		fmt.Fprintf(screen{os.Stdout}, "No sandbox of %s is running. For another project: cd into its folder first.\n", ws)
		return nil
	}
	fmt.Fprintf(screen{os.Stdout}, "Stopped the sandbox of %s. Its sessions are there again at the next start.\n", ws)
	if state, err := launch.StateDir(ws); err == nil {
		if left := launch.Left(state); left.Any() {
			fmt.Fprintln(screen{os.Stdout}, left.Stopped())
		}
	}
	return nil
}

// resetCmd removes a sandbox's containers, volumes and state: to start it
// over, or for a store key that is lost or changed. It asks where somebody
// can answer.
func resetCmd(args []string) error {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	arg := fs.String("workspace", ".", "the project whose sandbox is removed")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	yes := fs.Bool("yes", false, "remove it without asking")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	ws, err := workspaceArg(*arg)
	if err != nil {
		return err
	}
	k, err := launch.WhatIsKept(ws, *state)
	if err != nil {
		return err
	}
	if !*yes && terminal(os.Stdin) {
		fmt.Fprintf(screen{os.Stdout}, "This removes the sandbox of %s: the agent's sessions, your approvals and settings, and the stand-ins for its secrets (%s).\n", ws, k.StateDir)
		if k.Files > 0 {
			fmt.Fprintf(screen{os.Stdout}, "In there are also %d of your files that the agent deleted or that both sides had changed (trash, conflicts). They go too.\n", k.Files)
		}
		if left := launch.Left(k.StateDir); left.Any() {
			fmt.Fprintln(screen{os.Stdout}, left.Removed())
		}
		fmt.Fprintln(screen{os.Stdout}, "The project itself stays as it is.")
		if !typedIn(os.Stdin).yes(context.Background(), screen{os.Stdout}, "Remove it?") {
			return errors.New("nothing was removed")
		}
	}
	if err := launch.Reset(context.Background(), ws, *state, launch.Deps{Run: launch.Exec, Log: screen{os.Stdout}, Getenv: os.Getenv}); err != nil {
		return err
	}
	fmt.Fprintf(screen{os.Stdout}, "Removed the sandbox of %s, with its sessions and settings.\n", ws)
	return nil
}
