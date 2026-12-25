package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"redactproxy/internal/launch"
)

// workspaceArg is the project a command is about, as -workspace names it.
func workspaceArg(p string) (string, error) {
	abs, err := filepath.Abs(p)
	return launch.OnDisk(abs), err
}

// absolute makes the paths absolute that a command line named; an empty one
// stays: it wasn't named.
func absolute(paths ...*string) error {
	for _, p := range paths {
		if *p == "" {
			continue
		}
		abs, err := filepath.Abs(*p)
		if err != nil {
			return err
		}
		*p = abs
	}
	return nil
}

// stopCmd takes down a project's sandbox from outside its console, for when
// that window is gone. The agent's sessions stay for the next start.
func stopCmd(args []string) error {
	fs := newFlags("stop")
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
// can answer. What nobody else would know of the project's files stays, and it
// says so, or that it is lost.
func resetCmd(args []string) error {
	fs := newFlags("reset")
	arg := fs.String("workspace", ".", "the project whose sandbox is removed")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	yes := fs.Bool("yes", false, "remove it without asking")
	forget := fs.Bool("forget", false, "forget the values too that the agent put where no rule finds them")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	ws, err := workspaceArg(*arg)
	if err != nil {
		return err
	}
	d := deps(launch.Exec, os.Stdout)
	k, err := launch.WhatIsKept(ws, *state, d)
	if err != nil {
		return err
	}
	if k.Shut != nil && !*forget {
		fmt.Fprintf(screen{os.Stdout}, "The store can't be opened: %v\nWhere the agent put a secret of yours in a place that no rule finds, only the store knows it, and the next sandbox will read it there. "+
			"Look at what the agent changed (git diff), and declare such a value (launch -declared-file).\n", k.Shut)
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
	stay, err := launch.Reset(context.Background(), ws, *state, *forget, d)
	if err != nil {
		return err
	}
	fmt.Fprintf(screen{os.Stdout}, "Removed the sandbox of %s, with its sessions and settings.\n", ws)
	if stay > 0 {
		fmt.Fprintf(screen{os.Stdout}, "Values that the agent put where no rule finds them, and that stay hidden there: %d (redactproxy reset -forget: no longer).\n", stay)
	}
	return nil
}
