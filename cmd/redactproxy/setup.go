package main

import (
	"context"
	"os"
	"os/signal"

	"redactproxy/internal/launch"
)

// setupCmd shows what a start's question opened for this project, and asks it
// again: about what was left closed too. -show asks nothing.
func setupCmd(args []string) error {
	fs := newFlags("setup")
	arg := fs.String("workspace", ".", "the project")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	show := fs.Bool("show", false, "say what is open and what is closed, and ask nothing")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := absolute(state); err != nil {
		return err
	}
	ws, err := workspaceArg(*arg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	out := screen{os.Stdout}
	d := deps(launch.Exec, out)
	if terminal(os.Stdin) {
		typed := typedIn(os.Stdin)
		d.Line = func(ctx context.Context, q string) string { return typed.line(ctx, out, q) }
	}
	return launch.Setup(ctx, ws, *state, *show, d)
}
