package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"redactproxy/internal/launch"
)

// doctorCmd checks what a launch of the project needs, as launch does
// before it starts, and says for each problem what fixes it. It changes
// nothing and asks nothing.
func doctorCmd(args []string, out io.Writer, run launch.Runner) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ws := fs.String("workspace", ".", "the project whose launch is checked")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	for _, p := range []*string{ws, state} {
		if *p != "" {
			abs, err := filepath.Abs(*p)
			if err != nil {
				return err
			}
			*p = abs
		}
	}
	cfg := launch.Config{Workspace: *ws, StateDir: *state}
	home, _ := os.UserHomeDir()
	cs := append([]launch.Check{launch.FolderCheck(cfg, home)},
		launch.Preflight(context.Background(), cfg, launch.Deps{Run: run, Getenv: os.Getenv})...)
	if problems, _ := printChecks(out, cs, true); problems > 0 {
		return fmt.Errorf("%d problem(s) to fix", problems)
	}
	return nil
}

// printChecks prints the checks with a problem, each with its fix, and with
// all the others too. It returns how many have a problem, and how many of
// those stop a launch.
func printChecks(w io.Writer, cs []launch.Check, all bool) (problems, fatal int) {
	for _, c := range cs {
		if c.Problem == "" {
			if all {
				fmt.Fprintf(w, "%-10s ok\n", c.Name)
			}
			continue
		}
		fmt.Fprintf(w, "%-10s %s\n%-10s fix: %s\n", c.Name, c.Problem, "", c.Fix)
		problems++
		if !c.Warning {
			fatal++
		}
	}
	return problems, fatal
}
