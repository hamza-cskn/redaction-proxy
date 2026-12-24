package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"redactproxy/internal/launch"
)

// doctorCmd checks what a launch of the project needs, as launch does
// before it starts, and tries what only trying tells. It says for each
// problem what fixes it, leaves nothing changed and asks nothing.
func doctorCmd(args []string, out io.Writer, run launch.Runner) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ws := fs.String("workspace", ".", "the project whose launch is checked")
	computer := fs.Bool("computer", false, "check this computer alone, not a project: what the installer ends with")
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
	d := deps(run, out)
	if *computer || terminal(os.Stdin) { // a launch would ask; this doesn't
		d.Secret = func(context.Context, string) (string, error) { return "", nil }
	}
	var cs []launch.Check
	if *computer {
		cs = launch.Preflight(context.Background(), launch.Config{}, d, false)
	} else {
		cs = append([]launch.Check{launch.FolderCheck(cfg, home)}, launch.Preflight(context.Background(), cfg, d, true)...)
	}
	if problems, _ := printChecks(out, cs, true); problems > 0 {
		if problems == 1 {
			return errors.New("one thing to fix")
		}
		return fmt.Errorf("%d things to fix", problems)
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
				fmt.Fprintf(w, "%-10s %s\n", c.Name, cmp.Or(c.Note, "ok"))
			}
			continue
		}
		fmt.Fprintf(w, "%-10s %s\n%-10s fix: %s\n", c.Name, c.Problem, "", strings.ReplaceAll(c.Fix, "\n", "\n           "))
		problems++
		if !c.Warning {
			fatal++
		}
	}
	return problems, fatal
}
