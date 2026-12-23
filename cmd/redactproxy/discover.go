package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
)

// discoverCmd lists the secrets found where their place says what they
// are (internal/discover): source, key and length, never the value. With
// -out it writes them as a declared-secrets file (D-64) for the proxy's
// -declared-file, readable by the user only; it never overwrites one.
func discoverCmd(args []string, out io.Writer, run discover.Runner) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	workspace := fs.String("workspace", ".", "the workspace whose configuration files are read")
	kubeContext := fs.String("kube-context", "", "a kubectl context whose Secrets are read too")
	outFile := fs.String("out", "", "write the values as a declared-secrets file (JSON array) here")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	found, unread, err := discover.Search(*workspace)
	if err != nil {
		return err
	}
	if *kubeContext != "" {
		k, err := discover.Kube(context.Background(), run, *kubeContext)
		if err != nil {
			return err
		}
		found = append(found, k...)
	}
	values := make([]string, 0, len(found))
	for _, f := range found {
		fmt.Fprintf(out, "%s\t%s\t%d characters\n", f.Source, f.Key, utf8.RuneCountInString(f.Value))
		values = append(values, f.Value)
	}
	fmt.Fprintf(out, "%d values\n", len(found))
	for _, u := range unread {
		fmt.Fprintf(out, "warning: not searched: %s (%v)\n", u.Path, u.Err)
	}
	names, err := discover.Names(*workspace)
	if err != nil {
		return err
	}
	for _, n := range names {
		fmt.Fprintf(out, "warning: the agent sees this file name as it is, and the model can't name it back once redacted: %s\n", n)
	}
	if *outFile == "" || len(values) == 0 {
		return nil
	}
	values, _, err = detect.ValidateDeclared(values)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(values)
	f, err := os.OpenFile(*outFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("discover: %s exists; it is not overwritten", *outFile)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	fmt.Fprintf(out, "wrote %s: it holds the values in clear; keep it out of the workspace\n", *outFile)
	return f.Close()
}

// kubectl runs a command for discover, its standard output only.
func kubectl(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}
