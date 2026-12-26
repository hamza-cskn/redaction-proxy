//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// A database's data in the project belongs to its container's user: the command says
// what it left out, and goes on.
func TestDiscoverNamesWhatItCannotRead(t *testing.T) {
	if !testkit.InChild(t) {
		return
	}
	testkit.AsOrdinaryUser(t)
	ws := t.TempDir()
	write(t, ws, ".env", "DB_PASSWORD="+testkit.Entropy(20, 9926)+"\n")
	closed := filepath.Join(ws, "data", "postgres")
	if err := errors.Join(os.MkdirAll(closed, 0o755), os.Chmod(closed, 0)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })
	var out strings.Builder
	err := discoverCmd([]string{"-workspace", ws}, &out, nil)
	if got := out.String(); err != nil || !strings.HasSuffix(got, "1 values\nwarning: not searched: data/postgres (permission denied)\n") {
		t.Errorf("%v, %q", err, got)
	}
}
