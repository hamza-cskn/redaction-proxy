package fsproj

import (
	"os"
	"path/filepath"
	"testing"
)

// The launcher waits for the first projection as long as this file changes.
func TestProgressFile(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "a\n", "b/c.txt": "c\n", "d.zip": "PK\x03\x04rest"})
	said := func() string {
		b, err := os.ReadFile(filepath.Join(r.cfg.State, ProgressFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := said(); got != "checking the workspace again: 2 of 2 files\n" {
		t.Errorf("after the projection: %q", got)
	}
	r.p.step("projecting %s", 0, 3)
	if got := said(); got != "checking the workspace again: 2 of 2 files\n" {
		t.Errorf("written for every file, not once a second: %q", got)
	}
	r.p.step("projecting %s", 3, 3)
	if got := said(); got != "projecting the workspace: 3 of 3 files\n" {
		t.Errorf("the end isn't written: %q", got)
	}
}
