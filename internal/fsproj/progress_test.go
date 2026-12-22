package fsproj

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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

// Each pass over the files says how far it is, file by file, and none is
// silent for long: a pipe in the file's place gets all of it.
func TestEveryPassSaysHowFarItIs(t *testing.T) {
	defer func(d time.Duration) { sayEvery = d }(sayEvery)
	sayEvery = 0
	r := newRig(t, false, map[string]string{"a.go": "package a\n", "b.txt": "b\n"})
	file := filepath.Join(r.cfg.State, ProgressFile)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Skip(err)
	}
	pipe, err := os.OpenFile(file, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	r.relaunch(nil)
	if _, err := pipe.WriteString("the end"); err != nil {
		t.Fatal(err)
	}
	var said string
	for b := make([]byte, 4096); !strings.HasSuffix(said, "the end"); {
		n, err := pipe.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		said += string(b[:n])
	}
	want := ""
	for _, pass := range []string{
		"projecting the workspace: 0 1 2",
		"reading the names in the workspace: 0 1", // learnNames
		"checking the workspace again: 0 1 2",
		"checking the workspace again: 0 1 2", // CatchUp
	} {
		what, steps, _ := strings.Cut(pass, ": ")
		for _, n := range strings.Fields(steps) {
			want += what + ": " + n + " of 2 files\n"
		}
	}
	if said != want+"the end" {
		t.Errorf("said:\n%s\nwant:\n%s", said, want)
	}
}
