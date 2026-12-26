package fsproj

import (
	"context"
	"strings"
	"testing"
)

// Whose a folder is that the sandbox makes something in, by what the user would get of
// it. deps, target and node_modules are those of hexpm/hexpm, rust-lang/crates.io and
// faker-js/faker.
func TestStays(t *testing.T) {
	r := newRig(t, true, map[string]string{".gitignore": "/deps\n/target/\n*.log\nout/*\n!out/keep\n", "src/a.txt": "a\n", "sub/.gitignore": "tmp\n"})
	for dir, want := range map[string]bool{
		"deps": true, "deps/finch": true, "target": true, "target/debug/x": true, "sub/tmp/x": true, "out/x": true, "a.log": true,
		"node_modules/x": true, "sub/.venv/src": true, ".git": true, "src/.git/x": true,
		"src": false, "src/new": false, "tmp": false, "sub/deps": false, "out/keep": false, "targets": false,
	} {
		if got, err := r.p.Stays(context.Background(), dir); got != want || err != nil {
			t.Errorf("%s: %v, %v; want %v", dir, got, err, want)
		}
	}
	// It is there on the user's disk as well, and is ignored all the same.
	r.writeReal("deps/finch/mix.exs", "x\n")
	if got, err := r.p.Stays(context.Background(), "deps/finch"); !got || err != nil {
		t.Errorf("one that the user has too: %v, %v", got, err)
	}
	// In a folder that is no repository nothing is ignored.
	r = newRig(t, false, map[string]string{".gitignore": "/deps\n"})
	for dir, want := range map[string]bool{"deps": false, "node_modules/x": true} {
		if got, err := r.p.Stays(context.Background(), dir); got != want || err != nil {
			t.Errorf("without git, %s: %v, %v; want %v", dir, got, err, want)
		}
	}
}

// The folder is told by the name that the sandbox has for it.
func TestStaysByTheSandboxsName(t *testing.T) {
	addr := strings.Join([]string{"84", "16", "47", "33"}, ".")
	r := newRig(t, true, map[string]string{".gitignore": "/data/" + addr + "/cache\n", "data/" + addr + "/a.txt": "a\n", ".env": "DB_HOST=" + addr + "\n"})
	shown := "none"
	for f := range r.tree(r.proj) {
		if dir, ok := strings.CutSuffix(f, "/a.txt"); ok {
			shown = dir
		}
	}
	if !strings.HasPrefix(shown, "data/") || strings.Contains(shown, addr) {
		t.Fatalf("the folder's name in the sandbox: %q", shown)
	}
	for dir, want := range map[string]bool{shown + "/cache/x": true, shown + "/other": false} {
		if got, err := r.p.Stays(context.Background(), dir); got != want || err != nil {
			t.Errorf("%s: %v, %v; want %v", dir, got, err, want)
		}
	}
}
