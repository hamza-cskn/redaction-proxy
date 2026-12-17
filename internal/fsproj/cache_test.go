package fsproj

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// restart opens the store again and starts a projector with the engine
// settings dc, as relaunch does.
func (r *rig) restart(dc detect.Config, before func(*store.Store)) {
	r.t.Helper()
	if err := r.st.Flush(); err != nil {
		r.t.Fatal(err)
	}
	var err error
	if r.st, err = store.Open(filepath.Join(r.cfg.State, "store.bin"), r.key, "rp-test"); err != nil {
		r.t.Fatal(err)
	}
	if before != nil {
		before(r.st)
	}
	r.eng = detect.New(r.st, dc)
	r.cfg.Store, r.cfg.Engine = r.st, r.eng
	if r.p, err = New(r.cfg); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(r.p.Close)
	if err := r.p.Initial(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

var cacheFiles = map[string]string{
	"a.txt":       "hello\n",
	"src/main.go": "package main\n",
	"config.yaml": "token: " + testkit.GitHub(7) + "\n",
	"bin.dat":     "\x00\x01\x02binary",
}

// A start with nothing changed redacts nothing again: every file keeps its
// projection, and the projection is the same.
func TestCacheReusesUnchanged(t *testing.T) {
	for _, git := range []bool{false, true} {
		r := newRig(t, git, cacheFiles)
		before := map[string]string{}
		for f := range cacheFiles {
			before[f] = r.readProj(f)
		}
		r.relaunch(nil)
		v := r.st.Version()
		r.relaunch(nil)
		if r.p.reused != len(cacheFiles) {
			t.Fatalf("git=%v: reused %d of %d", git, r.p.reused, len(cacheFiles))
		}
		if r.st.Version() != v {
			t.Errorf("git=%v: the store changed", git)
		}
		for f, want := range before {
			if got := r.readProj(f); got != want {
				t.Errorf("git=%v: %s: %q, was %q", git, f, got, want)
			}
		}
		testkit.AssertNoLeak(t, r.readProj("config.yaml"), "config.yaml", testkit.GitHub(7))
		if !strings.Contains(r.readProj("config.yaml"), r.marker(testkit.GitHub(7))) {
			t.Errorf("git=%v: a kept projection lost its marker", git)
		}
		// A kept file syncs as any: the sandbox's edit goes back.
		r.sandboxWrite("a.txt", "hello\nworld\n")
		if got := r.readReal("a.txt"); got != "hello\nworld\n" {
			t.Errorf("git=%v: write-back of a kept file: %q", git, got)
		}
	}
}

// A changed file is redacted again; the others are kept.
func TestCacheChangedFile(t *testing.T) {
	r := newRig(t, false, cacheFiles)
	r.relaunch(nil)
	tok := testkit.GitHub(8)
	r.writeReal("a.txt", "hello\ntoken: "+tok+"\n")
	r.relaunch(nil)
	// The new token grew the dictionary, so the kept files went again.
	if r.p.reused != 0 {
		t.Fatalf("reused %d after a new value", r.p.reused)
	}
	testkit.AssertNoLeak(t, r.readProj("a.txt"), "a.txt", tok)
	r.relaunch(nil)
	r.writeReal("a.txt", "hello again\n") // no new value
	r.relaunch(nil)
	if r.p.reused != len(cacheFiles)-1 {
		t.Fatalf("reused %d of %d", r.p.reused, len(cacheFiles)-1)
	}
	if got := r.readProj("a.txt"); got != "hello again\n" {
		t.Fatalf("a.txt: %q", got)
	}
	// The same content written again: a new mtime, the same hash.
	r.writeReal("src/main.go", "package main\n")
	r.relaunch(nil)
	if r.p.reused != len(cacheFiles) {
		t.Fatalf("a touched file: reused %d of %d", r.p.reused, len(cacheFiles))
	}
}

// A value a changed file teaches the store is redacted in an unchanged
// file that holds it, though that file was kept with it in clear.
func TestCacheNewValueElsewhere(t *testing.T) {
	pw := testkit.Entropy(24, 9)
	r := newRig(t, false, map[string]string{"a.txt": "the value is " + pw + "\n", "z/.env": "X=1\n"})
	r.relaunch(nil)
	r.relaunch(nil)
	if r.p.reused != 2 {
		t.Fatalf("reused %d", r.p.reused)
	}
	if !strings.Contains(r.readProj("a.txt"), pw) {
		t.Skip("the bare value is detected on its own: the test needs one that isn't")
	}
	r.writeReal("z/.env", "X=1\nDB_PASSWORD="+pw+"\n")
	r.relaunch(nil)
	testkit.AssertNoLeak(t, r.readProj("z/.env"), ".env", pw)
	testkit.AssertNoLeak(t, r.readProj("a.txt"), "a.txt", pw)
	if !strings.Contains(r.readProj("a.txt"), r.marker(pw)) {
		t.Fatalf("a.txt: %q", r.readProj("a.txt"))
	}
	// What was recorded holds. The file that taught the store the value
	// is not recorded: it was redacted before the value was known.
	r.relaunch(nil)
	if r.p.reused != 1 {
		t.Fatalf("reused %d", r.p.reused)
	}
	r.relaunch(nil)
	if r.p.reused != 2 || !strings.Contains(r.readProj("a.txt"), r.marker(pw)) {
		t.Fatalf("reused %d, a.txt %q", r.p.reused, r.readProj("a.txt"))
	}
}

// A declared value, a value the user exempted or another policy mode
// changes the dictionary or the settings: every file is projected again.
func TestCacheInvalidated(t *testing.T) {
	word := "Qz7wombat"
	files := map[string]string{"a.txt": "say " + word + "\n", "config.yaml": "token: " + testkit.GitHub(10) + "\n"}
	for _, c := range []struct {
		name   string
		dc     detect.Config
		before func(*store.Store)
	}{
		{"declared", detect.Config{}, func(st *store.Store) {
			st.Register(word, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"})
		}},
		{"exempt", detect.Config{}, func(st *store.Store) {
			e, _ := st.Find(testkit.GitHub(10))
			if err := st.Exempt(e.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"paranoid", detect.Config{Paranoid: true}, nil},
		{"domains", detect.Config{DeclaredDomains: []string{"example.internal"}}, nil},
	} {
		r := newRig(t, false, files)
		r.relaunch(nil)
		r.relaunch(nil)
		if r.p.reused != 2 {
			t.Fatalf("%s: reused %d before", c.name, r.p.reused)
		}
		r.restart(c.dc, c.before)
		if r.p.reused != 0 {
			t.Errorf("%s: reused %d", c.name, r.p.reused)
		}
		switch c.name {
		case "declared":
			testkit.AssertNoLeak(t, r.readProj("a.txt"), "a.txt", word)
		case "exempt":
			if !strings.Contains(r.readProj("config.yaml"), testkit.GitHub(10)) {
				t.Errorf("exempt: the value is still hidden: %q", r.readProj("config.yaml"))
			}
		}
	}
}

// A real file gone takes its projection with it; so does what the sandbox
// left in the projection that the workspace doesn't hold.
func TestCacheDeleted(t *testing.T) {
	r := newRig(t, false, cacheFiles)
	r.relaunch(nil)
	os.Remove(filepath.Join(r.real, "src/main.go"))
	os.WriteFile(filepath.Join(r.proj, "stray.txt"), []byte("x"), 0o644)
	os.MkdirAll(filepath.Join(r.proj, "node_modules/x"), 0o755)
	os.WriteFile(filepath.Join(r.proj, "node_modules/x/i.js"), []byte("x"), 0o644)
	r.relaunch(nil)
	for _, f := range []string{"src/main.go", "src", "stray.txt", "node_modules"} {
		if _, err := os.Lstat(filepath.Join(r.proj, f)); err == nil {
			t.Errorf("%s is still in the projection", f)
		}
	}
	if r.p.reused != len(cacheFiles)-1 {
		t.Fatalf("reused %d", r.p.reused)
	}
}

// A projected file the sandbox changed, and the proxy stopped before it
// took the change back: the change is kept and goes back at the first sync,
// unless the real file changed too, when the real one wins.
func TestCacheSandboxChange(t *testing.T) {
	r := newRig(t, false, cacheFiles)
	r.relaunch(nil)
	os.WriteFile(filepath.Join(r.proj, "a.txt"), []byte("hello\nfrom the sandbox\n"), 0o644)
	r.relaunch(nil)
	if got := r.readProj("a.txt"); got != "hello\nfrom the sandbox\n" {
		t.Fatalf("the sandbox's change is gone: %q", got)
	}
	if got := r.readReal("a.txt"); got != "hello\n" {
		t.Fatalf("real a.txt before the sync: %q", got)
	}
	r.sync()
	if got := r.readReal("a.txt"); got != "hello\nfrom the sandbox\n" {
		t.Fatalf("real a.txt after the sync: %q", got)
	}
	// Both sides changed: the real file is projected.
	r.relaunch(nil)
	os.WriteFile(filepath.Join(r.proj, "a.txt"), []byte("sandbox\n"), 0o644)
	r.writeReal("a.txt", "user\n")
	r.relaunch(nil)
	if got := r.readProj("a.txt"); got != "user\n" {
		t.Fatalf("a stale projection over a newer real file: %q", got)
	}
	r.sync()
	if got := r.readReal("a.txt"); got != "user\n" {
		t.Fatalf("real a.txt: %q", got)
	}
}

// A cache file that can't be read is no cache.
func TestCacheCorrupt(t *testing.T) {
	r := newRig(t, false, cacheFiles)
	r.relaunch(nil)
	cf := filepath.Join(r.cfg.State, cacheFile)
	for _, junk := range []string{"", "junk", strings.Repeat("x", 200)} {
		if err := os.WriteFile(cf, []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		r.relaunch(nil)
		if r.p.reused != 0 {
			t.Fatalf("reused %d with a corrupt cache", r.p.reused)
		}
		testkit.AssertNoLeak(t, r.readProj("config.yaml"), "config.yaml", testkit.GitHub(7))
	}
	r.relaunch(nil)
	if r.p.reused != len(cacheFiles) {
		t.Fatalf("reused %d after a rewrite", r.p.reused)
	}
	// It holds no name in clear.
	if b, _ := os.ReadFile(cf); strings.Contains(string(b), "config.yaml") {
		t.Fatal("the cache file is not sealed")
	}
}

// Kept files count as handled: the last report has every file done.
func TestCacheProgress(t *testing.T) {
	r := newRig(t, false, cacheFiles)
	r.relaunch(nil)
	r.writeReal("a.txt", "changed\n")
	var got []Progress
	r.cfg.Progress = func(p Progress) { got = append(got, p) }
	r.relaunch(nil)
	if r.p.reused != len(cacheFiles)-1 {
		t.Fatalf("reused %d", r.p.reused)
	}
	var want int64
	for f, c := range cacheFiles {
		if f == "a.txt" {
			c = "changed\n"
		}
		want += int64(len(c))
	}
	last := got[len(got)-1]
	if last.Done != last.Total || last.Total != len(cacheFiles) || last.Bytes != want {
		t.Fatalf("the last report: %+v, want %d of %d and %d bytes", last, len(cacheFiles), len(cacheFiles), want)
	}
}
