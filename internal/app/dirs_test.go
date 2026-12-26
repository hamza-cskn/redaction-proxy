package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/fsproj"
	"redactproxy/internal/testkit"
)

// A directory beside the workspace (launch -mount) is projected by the
// running proxy as the workspace is: its secret is a marker in the
// sandbox's view, an edit there reaches the real file with the value kept,
// and a delete lands in the state directory's trash under its name.
func TestDirsAreProjected(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	ws := fsproj.Config{Real: filepath.Join(dir, "ws"), Proj: filepath.Join(dir, "ws-proj"), State: state, Every: 20 * time.Millisecond}
	lib := fsproj.Config{Real: filepath.Join(dir, "lib"), Proj: filepath.Join(dir, "lib-proj"), State: state, Name: "/mnt/lib", Every: 20 * time.Millisecond}
	for _, d := range []string{ws.Real, ws.Proj, lib.Real, lib.Proj, state} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	token := testkit.GitHub(7411)
	orig := "MODE=a\nGITHUB_TOKEN=" + token + "\n"
	os.WriteFile(filepath.Join(ws.Real, "main.txt"), []byte("main\n"), 0o644)
	os.WriteFile(filepath.Join(lib.Real, "lib.env"), []byte(orig), 0o644)
	os.WriteFile(filepath.Join(lib.Real, "old.txt"), []byte("old\n"), 0o644)
	r := startAppWith(t, func(c *Config, _ *Listeners) { c.Files, c.Dirs = &ws, []fsproj.Config{lib} })
	// The vendor face answers once everything is projected.
	if code := r.ask(t, "no-key", "hello"); code == 0 {
		t.Fatal("the proxy didn't start")
	}
	seen, err := os.ReadFile(filepath.Join(lib.Proj, "lib.env"))
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, string(seen), "the directory's projection", token)
	if !strings.Contains(string(seen), "GITHUB_TOKEN=__redacted_") {
		t.Fatalf("no marker: %q", seen)
	}
	if _, err := os.Stat(filepath.Join(ws.Proj, "lib.env")); err == nil {
		t.Fatal("the directory's file is in the workspace's projection")
	}
	os.WriteFile(filepath.Join(lib.Proj, "lib.env"), []byte(strings.Replace(string(seen), "MODE=a", "MODE=b", 1)), 0o644)
	os.Remove(filepath.Join(lib.Proj, "old.txt"))
	want := strings.Replace(orig, "MODE=a", "MODE=b", 1)
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, _ := os.ReadFile(filepath.Join(lib.Real, "lib.env"))
		trash, _ := filepath.Glob(filepath.Join(state, "trash", "*", "mnt", "lib", "old.txt"))
		if string(b) == want && len(trash) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not written back: %q, trash %v", b, trash)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// What is learned after a tree is projected, from a directory's file or as
// the key given for a vendor, is hidden in it before the sandbox starts, and
// not with the first pass.
func TestNothingInClearWhenTheSandboxStarts(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	ws := fsproj.Config{Real: filepath.Join(dir, "ws"), Proj: filepath.Join(dir, "ws-proj"), State: state, Every: time.Hour}
	lib := fsproj.Config{Real: filepath.Join(dir, "lib"), Proj: filepath.Join(dir, "lib-proj"), State: state, Name: "/mnt/lib", Every: time.Hour}
	for _, d := range []string{ws.Real, ws.Proj, lib.Real, lib.Proj, state} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pw, key := testkit.Entropy(20, 71), testkit.Entropy(20, 72)
	notes := "the account of the shop: " + pw + "\nand of the model: " + key + "\n"
	os.WriteFile(filepath.Join(ws.Real, "notes.txt"), []byte(notes), 0o644)
	os.WriteFile(filepath.Join(lib.Real, "notes.txt"), []byte(notes), 0o644)
	os.WriteFile(filepath.Join(lib.Real, "z.env"), []byte("SHOP_PASSWORD="+pw+"\n"), 0o644)
	r := startAppWith(t, func(c *Config, _ *Listeners) {
		c.Files, c.Dirs, c.VendorKeys = &ws, []fsproj.Config{lib}, map[string]string{"anthropic": key}
	})
	if code := r.ask(t, "no-key", "hello"); code == 0 {
		t.Fatal("the proxy didn't start")
	}
	for _, root := range []string{ws.Proj, lib.Proj} {
		seen, err := os.ReadFile(filepath.Join(root, "notes.txt"))
		if err != nil {
			t.Fatal(err)
		}
		testkit.AssertNoLeak(t, string(seen), root, pw, key)
	}
}
