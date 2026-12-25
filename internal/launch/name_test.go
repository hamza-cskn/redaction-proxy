package launch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/statedir"
	"redactproxy/internal/testkit"
)

// anyCase makes the test's disk find what lies below base by its name in any
// case, as those of macOS and Windows do.
func anyCase(t *testing.T, base string) {
	find := func(p string) string {
		rest, ok := strings.CutPrefix(p, base+"/")
		if !ok {
			return p
		}
		at := base
		for _, name := range strings.Split(rest, "/") {
			entries, _ := os.ReadDir(at)
			for _, e := range entries {
				if strings.EqualFold(e.Name(), name) {
					name = e.Name()
				}
			}
			at += "/" + name
		}
		return at
	}
	lstat, stat = func(p string) (os.FileInfo, error) { return os.Lstat(find(p)) }, func(p string) (os.FileInfo, error) { return os.Stat(find(p)) }
	t.Cleanup(func() { lstat, stat = os.Lstat, os.Stat })
}

// A folder has one project, whichever case its path is typed in where the
// disk doesn't tell them apart, and two folders have two where it does. A
// path as the disk spells it gives the name it always gave.
func TestOneFolderOneProject(t *testing.T) {
	base, home := folders(t)
	for _, d := range []string{"/Code/Shop", "/Code/Été"} {
		if err := os.MkdirAll(home+d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("Code", home+"/Link"); err != nil {
		t.Fatal(err)
	}
	shop := home + "/Code/Shop"
	typed := home + "/code/shop"
	if testkit.AnyCase(t, home) { // a Mac's
		if got := OnDisk(typed); got != shop || projectOf(typed) != projectOf(shop) {
			t.Errorf("this disk takes both for one: %s", got)
		}
	} else if got := projectOf(typed); got == projectOf(shop) || OnDisk(typed) != typed {
		t.Errorf("a disk that tells case apart: %s", got)
	}
	anyCase(t, base)
	for typed, want := range map[string]string{
		shop:                     shop,
		home + "/code/shop":      shop,
		base + "/HOME/CODE/SHOP": shop,
		home + "/link/shop":      home + "/Link/Shop", // links stay
		home + "/code/ÉTÉ":       home + "/Code/Été",
		home + "/code/no/such":   home + "/Code/no/such",
		"/":                      "/",
	} {
		if got := OnDisk(typed); got != want {
			t.Errorf("%s: %s, want %s", typed, got, want)
		}
		if got := projectOf(typed); got != projectName(want) {
			t.Errorf("%s: project %s, want %s", typed, got, projectName(want))
		}
	}
}

// A project that was started under another spelling of its path before, or
// by way of a link, keeps its name, and so its approvals and sessions; it is
// told by the folder, not by the folder's name.
func TestProjectKeepsItsName(t *testing.T) {
	base, home := folders(t)
	shop := home + "/Code/Shop"
	for _, d := range []string{shop, home + "/old/shop"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	anyCase(t, base)
	// As a launcher without OnDisk left it, and one of a namesake.
	was := projectName(home + "/code/shop")
	for name, ws := range map[string]string{was: home + "/code/shop", projectName(home + "/old/shop"): home + "/old/shop", "rp-shop-000000": home + "/gone/shop"} {
		p := project()
		p.Workspace = ws
		b, err := p.Compose()
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(home, statedir.Home, name, composeFile), string(b))
	}
	for _, typed := range []string{shop, home + "/code/shop"} {
		if got := projectOf(typed); got != was {
			t.Errorf("%s: project %s, want %s as before", typed, got, was)
		}
	}
	// A project of its own under the path as it is spelled goes first.
	write(t, filepath.Join(home, statedir.Home, projectName(shop), "launch.json"), "{}")
	if got := projectOf(home + "/code/shop"); got != projectName(shop) {
		t.Errorf("project %s, want %s", got, projectName(shop))
	}
}

// The TUI and the editor name the workspace to the proxy by its path: the
// launcher tells it the one spelling both get.
func TestLaunchSpellsTheWorkspace(t *testing.T) {
	base, home := folders(t)
	if err := os.MkdirAll(home+"/Code/Shop", 0o755); err != nil {
		t.Fatal(err)
	}
	anyCase(t, base)
	state := filepath.Join(t.TempDir(), "state")
	docker := &fakeDocker{}
	if _, err := Launch(context.Background(), Config{Workspace: home + "/code/shop", StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
		Deps{Run: docker.run, Log: &strings.Builder{}, Getenv: func(string) string { return "" }, Keys: &memKeys{}}); err != nil {
		t.Fatal(err)
	}
	if got := workspaceOf(state); got != home+"/Code/Shop" {
		t.Errorf("the proxy has %s", got)
	}
}
