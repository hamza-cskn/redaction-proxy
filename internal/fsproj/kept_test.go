package fsproj

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func (r *rig) inProj(f string) bool {
	_, err := os.Lstat(filepath.Join(r.proj, f))
	return err == nil
}

// What the sandbox installed for the project is there again at the next
// launch, wherever it is in it. All else of the projection is made anew.
func TestInstalledPackagesStay(t *testing.T) {
	for _, git := range []bool{false, true} {
		files := map[string]string{"package.json": "{}\n", "apps/web/package.json": "{}\n", "apps/old/package.json": "{}\n",
			"api/main.py": "print(1)\n", "lib/node_modules/patched.js": "module.exports = 2\n", "lib/index.js": "1\n", "tool/a.js": "1\n"}
		if git {
			files[".gitignore"] = ".venv\n"
		}
		r := newRig(t, git, files)
		stay := []string{"node_modules/a/index.js", "node_modules/.bin/a", ".pnpm-store/v10/x", "apps/web/node_modules/b/node_modules/c/index.js", "api/.venv/bin/python", "api/venv/pyvenv.cfg"}
		// Other caches and output; packages where the workspace has no
		// directory (any more), or a file, or files of its own among them.
		leave := []string{".next/cache/x", "__pycache__/a.pyc", "dist/node_modules/a.js", "apps/old/node_modules/a.js", "tool/node_modules/a.js"}
		if git {
			leave = append(leave, "lib/node_modules/other.js")
		}
		for _, f := range append(slices.Clone(leave), stay...) {
			p := filepath.Join(r.proj, f)
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte("made by the sandbox"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// Meanwhile the user takes one directory away, and makes another a file.
		os.RemoveAll(filepath.Join(r.real, "apps/old"))
		os.RemoveAll(filepath.Join(r.real, "tool"))
		r.writeReal("tool", "a file now\n")
		r.relaunch(nil)
		for _, f := range stay {
			if !r.inProj(f) || r.readProj(f) != "made by the sandbox" {
				t.Errorf("git=%v: %s is gone", git, f)
			}
			if _, err := os.Lstat(filepath.Join(r.real, f)); err == nil {
				t.Errorf("git=%v: %s got into the project", git, f)
			}
		}
		for _, f := range append(leave, "apps/old", "dist") {
			if r.inProj(f) {
				t.Errorf("git=%v: %s is still there", git, f)
			}
		}
		if got := r.readProj("tool"); got != "a file now\n" {
			t.Errorf("git=%v: tool is %q", git, got)
		}
		if git && r.readProj("lib/node_modules/patched.js") != "module.exports = 2\n" {
			t.Error("a file that git tracks is not projected")
		}
		r.sync()
	}
}

// They are the only way to keep something in the projection, and none to get
// more out of the project than it shows: no link is followed, and a
// directory whose name has to be hidden now takes them with it.
func TestInstalledPackagesOpenNoWay(t *testing.T) {
	word, token := "Zx"+testkit.Entropy(14, 21), testkit.GitHub(9200)
	outside := t.TempDir()
	r := newRig(t, false, map[string]string{"package.json": "{}\n", "db-" + word + "/main.js": "1\n", "db-" + word + "/more/deep/a.js": "1\n",
		"db-" + word + "/without/packages/a.js": "1\n", "src/a.js": "1\n"})
	if !r.inProj("db-" + word + "/main.js") {
		t.Fatal("the name is hidden already")
	}
	for _, d := range []string{"db-" + word + "/node_modules/a", "db-" + word + "/more/deep/.venv", "real/node_modules"} {
		if err := os.MkdirAll(filepath.Join(r.proj, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"node_modules": outside, ".venv": "src", "src/node_modules": "../real/node_modules"} {
		if err := os.Symlink(target, filepath.Join(r.proj, link)); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(outside, "theirs"), []byte("x"), 0o644)
	// The user's own packages are beside the sandbox's, with a secret.
	os.MkdirAll(filepath.Join(r.proj, "app/node_modules/a"), 0o755)
	r.writeReal("app/main.js", "1\n")
	r.writeReal("app/node_modules/own/.env", "GITHUB_TOKEN="+token+"\n")
	// The workspace has a file by the name now, and one that isn't shown.
	os.MkdirAll(filepath.Join(r.proj, "venv/lib"), 0o755)
	r.writeReal("venv", "7z\xbc\xaf\x27\x1c packed")
	r.relaunch(func(st *store.Store) {
		if _, err := st.Register(word, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "env"}); err != nil {
			t.Fatal(err)
		}
	})
	filepath.WalkDir(r.proj, func(p string, d os.DirEntry, err error) error {
		if strings.Contains(p, word) {
			t.Errorf("a name shows what is known now: %s", strings.ReplaceAll(p, word, "WORD"))
		}
		if b, _ := os.ReadFile(p); strings.Contains(string(b), token) {
			t.Errorf("%s shows a secret of the user's packages", p)
		}
		return err
	})
	if !r.inProj("app/node_modules/a") || r.inProj("app/node_modules/own") {
		t.Error("the sandbox's packages are gone, or the user's have come")
	}
	if r.p.Withheld["venv"] == "" {
		t.Error("the packed file is shown")
	}
	for _, f := range []string{"node_modules", ".venv", "src/node_modules", "real", "venv"} {
		if r.inProj(f) {
			t.Errorf("%s is still there", f)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "theirs")); err != nil {
		t.Errorf("a link was followed: %v", err)
	}
}

// Nothing in them is read, so what the sandbox copied there while nobody knew
// it for a secret stays as it is. All else that it made is gone by then.
func TestInstalledPackagesKeepWhatWasCopied(t *testing.T) {
	word := "Zx" + testkit.Entropy(14, 77)
	r := newRig(t, false, map[string]string{"package.json": "{}\n", "notes.txt": "the account of the shop: " + word + "\n"})
	copies := []string{"node_modules/a/notes.txt", ".cache/notes.txt"}
	for _, f := range copies {
		p := filepath.Join(r.proj, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(r.readProj("notes.txt")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(r.readProj(copies[0]), word) {
		t.Fatal("the word is hidden already")
	}
	r.relaunch(func(st *store.Store) {
		if _, err := st.Register(word, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "env"}); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(r.readProj("notes.txt"), word) || r.inProj(copies[1]) {
		t.Error("what the projection makes anew shows the word")
	}
	testkit.Check(t, testkit.Leak, !strings.Contains(r.readProj(copies[0]), word), "a copy among the installed packages shows a value that is known since")
}

// Go's module cache is read-only, directories and all. One in the workspace,
// or a directory that the agent closed, is no reason not to start.
func TestReadOnlyDirectoriesGo(t *testing.T) {
	r := newRig(t, false, map[string]string{"go.mod": "module a\n", "src/deep/a.go": "package deep\n"})
	made := []string{".cache/mod/x@v1.0.0/sub/x.go", "src/deep/new.go", "src/deep/out/a.o", "src/closed/b"}
	for _, f := range made {
		p := filepath.Join(r.proj, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(filepath.Join(r.proj, "src/closed"), 0)
	for _, d := range []string{".cache/mod/x@v1.0.0/sub", ".cache/mod/x@v1.0.0", ".cache/mod", ".cache", "src/deep/out", "src/deep", "src", "."} {
		if err := os.Chmod(filepath.Join(r.proj, d), 0o555); err != nil {
			t.Fatal(err)
		}
	}
	r.relaunch(nil)
	for _, f := range made {
		if r.inProj(f) {
			t.Errorf("%s is still there", f)
		}
	}
	r.sandboxWrite("src/deep/a.go", "package deep // changed\n")
	r.sync()
	if got := r.readReal("src/deep/a.go"); got != "package deep // changed\n" {
		t.Errorf("a change afterwards arrives as %q", got)
	}
}
