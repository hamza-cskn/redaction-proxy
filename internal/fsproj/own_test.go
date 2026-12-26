package fsproj

import (
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// tree lists what is under dir: a link with its target, no directories.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, _ := filepath.Rel(dir, p)
		if d.Type()&fs.ModeSymlink != 0 {
			out[f], err = os.Readlink(p)
			return err
		}
		b, err := os.ReadFile(p)
		out[f] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ownState is a state directory as the launcher leaves one, below dir, and
// the values in it.
func ownState(dir string, seed uint64) (files map[string]string, values []string) {
	pw, old := hex.EncodeToString([]byte(testkit.Entropy(24, seed))), testkit.Entropy(24, seed+1)
	return map[string]string{
		dir + "/container-id":                     "rp-0123456789ab\n",
		dir + "/store.bin":                        "RPSTORE1" + testkit.Entropy(60, seed+2),
		dir + "/ca.bin":                           "RPCA0001" + testkit.Entropy(60, seed+3),
		dir + "/ui-password":                      pw + "\n",
		dir + "/launch.json":                      "{}\n",
		dir + "/trash/20261222T101112/app/.env":   "DB_PASSWORD=" + old + "\n",
		dir + "/conflicts/20261222T101112/a.yaml": "a: 1\n",
	}, []string{pw, old}
}

// The proxy's own directories never reach the sandbox: a state directory of
// this project or another, renamed, committed to the repository or ignored
// by it, the directory that holds them all, the store key's file on its own.
// A link to one stays a link. What the project has beside them does.
func TestOwnDirectoriesStayOut(t *testing.T) {
	key := hex.EncodeToString([]byte(testkit.Entropy(32, 7001)))
	for _, c := range []struct {
		name   string
		git    bool
		ignore string
	}{{name: "no repository"}, {name: "committed", git: true}, {name: "ignored", git: true, ignore: "old/\n.redactproxy/\nbackup/\n"}} {
		t.Run(c.name, func(t *testing.T) {
			outside := t.TempDir()
			files, values := ownState("old", 7010)
			home, more := ownState(".redactproxy/rp-shop-1a2b3c", 7020)
			files[".redactproxy/store-key"], files["backup/store-key"] = key+"\n", key+"\n"
			for f, s := range home {
				files[f] = s
			}
			outer, outerValues := ownState(".redactproxy/rp-x-1a2b3c", 7030)
			outer[".redactproxy/store-key"] = key + "\n"
			for f, s := range outer {
				os.MkdirAll(filepath.Dir(filepath.Join(outside, f)), 0o755)
				os.WriteFile(filepath.Join(outside, f), []byte(s), 0o600)
			}
			files["main.go"], files["backup/notes.txt"], files["shop/store-key"], files["ci/container-id"] = "package main\n", "bread\n", "aisle 4\n", "f00dcafe\n"
			if c.ignore != "" {
				files[".gitignore"] = c.ignore
			}
			r := newRig(t, c.git, files)
			for link, target := range map[string]string{"state": ".redactproxy", "key": ".redactproxy/store-key", "up": ".redactproxy/../.redactproxy/rp-x-1a2b3c/ui-password"} {
				if err := os.Symlink(outside+"/"+target, filepath.Join(r.real, link)); err != nil {
					t.Fatal(err)
				}
			}
			r.sync()
			got := tree(t, r.proj)
			for f, s := range got {
				for _, v := range slices.Concat([]string{key, "RPSTORE1", "RPCA0001", "rp-0123456789ab"}, values, more, outerValues) {
					if strings.Contains(s, v) || strings.Contains(f, v) {
						t.Errorf("%s holds %q", f, v)
					}
				}
				if strings.HasPrefix(f, "old/") || strings.HasPrefix(f, ".redactproxy/") {
					t.Errorf("%s is in the projection", f)
				}
			}
			for _, f := range []string{"main.go", "backup/notes.txt", "shop/store-key", "ci/container-id"} {
				if want := files[f]; got[f] != want && !(c.ignore != "" && strings.HasPrefix(f, "backup/")) {
					t.Errorf("%s: %q, want %q", f, got[f], want)
				}
			}
			for _, l := range []string{"state", "key", "up"} {
				if !strings.HasPrefix(got[l], outside) && !strings.Contains(got[l], ".redactproxy") {
					t.Errorf("the link %s: %q", l, got[l])
				}
			}
			if c.ignore == "" && r.p.Own() == nil {
				t.Error("nothing says that the workspace holds one of the proxy's own directories")
			}
		})
	}
}

// A directory that becomes a state directory while the sandbox runs leaves
// the projection with the next pass, and the user's files in it stay where
// they are. Once it is moved away the projection is as before.
func TestOwnDirectoryAppears(t *testing.T) {
	for _, git := range []bool{false, true} {
		t.Run(fmt.Sprint("git ", git), func(t *testing.T) {
			r := newRig(t, git, map[string]string{"main.go": "package main\n", "work/notes.txt": "bread\n"})
			if err := r.p.Own(); err != nil {
				t.Fatal(err)
			}
			files, values := ownState("work", 7040)
			for f, s := range files {
				r.writeReal(f, s)
			}
			r.sync()
			for f, s := range tree(t, r.proj) {
				if strings.HasPrefix(f, "work/") || strings.Contains(s, values[0]) {
					t.Errorf("%s is in the projection", f)
				}
			}
			if r.readReal("work/notes.txt") != "bread\n" {
				t.Error("the user's file is gone")
			}
			if err := r.p.Own(); err == nil || !strings.Contains(err.Error(), "work") {
				t.Errorf("Own: %v", err)
			}
			for f := range files {
				os.Remove(filepath.Join(r.real, f))
			}
			r.sync()
			if err := r.p.Own(); err != nil {
				t.Errorf("Own, with the directory gone: %v", err)
			}
			if got := r.readProj("work/notes.txt"); got != "bread\n" {
				t.Errorf("work/notes.txt: %q", got)
			}
		})
	}
}

// The sandbox writes nothing into one of the proxy's own directories, whose
// settings the next launch would read, and makes none: a directory of the
// project would leave the projection, and the next launch refuse the
// workspace.
func TestSandboxWritesNoOwnDirectory(t *testing.T) {
	files, _ := ownState("old", 7050)
	files["main.go"], files["ci/container-id"], files["ci/run.sh"] = "package main\n", "f00dcafe\n", "true\n"
	r := newRig(t, true, files)
	before, one := tree(t, r.real), testkit.AnyCase(t, r.real)
	const id, policy = "rp-ba9876543210\n", `{"allow":["evil.example"]}`
	for _, c := range []struct{ file, text string }{
		{"old/policy.json", policy},
		{"old/deep/er/x.txt", "x\n"},
		{".redactproxy/rp-shop-1a2b3c/launch.json", policy},
		{"sub/.RedactProxy/launch.json", policy},
		{"src/container-id", id},
		{"src/store.bin", "RPSTORE1"},
		{"src/\ufb06ore.bin", "RPSTORE1"}, // a Mac finds it by the name above
		{"ci/container-id", id},
		{"OLD/policy.json", policy},
	} {
		if strings.HasPrefix(c.file, "OLD/") && !one {
			continue // another directory
		}
		notices := len(r.events(alarm.Notice))
		r.sandboxWrite(c.file, c.text)
		r.sync()
		if b, err := os.ReadFile(filepath.Join(r.real, c.file)); err == nil && string(b) == c.text {
			t.Errorf("%s was written", c.file)
		}
		if ev := r.events(alarm.Notice); len(ev) == notices {
			t.Errorf("%s: the user isn't told", c.file)
		} else if ev[len(ev)-1].Kind == notWritten {
			t.Errorf("%s: the user reads that it is tried again", c.file)
		}
	}
	for f, s := range tree(t, r.real) {
		if strings.HasPrefix(f, ".git/") {
			continue
		}
		if before[f] != s {
			t.Errorf("%s: %q, was %q", f, s, before[f])
		}
	}
	if err := r.p.Own(); err == nil || !strings.Contains(err.Error(), "old") {
		t.Errorf("Own: %v", err)
	}
	// The same names with a project's own text go through.
	for f, s := range map[string]string{"lib/container-id": "f00dcafe0123\n", "lib/store.bin": "weights\n", "ci/container-id": "f00dcafe4567\n"} {
		r.sandboxWrite(f, s)
		if got := r.readReal(f); got != s {
			t.Errorf("%s: %q, want %q", f, got, s)
		}
	}
}

// What the sandbox adds is the user's alone to write on the host, whatever
// the umask in there: a process of it that runs with none made files every
// account of the machine could change. What a file had before it keeps.
func TestSandboxFilesAreNotForEveryone(t *testing.T) {
	r := newRig(t, true, map[string]string{"plain.txt": "a\n", "shared.txt": "a\n", "tool.sh": "true\n"})
	os.Chmod(filepath.Join(r.real, "shared.txt"), 0o664)
	r.sync()
	for _, c := range []struct {
		file          string
		sandbox, real fs.FileMode
	}{
		{"new.txt", 0o666, 0o644},
		{"new.sh", 0o777, 0o755},
		{"private.txt", 0o600, 0o600},
		{"group.txt", 0o664, 0o644},
		{"plain.txt", 0o666, 0o644},
		{"shared.txt", 0o666, 0o664},
		{"tool.sh", 0o777, 0o755},
	} {
		p := filepath.Join(r.proj, c.file)
		if err := os.WriteFile(p, []byte("b\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, c.sandbox); err != nil {
			t.Fatal(err)
		}
		r.sync()
		fi, err := os.Stat(filepath.Join(r.real, c.file))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != c.real || r.readReal(c.file) != "b\n" {
			t.Errorf("%s: %v on the host, %v in the sandbox, want %v", c.file, fi.Mode().Perm(), c.sandbox, c.real)
		}
		// And that is the end of it: the next pass doesn't write it again.
		r.sync()
		if again, _ := os.Stat(filepath.Join(r.real, c.file)); !os.SameFile(fi, again) {
			t.Errorf("%s is written with every pass", c.file)
		}
	}
	// A mode alone.
	os.Chmod(filepath.Join(r.proj, "private.txt"), 0o666)
	r.sync()
	if fi, _ := os.Stat(filepath.Join(r.real, "private.txt")); fi.Mode().Perm() != 0o644 {
		t.Errorf("a mode the sandbox changed: %v", fi.Mode().Perm())
	}
}
