package fsproj

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// at is a path in the projection, for what a test does there without a pass.
func (r *rig) at(f string) string { return filepath.Join(r.proj, f) }

// put writes a file of the sandbox's without a pass.
func (r *rig) put(f, c string) {
	r.t.Helper()
	r.must(os.MkdirAll(filepath.Dir(r.at(f)), 0o755))
	r.must(os.WriteFile(r.at(f), []byte(c), 0o644))
}

func (r *rig) must(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

// files returns the files below root with what is in them, but for git's own.
func (r *rig) files(root string) map[string]string {
	r.t.Helper()
	out := map[string]string{}
	r.must(filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if err == nil && d.Name() == ".git" {
				return filepath.SkipDir
			}
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		out[rel] = string(b)
		return err
	}))
	return out
}

// kept returns what is set aside, or in the trash, by path. The second a copy was
// made in is none of a test's.
func (r *rig) kept(dir string) map[string]string {
	out := map[string]string{}
	if _, err := os.Stat(filepath.Join(r.cfg.State, dir)); err == nil {
		for f, c := range r.files(filepath.Join(r.cfg.State, dir)) {
			_, f, _ = strings.Cut(f, "/")
			out[f] = c
		}
	}
	return out
}

func same(a, b map[string]string) bool {
	return len(a) == len(b) && !slices.ContainsFunc(sortedKeys(a), func(k string) bool { v, ok := b[k]; return !ok || v != a[k] })
}

// A file becomes a directory of its name, or a directory a file. The sandbox's
// files got lost, the whole pass ended there, or they never came to the other
// side (the review's finding 10). One pass is enough, and what one side can't
// take from the other is in the state directory.
func TestFileAndDirectoryChangePlaces(t *testing.T) {
	type files = map[string]string
	pw := testkit.Entropy(20, 9701)
	for name, c := range map[string]struct {
		git   bool
		files files
		do    func(r *rig)
		both  files // on both sides afterwards, but for the values
		aside files // set aside
		trash []string
	}{
		"the sandbox: a file, then a directory with it": {files: files{"foo": "one\n", "z": "z\n"}, do: func(r *rig) {
			r.must(os.Rename(r.at("foo"), r.at("foo.tmp")))
			r.put("foo/x/other", "two\n")
			r.must(os.Rename(r.at("foo.tmp"), r.at("foo/index")))
			r.put("zz", "in the same pass\n")
		}, both: files{"foo/index": "one\n", "foo/x/other": "two\n", "z": "z\n", "zz": "in the same pass\n"}, trash: []string{"foo"}},
		"the sandbox: a directory, then a file": {files: files{"pkg/a": "a\n", "pkg/sub/deep/b": "b\n", "z": "z\n"}, do: func(r *rig) {
			r.must(os.RemoveAll(r.at("pkg")))
			r.put("pkg", "a file now\n")
		}, both: files{"pkg": "a file now\n", "z": "z\n"}, trash: []string{"pkg/a", "pkg/sub/deep/b"}},
		"the sandbox: a file in it becomes a directory": {files: files{"d/f": "one\n"}, do: func(r *rig) {
			r.must(os.Remove(r.at("d/f")))
			r.put("d/f/g", "new\n")
		}, both: files{"d/f/g": "new\n"}, trash: []string{"d/f"}},
		"the user: a file, then a directory with it": {files: files{"foo": "one\n"}, do: func(r *rig) {
			r.must(os.Remove(filepath.Join(r.real, "foo")))
			r.writeReal("foo/index", "the user's\n")
			r.writeReal("foo/x/other", "too\n")
		}, both: files{"foo/index": "the user's\n", "foo/x/other": "too\n"}},
		"the same, and the sandbox edited it": {files: files{"foo": "one\n"}, do: func(r *rig) {
			r.must(os.Remove(filepath.Join(r.real, "foo")))
			r.writeReal("foo/index", "the user's\n")
			r.put("foo", "one\nedited\n")
		}, both: files{"foo/index": "the user's\n"}, aside: files{"foo": "one\nedited\n"}},
		"the user: a directory, then a file": {files: files{"pkg/a": "a\n", "pkg/b": "b\n"}, do: func(r *rig) {
			r.must(os.RemoveAll(filepath.Join(r.real, "pkg")))
			r.writeReal("pkg", "a file now\n")
		}, both: files{"pkg": "a file now\n"}},
		"the same, and the sandbox worked in it": {files: files{"pkg/a": "a\n", "pkg/b": "b\n"}, do: func(r *rig) {
			r.must(os.RemoveAll(filepath.Join(r.real, "pkg")))
			r.writeReal("pkg", "a file now\n")
			r.put("pkg/a", "a\nedited\n")
			r.put("pkg/new/c", "c\n")
			r.put("pkg/new/d", "d\n")
			r.put("pkg/node_modules/m/index.js", "a tool's\n")
		}, both: files{"pkg": "a file now\n"}, aside: files{"pkg/a": "a\nedited\n", "pkg/new/c": "c\n", "pkg/new/d": "d\n"}},
		"the sandbox makes a directory of a file that the user edits": {files: files{"foo": "one\n"}, do: func(r *rig) {
			r.must(os.Remove(r.at("foo")))
			r.put("foo/index", "new\n")
			r.writeReal("foo", "one\nthe user's\n")
		}, both: files{"foo": "one\nthe user's\n"}, aside: files{"foo/index": "new\n"}},
		"the sandbox makes a file of a directory that the user works in": {files: files{"pkg/a": "a\n", "pkg/b": "b\n"}, do: func(r *rig) {
			r.must(os.RemoveAll(r.at("pkg")))
			r.put("pkg", "a file now\n")
			r.writeReal("pkg/b", "b\nthe user's\n")
			r.writeReal("pkg/c", "c\n")
		}, both: files{"pkg/b": "b\nthe user's\n", "pkg/c": "c\n"}, aside: files{"pkg": "a file now\n"}, trash: []string{"pkg/a"}},
		"each makes one of them": {files: files{"z": "z\n"}, do: func(r *rig) {
			r.put("new", "the sandbox's\n")
			r.writeReal("new/f", "the user's\n")
			r.put("other/f", "the sandbox's\n")
			r.writeReal("other", "the user's\n")
		}, both: files{"new/f": "the user's\n", "other": "the user's\n", "z": "z\n"}, aside: files{"new": "the sandbox's\n", "other/f": "the sandbox's\n"}},
		"both make the same file": {files: files{}, do: func(r *rig) {
			r.put("f", "the same\n")
			r.writeReal("f", "the same\n")
			r.put("g", "")
			r.writeReal("g", "the user's\n")
		}, both: files{"f": "the same\n", "g": "the user's\n"}},
		"a link of the sandbox's in the place of the user's directory": {files: files{"z": "z\n"}, do: func(r *rig) {
			r.must(os.Symlink("z", r.at("d")))
			r.writeReal("d/f", "the user's\n")
		}, both: files{"d/f": "the user's\n", "z": "z\n"}},
		"in a repository": {git: true, files: files{"foo": "one\n", "pkg/a": "a\n"}, do: func(r *rig) {
			r.must(os.Remove(r.at("foo")))
			r.put("foo/index", "new\n")
			r.must(os.RemoveAll(r.at("pkg")))
			r.put("pkg", "a file now\n")
		}, both: files{"foo/index": "new\n", "pkg": "a file now\n"}, trash: []string{"foo", "pkg/a"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, c.git, c.files)
			c.do(r)
			r.sync()
			for range 2 {
				if got := r.files(r.real); !same(got, c.both) {
					t.Errorf("the user has %q, want %q", got, c.both)
				}
				if got := r.files(r.proj); !same(got, c.both) {
					t.Errorf("the sandbox has %q, want %q", got, c.both)
				}
				if got := r.kept("conflicts"); !same(got, c.aside) {
					t.Errorf("set aside: %q, want %q", got, c.aside)
				}
				if got := sortedKeys(r.kept("trash")); !slices.Equal(got, c.trash) {
					t.Errorf("in the trash: %q, want %q", got, c.trash)
				}
				if ev := r.events(alarm.Notice); (len(ev) > 0) != (len(c.aside) > 0) {
					t.Errorf("events: %+v", ev)
				}
				r.sync()
			}
			// What comes later goes its way.
			for f := range c.both {
				r.sandboxWrite(f, "edited\n")
				if got := r.readReal(f); got != "edited\n" {
					t.Errorf("an edit of %s later: the user has %q", f, got)
				}
			}
		})
	}
	// The counter-test: what takes the place of the sandbox's file is hidden as
	// anywhere, and what is set aside is what the sandbox had, not the values.
	r := newRig(t, false, map[string]string{"conf": "password: " + pw + "\n"})
	seen := r.readProj("conf")
	r.put("conf", seen+"more\n")
	r.must(os.Remove(filepath.Join(r.real, "conf")))
	r.writeReal("conf/app.yml", "password: "+pw+"\n")
	r.sync()
	testkit.AssertNoLeak(t, r.readProj("conf/app.yml"), "the user's new file", pw)
	if got := r.kept("conflicts"); !same(got, files{"conf": seen + "more\n"}) {
		t.Errorf("set aside: %q", got)
	}
}

// The sandbox doesn't see all files that a directory has: git ignores some, others
// are withheld. A directory with one stays, and the sandbox's file of its name
// waits until it is gone.
func TestFileInPlaceOfADirectoryWithMore(t *testing.T) {
	r := newRig(t, true, map[string]string{"build/a": "a\n", ".gitignore": "*.log\n", "z": "z\n"})
	r.writeReal("build/run.log", "the user's\n")
	r.must(os.RemoveAll(r.at("build")))
	r.put("build", "a script now\n")
	for range 3 {
		r.sync()
	}
	if r.readReal("build/run.log") != "the user's\n" || r.readProj("build") != "a script now\n" {
		t.Errorf("the user has %q, the sandbox %q", r.files(r.real), r.files(r.proj))
	}
	ev := r.events(alarm.Notice)
	if len(ev) != 1 || ev[0].Path != "build" || ev[0].Kind != notWritten || ev[0].Detail != "directory not empty" {
		t.Errorf("events: %+v", ev)
	}
	r.must(os.Remove(filepath.Join(r.real, "build/run.log")))
	r.sync()
	if got := r.readReal("build"); got != "a script now\n" {
		t.Errorf("the user has %q", got)
	}
}

// On the disks of a Mac and of Windows Readme.md and README.md are one file's
// names, and git (core.ignorecase) goes on listing the old one when the user
// changes it to the other. The sandbox has to get the new one: where the disk
// finds the file by both it kept the old one until the user's next commit, and
// where it doesn't the file was gone from there without a word.
func TestNameWithOtherCase(t *testing.T) {
	type files = map[string]string
	pw := testkit.Entropy(20, 9702)
	git := func(t *testing.T, dir string, args ...string) {
		if out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	rename := func(t *testing.T, root, from, to string) {
		for _, n := range [][2]string{{from, from + ".tmp"}, {from + ".tmp", to}} { // not each disk that takes both for one does it at once
			if err := os.Rename(filepath.Join(root, n[0]), filepath.Join(root, n[1])); err != nil {
				t.Fatal(err)
			}
		}
	}
	beside := files{"Readme.md": "hello\n", "Src/Main/X.go": "package x\n", "src/y.go": "package y\n", "z": "z\n"}
	if testkit.AnyCase(t, t.TempDir()) { // the user has one directory
		beside = files{"Readme.md": "hello\n", "Src/Main/X.go": "package x\n", "Src/y.go": "package y\n", "z": "z\n"}
	}
	all := files{"Readme.md": "hello\n", "Src/Main/x.go": "package x\n", "z": "z\n"}
	for name, c := range map[string]struct {
		do   func(t *testing.T, r *rig)
		both files
	}{
		"the user, a file": {func(t *testing.T, r *rig) { rename(t, r.real, "Readme.md", "README.md") },
			files{"README.md": "hello\n", "Src/Main/x.go": "package x\n", "z": "z\n"}},
		"the user, a directory": {func(t *testing.T, r *rig) { rename(t, r.real, "Src", "src") },
			files{"Readme.md": "hello\n", "src/Main/x.go": "package x\n", "z": "z\n"}},
		"the user, two directories": {func(t *testing.T, r *rig) {
			rename(t, r.real, "Src", "src")
			rename(t, r.real, "src/Main", "src/main")
		}, files{"Readme.md": "hello\n", "src/main/x.go": "package x\n", "z": "z\n"}},
		"the sandbox, a file": {func(t *testing.T, r *rig) { rename(t, r.proj, "Readme.md", "README.md") },
			files{"README.md": "hello\n", "Src/Main/x.go": "package x\n", "z": "z\n"}},
		"the user, beside a directory of the other case": {func(t *testing.T, r *rig) {
			r.writeReal("src/y.go", "package y\n")
			git(t, r.real, "-c", "core.ignorecase=false", "add", "src/y.go")
			rename(t, r.real, "Src/Main/x.go", "Src/Main/X.go")
		}, beside},
		"the user deletes it": {func(t *testing.T, r *rig) { r.must(os.Remove(filepath.Join(r.real, "Readme.md"))) },
			files{"Src/Main/x.go": "package x\n", "z": "z\n"}},
		"the user commits it": {func(t *testing.T, r *rig) {
			git(t, r.real, "mv", "Readme.md", "README.md")
			rename(t, r.real, "README.md", "README.md") // in a container git changes nothing on a Mac's disk
		},
			files{"README.md": "hello\n", "Src/Main/x.go": "package x\n", "z": "z\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, true, all)
			git(t, r.real, "config", "core.ignorecase", "true")
			c.do(t, r)
			for range 3 {
				r.sync()
				if got := r.files(r.proj); !same(got, c.both) {
					t.Fatalf("the sandbox has %q, want %q", got, c.both)
				}
			}
			for f := range c.both {
				r.sandboxWrite(f, "edited\n")
				if got := r.readReal(f); got != "edited\n" {
					t.Errorf("an edit of %s: the user has %q", f, got)
				}
			}
			if ev := r.events(alarm.Notice); len(ev) > 0 {
				t.Errorf("events: %+v", ev)
			}
			r.relaunch(nil)
			if got := sortedKeys(r.files(r.proj)); !slices.Equal(got, sortedKeys(c.both)) {
				t.Errorf("after the next launch the sandbox has %q", got)
			}
		})
	}
	t.Run("a secret file", func(t *testing.T) {
		r := newRig(t, true, files{"Config.env": "DB_PASSWORD=" + pw + "\n"})
		git(t, r.real, "config", "core.ignorecase", "true")
		rename(t, r.real, "Config.env", "config.env")
		r.sync()
		testkit.AssertNoLeak(t, r.readProj("config.env"), "the renamed file", pw)
	})
	// The counter-test: where git tells the names apart, another one is another
	// file, and what git ignores isn't shown.
	t.Run("another file", func(t *testing.T) {
		r := newRig(t, true, files{"Build/x": "tracked\n", ".gitignore": "build/\n", "z": "z\n"})
		r.writeReal("build/x", "the user's own\n")
		r.must(os.RemoveAll(filepath.Join(r.real, "Build")))
		r.sync()
		if got := r.files(r.proj); !same(got, files{".gitignore": "build/\n", "z": "z\n"}) {
			t.Errorf("the sandbox has %q", got)
		}
	})
	t.Run("a repository inside", func(t *testing.T) {
		r := newRig(t, true, files{"z": "z\n"})
		r.writeReal("sub/Readme.md", "hello\n")
		sub := filepath.Join(r.real, "sub")
		git(t, sub, "init", "-q")
		git(t, sub, "config", "core.ignorecase", "true")
		git(t, sub, "add", "-A")
		git(t, sub, "commit", "-qm", "init")
		r.sync()
		rename(t, r.real, "sub/Readme.md", "sub/README.md")
		r.sync()
		if got := r.files(r.proj); !same(got, files{"sub/README.md": "hello\n", "z": "z\n"}) {
			t.Errorf("the sandbox has %q", got)
		}
	})
}
