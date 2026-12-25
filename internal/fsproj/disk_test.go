package fsproj

import (
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// The user's folder is on a disk that takes names for one which differ in case,
// if it is a Mac's or one of Windows'. These tests say what holds there and
// what does where the disk tells them apart, and check what this one is: only
// on a Mac, or with TMPDIR on such a disk, that is the first.

func (r *rig) hostGit(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.real, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// has reports whether the user's disk finds a file by this name.
func (r *rig) has(f string) bool {
	_, err := os.Lstat(filepath.Join(r.real, f))
	return err == nil
}

// What tools put into the sandbox's node_modules stays there: npm on the user's
// machine starts what is in node_modules/.bin, and git shows nothing of it. So
// it is with what lies in the user's node_modules by another name.
func TestToolsDirInAnotherCase(t *testing.T) {
	files := map[string]string{"package.json": "{}\n", "node_modules/.bin/tsc": "#!/bin/sh\n", "dist/app.js": "1\n", "py/app.py": "import os\n", ".gitignore": "dist/\n"}
	names := []string{"Node_Modules/.bin/git", "NODE_MODULES/left-pad/index.js", "py/.VENV/bin/python", "py/Venv/lib/site.py", ".Terraform/providers/x", "py/__PyCache__/app.pyc"}
	for _, git := range []string{"no git", "git", "a repository from Linux"} {
		t.Run(git, func(t *testing.T) {
			r, names := newRig(t, git != "no git", files), names
			if git != "no git" {
				names = append(slices.Clone(names), "Dist/new.js") // and what .gitignore names
			}
			if git == "a repository from Linux" { // whose git takes the names for two
				r.hostGit("config", "core.ignorecase", "false")
			}
			one := testkit.AnyCase(t, r.real)
			for _, f := range names {
				r.sandboxWrite(f, "planted\n")
				r.sync()
				if got := r.has(f); got == one {
					t.Errorf("%s: on the user's disk: %v, where the disk takes the names for one: %v", f, got, one)
				}
				if one && r.readProj(f) != "planted\n" {
					t.Errorf("%s isn't in the sandbox any more", f)
				}
			}
			if ev := r.events(alarm.Notice); len(ev) > 0 {
				t.Errorf("notices: %+v", ev)
			}
			r.relaunch(nil)
			if one != !r.has("Node_Modules/.bin/git") {
				t.Error("it is on the user's disk after the next launch")
			}
		})
	}
	// The first thing in an empty folder: the disk has no name to be asked by.
	t.Run("an empty folder", func(t *testing.T) {
		r := newRig(t, false, nil)
		if r.sandboxWrite("Node_Modules/.bin/git", "planted\n"); r.has("Node_Modules/.bin/git") == testkit.AnyCase(t, r.real) {
			t.Error("on the user's disk")
		}
		if all, err := os.ReadDir(r.real); err != nil || len(all) > 1 || len(all) == 1 && all[0].Name() != "Node_Modules" {
			t.Errorf("in the user's folder: %v, %v", all, err)
		}
	})
}

// A Mac's disk takes ü for u with two dots behind it as well, whether it tells
// case apart or not. A folder that .gitignore names is one by both names.
func TestIgnoredFolderInAnotherForm(t *testing.T) {
	const composed, apart = "\u00fcbung", "u\u0308bung"
	r := newRig(t, true, map[string]string{".gitignore": composed + "/\n", composed + "/a.txt": "a\n"})
	one := r.has(apart)
	r.sandboxWrite(apart+"/new.js", "planted\n")
	if r.sync(); r.has(apart+"/new.js") == one {
		t.Errorf("on the user's disk, which takes the names for one: %v", one)
	}
}

// The names of a repository's pieces, and of Gradle's wrapper, that only such a
// disk takes for these: they stay out everywhere.
func TestHeldBackByAnotherName(t *testing.T) {
	const at = "tests/shop.git/"
	files := map[string]string{"main.go": "package main\n", at + "HEAD": repoHead, at + "objects/keep": "x\n", at + "refs/keep": "x\n"}
	ran := filepath.Join(t.TempDir(), "ran")
	for name, f := range map[string]string{
		"a ligature":                   at + "con\ufb01g",
		"one, and capitals":            at + "CON\ufb01G.WORKTREE",
		"the Kelvin sign":              at + "hoo\u212as/post-checkout",
		"the long s":                   at + "hook\u017f/post-checkout",
		"a code point that HFS+ skips": at + "common\u200ddir",
		"the folder's name":            "Tests/SHOP.git/commondir",
		"a wrapper in capitals":        "gradle/wrapper/GRADLE-WRAPPER.JAR",
		"a wrapper, by HFS+":           "gradle/wrapper/gradle-wrapper\u200d.jar",
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, true, files)
			if strings.HasPrefix(f, "Tests/") && !testkit.AnyCase(t, r.real) {
				t.Skip("this disk tells case apart: another folder")
			}
			r.sandboxWrite(f, startsThere(ran))
			r.sync()
			if r.has(f) {
				t.Errorf("%+q is on the user's disk", f)
			}
			if ev := r.events(alarm.Notice); len(ev) != 1 {
				t.Errorf("the user isn't told once: %+v", ev)
			}
			atPrompt(t, filepath.Join(r.real, at))
			if _, err := os.Stat(ran); err == nil {
				os.Remove(ran)
				t.Error("the user's git status ran the sandbox's program")
			}
		})
	}
	// One that lost a piece is one again with the user's next checkout
	// (TestRepositoryAmongTheUsersFiles), by whatever name the sandbox writes there.
	t.Run("the folder's name, without HEAD", func(t *testing.T) {
		r := newRig(t, true, files)
		if !testkit.AnyCase(t, r.real) {
			t.Skip("this disk tells case apart: another folder")
		}
		r.must(os.Remove(filepath.Join(r.proj, at+"HEAD")))
		r.sync()
		r.sandboxWrite("Tests/Shop.GIT/config", startsThere(ran))
		r.hostGit("checkout", "--", at+"HEAD")
		atPrompt(t, filepath.Join(r.real, at))
		if _, err := os.Stat(ran); err == nil || r.has(at+"config") {
			t.Errorf("the user's git takes the sandbox's config: %v, ran: %v", r.has(at+"config"), err == nil)
		}
	})
}

// rename gives what a side has at from the name to. In two steps: not each disk
// that takes both for one name does it at once.
func (r *rig) rename(root, from, to string) {
	r.t.Helper()
	tmp := filepath.Join(root, from+".tmp")
	r.must(os.Rename(filepath.Join(root, from), tmp))
	r.must(os.MkdirAll(filepath.Dir(filepath.Join(root, to)), 0o755))
	r.must(os.Rename(tmp, filepath.Join(root, to)))
}

// The sandbox can have Readme.md and README.md, or src beside Src, and the user on
// such a disk has room for one of them. What the sandbox made was lost then: the
// user had one file, and when the sandbox deleted the other, as who renames a file
// by a copy does, none. A file in src was gone from there and stood in Src.
func TestNamesThatDifferInCase(t *testing.T) {
	type files = map[string]string
	type step struct {
		do       func(r *rig)
		sandbox  files // what it has then
		one, two files // and the user, if the disk takes both for one name, and if not
		told     int   // notices so far on the first
	}
	mv := func(from, to string) func(*rig) { return func(r *rig) { r.rename(r.proj, from, to) } }
	put := func(f, c string) func(*rig) { return func(r *rig) { r.put(f, c) } }
	for name, c := range map[string]struct {
		files files
		steps []step
	}{
		"a copy, and then the first one goes": {files{"Readme.md": "hello\n"}, []step{
			{put("README.md", "new\n"), files{"Readme.md": "hello\n", "README.md": "new\n"},
				files{"Readme.md": "hello\n"}, files{"Readme.md": "hello\n", "README.md": "new\n"}, 1},
			{put("README.md", "newer\n"), files{"Readme.md": "hello\n", "README.md": "newer\n"},
				files{"Readme.md": "hello\n"}, files{"Readme.md": "hello\n", "README.md": "newer\n"}, 1},
			{func(r *rig) { r.must(os.Remove(r.at("Readme.md"))) }, files{"README.md": "newer\n"},
				files{"README.md": "newer\n"}, files{"README.md": "newer\n"}, 2},
		}},
		"a directory": {files{".gitignore": "*.log\n", "Src/Main/x.go": "x\n", "Src/a.log": "the user's\n"}, []step{
			{mv("Src", "src"), files{".gitignore": "*.log\n", "src/Main/x.go": "x\n"},
				files{".gitignore": "*.log\n", "src/Main/x.go": "x\n", "src/a.log": "the user's\n"},
				files{".gitignore": "*.log\n", "src/Main/x.go": "x\n", "Src/a.log": "the user's\n"}, 0},
			{mv("src/Main", "src/main"), files{".gitignore": "*.log\n", "src/main/x.go": "x\n"},
				files{".gitignore": "*.log\n", "src/main/x.go": "x\n", "src/a.log": "the user's\n"},
				files{".gitignore": "*.log\n", "src/main/x.go": "x\n", "Src/a.log": "the user's\n"}, 0},
		}},
		"a directory, file by file": {files{"Src/a/a.go": "a\n", "Src/a/b.go": "b\n"}, []step{
			{mv("Src/a/a.go", "src/a/a.go"), files{"src/a/a.go": "a\n", "Src/a/b.go": "b\n"},
				files{"Src/a/a.go": "a\n", "Src/a/b.go": "b\n"}, files{"src/a/a.go": "a\n", "Src/a/b.go": "b\n"}, 0},
			{mv("Src/a/b.go", "src/a/b.go"), files{"src/a/a.go": "a\n", "src/a/b.go": "b\n"},
				files{"src/a/a.go": "a\n", "src/a/b.go": "b\n"}, files{"src/a/a.go": "a\n", "src/a/b.go": "b\n"}, 0},
		}},
		"a new file in the other directory": {files{"Tests/a.go": "a\n"}, []step{
			{put("tests/new.go", "1\n"), files{"Tests/a.go": "a\n", "tests/new.go": "1\n"},
				files{"Tests/a.go": "a\n", "Tests/new.go": "1\n"}, files{"Tests/a.go": "a\n", "tests/new.go": "1\n"}, 0},
			{put("tests/new.go", "2\n"), files{"Tests/a.go": "a\n", "tests/new.go": "2\n"},
				files{"Tests/a.go": "a\n", "Tests/new.go": "2\n"}, files{"Tests/a.go": "a\n", "tests/new.go": "2\n"}, 0},
			{func(r *rig) { r.writeReal("tests/new.go", "3\n") }, files{"Tests/a.go": "a\n", "tests/new.go": "3\n"},
				files{"Tests/a.go": "a\n", "Tests/new.go": "3\n"}, files{"Tests/a.go": "a\n", "tests/new.go": "3\n"}, 0},
			{func(r *rig) { r.must(os.Remove(r.at("tests/new.go"))) }, files{"Tests/a.go": "a\n"},
				files{"Tests/a.go": "a\n"}, files{"Tests/a.go": "a\n"}, 0},
		}},
		"a directory for a file": {files{"docs": "all\n"}, []step{
			{put("Docs/a.md", "a\n"), files{"docs": "all\n", "Docs/a.md": "a\n"},
				files{"docs": "all\n"}, files{"docs": "all\n", "Docs/a.md": "a\n"}, 1},
			{func(r *rig) { r.must(os.Remove(r.at("docs"))) }, files{"Docs/a.md": "a\n"},
				files{"Docs/a.md": "a\n"}, files{"Docs/a.md": "a\n"}, 2},
		}},
		"a file for a directory": {files{"Docs/a.md": "a\n"}, []step{
			{put("docs", "all\n"), files{"Docs/a.md": "a\n", "docs": "all\n"},
				files{"Docs/a.md": "a\n"}, files{"Docs/a.md": "a\n", "docs": "all\n"}, 1},
			{func(r *rig) { r.must(os.RemoveAll(r.at("Docs"))) }, files{"docs": "all\n"},
				files{"docs": "all\n"}, files{"docs": "all\n"}, 2},
		}},
	} {
		for _, git := range []bool{true, false} {
			if !git && c.files[".gitignore"] != "" {
				continue
			}
			t.Run(name+map[bool]string{true: "", false: ", without git"}[git], func(t *testing.T) {
				r := newRig(t, git, c.files)
				one := testkit.AnyCase(t, r.real)
				for i, s := range c.steps {
					s.do(r)
					user, told := s.two, 0
					if one {
						user, told = s.one, s.told
					}
					for range 3 {
						r.sync()
						if got := r.files(r.proj); !same(got, s.sandbox) {
							t.Fatalf("step %d: the sandbox has %q, want %q", i, got, s.sandbox)
						}
						if got := r.files(r.real); !same(got, user) {
							t.Fatalf("step %d: the user has %q, want %q", i, got, user)
						}
					}
					if ev := r.events(alarm.Notice); len(ev) != told {
						t.Errorf("step %d: want %d notices: %+v", i, told, ev)
					}
				}
				had := r.files(r.real)
				maps.DeleteFunc(had, func(f, _ string) bool { return strings.HasSuffix(f, ".log") })
				r.relaunch(nil)
				if got := r.files(r.proj); !same(got, had) {
					t.Errorf("after the next launch the sandbox has %q, the user %q", got, had)
				}
			})
		}
	}
}

// What waits for its name when the session ends isn't lost: the next launch leaves
// it in the sandbox, and it is written when the other one is gone.
func TestNameThatWaitsForTheNextLaunch(t *testing.T) {
	r := newRig(t, true, map[string]string{"Readme.md": "hello\n"})
	both := map[string]string{"Readme.md": "hello\n", "README.md": "new\n"}
	r.put("README.md", "new\n")
	r.sync()
	r.relaunch(nil)
	if got := r.files(r.proj); !same(got, both) {
		t.Fatalf("the sandbox has %q", got)
	}
	r.must(os.Remove(r.at("Readme.md")))
	r.sync()
	if got := r.files(r.real); !same(got, map[string]string{"README.md": "new\n"}) {
		t.Errorf("the user has %q", got)
	}
}

// "git mv Readme.md README.md" in the sandbox. In a Mac's folder Linux does nothing
// to the file, as it is there by the new name already, and git has the new one for it
// all the same: the sandbox kept the old one, and so did the user.
func TestGitRenamesInCase(t *testing.T) {
	const between = "Src/README.md.renamed" // the file is called so on the way
	for _, taken := range []bool{false, true} {
		had := map[string]string{"Src/Readme.md": "hello\n", "Src/x.go": "x\n"}
		if taken {
			had[between] = "another\n"
		}
		r, want := newRig(t, true, had), maps.Clone(had)
		if testkit.AnyCase(t, r.real) { // elsewhere git has lost one file, and finds another
			delete(want, "Src/Readme.md")
			want["Src/README.md"] = "hello\n"
		}
		blob := r.hostGit("rev-parse", "HEAD:Src/Readme.md")
		r.must(r.p.WhileGit(context.Background(), func() GitsWork {
			r.hostGit("rm", "-q", "--cached", "Src/Readme.md")
			r.hostGit("update-index", "--add", "--cacheinfo", "100644,"+blob+",Src/README.md")
			return GitsWork{}
		}))
		for range 2 {
			user := r.files(r.real)
			if !same(r.files(r.proj), want) || !taken && !same(user, want) || user[between] != had[between] {
				t.Fatalf("the sandbox has %q, the user %q, want %q", r.files(r.proj), user, want)
			}
			r.sync()
		}
	}
}

// Both names are in the repository, as whoever made it had them for two files. On
// such a disk the user has one of them, and git lists it twice.
func TestNamesThatGitListsTwice(t *testing.T) {
	r := newRig(t, true, map[string]string{"Src/Readme.md": "hello\n"})
	r.hostGit("config", "core.ignorecase", "false")
	r.hostGit("update-index", "--add", "--cacheinfo", "100644,"+r.hostGit("rev-parse", "HEAD:Src/Readme.md")+",src/README.md")
	for _, c := range []string{"hello\n", "edited\n"} {
		r.sandboxWrite("Src/Readme.md", c)
		r.sync()
		if want := (map[string]string{"Src/Readme.md": c}); !same(r.files(r.proj), want) || !same(r.files(r.real), want) {
			t.Errorf("the sandbox has %q, the user %q", r.files(r.proj), r.files(r.real))
		}
	}
	r.must(os.Remove(r.at("Src/Readme.md")))
	r.sync()
	if got := r.files(r.real); len(got) > 0 {
		t.Errorf("the user still has %q", got)
	}
}

// Programs of a Mac write ü as u with two dots behind it, and git there lists it as
// one letter (core.precomposeunicode). Its disk finds the file by both. The proxy's
// git is on Linux and lists one by the name in the repository, and once more, as a
// new file, by the one on the disk: the sandbox had all that is in such a folder
// twice, and new files in the second.
func TestAccentInBothForms(t *testing.T) {
	const composed, apart = "\u00fcbung", "u\u0308bung"
	r := newRig(t, true, map[string]string{composed + "/a.txt": "a\n", composed + "/" + composed + ".txt": "b\n"})
	r.hostGit("config", "core.precomposeunicode", "false") // as if this were the proxy's
	r.rename(r.real, composed+"/"+composed+".txt", composed+"/"+apart+".txt")
	r.rename(r.real, composed, apart)
	r.writeReal(apart+"/new.txt", "new\n")
	name := apart
	if r.has(composed) {
		name = composed
	}
	want := map[string]string{name + "/a.txt": "a\n", name + "/" + name + ".txt": "b\n", name + "/new.txt": "new\n"}
	for _, f := range []string{"", "/a.txt", "/new.txt", "/mine.txt", "/" + name + ".txt"} {
		if f != "" {
			r.sandboxWrite(name+f, "edited\n")
			want[name+f] = "edited\n"
			if got := r.readReal(name + f); got != "edited\n" {
				t.Errorf("%+q: the user has %q", f, got)
			}
		}
		for range 2 {
			if r.sync(); !same(r.files(r.proj), want) {
				t.Fatalf("the sandbox has %+q, want %+q", r.files(r.proj), want)
			}
		}
	}
	if got := r.files(r.real); len(got) != len(want) {
		t.Errorf("the user has %+q", got)
	}
	if ev := r.events(alarm.Notice); len(ev) > 0 {
		t.Errorf("notices: %+v", ev)
	}
	r.relaunch(nil)
	if got := r.files(r.proj); !same(got, want) {
		t.Errorf("after the next launch the sandbox has %+q", got)
	}
}
