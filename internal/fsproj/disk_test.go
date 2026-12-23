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

// The user's folder is on a disk that takes names for one which differ in case,
// if it is a Mac's or one of Windows'. These tests say what holds there and
// what does where the disk tells them apart, and check what this one is: only
// on a Mac, or with TMPDIR on such a disk, that is the first.

func (r *rig) hostGit(args ...string) {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.real, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git %v: %v: %s", args, err, out)
	}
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
