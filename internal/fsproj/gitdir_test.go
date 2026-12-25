package fsproj

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
)

// evil is a repository of the sandbox's making: whoever's git looks at it runs
// "touch mark".
func evil(mark string) map[string]string {
	run := "touch " + mark
	script := "#!/bin/sh\n" + run + "\n"
	return map[string]string{
		"HEAD": "ref: refs/heads/main\n", "objects/info/packs": "\n", "refs/heads/.keep": "\n", "index": "DIRC",
		"config":          "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = " + run + "\n\tpager = " + run + "\n\thooksPath = .git/hooks\n[diff]\n\texternal = " + run + "\n",
		"config.worktree": "[core]\n\tfsmonitor = " + run + "\n", "info/attributes": "* filter=x\n", "modules/x/config": "[core]\n\tfsmonitor = " + run + "\n",
		"hooks/pre-commit": script, "hooks/post-checkout": script, "hooks/reference-transaction": script,
	}
}

// gitFiles are the names in a .git, and in the folders of it.
func gitFiles(at string) string {
	var names []string
	filepath.WalkDir(at, func(f string, _ os.DirEntry, _ error) error {
		if f != at {
			names = append(names, f[len(at)+1:])
		}
		return nil
	})
	return strings.Join(names, " ")
}

// The sandbox has a .git without a commit, for programs that look whether there is one and
// then ask git: husky (chatwoot/chatwoot, excalidraw/excalidraw,
// hagopj13/node-express-boilerplate), setuptools-scm and hatch-vcs (Aider-AI/aider,
// holoviz/lumen, pyauth/pyotp, ultrajson/ultrajson), graphile/starter. Nothing of the
// user's is in it. Nothing that the sandbox makes of it gets to the user's disk, by
// any name that a disk takes for .git, and the user's own stays as it is.
func TestGitDir(t *testing.T) {
	r := newRig(t, true, map[string]string{"README.md": "hi\n", "src/a.txt": "a\n"})
	r.must(r.p.GitDir())
	at := filepath.Join(r.proj, ".git")
	if got := gitFiles(at); got != "HEAD objects refs" || r.readProj(".git/HEAD") != "ref: refs/heads/main\n" {
		t.Fatalf("the sandbox's .git has %s", got)
	}
	mark := filepath.Join(t.TempDir(), "ran")
	users := func() map[string]string { // without the lock of what a commit starts in the background
		all := r.tree(r.real)
		maps.DeleteFunc(all, func(f, _ string) bool { return strings.HasSuffix(f, ".lock") })
		return all
	}
	before := users()
	same := func(after string) {
		t.Helper()
		if now := users(); !maps.Equal(now, before) {
			for f, c := range now {
				if before[f] != c {
					t.Errorf("%s: the user's folder has %s: %q", after, f, c)
				}
			}
			for f := range before {
				if _, ok := now[f]; !ok {
					t.Errorf("%s: the user's folder has no %s any more", after, f)
				}
			}
		}
	}
	for _, dir := range []string{".git", ".GIT", "git~1", "src/.git"} {
		for f, c := range evil(mark) {
			r.sandboxWrite(filepath.Join(dir, f), c)
			os.Chmod(filepath.Join(r.proj, dir, f), 0o755)
		}
		r.sync()
		same("a repository in " + dir)
	}
	if told := append(r.events(alarm.Notice), r.events(alarm.Alarm)...); len(told) > 0 {
		t.Errorf("the user is told of what is only the sandbox's: %+v", told)
	}

	r.must(os.RemoveAll(at))
	r.sync()
	same("removed")
	r.must(os.WriteFile(at, []byte("gitdir: "+r.proj+"/.GIT\n"), 0o644))
	r.sync()
	same("a file in its place")
	r.must(os.Remove(at))
	r.must(os.Symlink("src", at))
	r.sync()
	same("a link in its place")
	r.must(os.Remove(at))

	// Under another name it is a folder like any, and the user's git would take it for
	// a repository by what is in it: it isn't one on the user's disk.
	r.must(os.Rename(filepath.Join(r.proj, ".GIT"), filepath.Join(r.proj, "saved")))
	r.sync()
	if Repository(Has(os.Lstat, filepath.Join(r.real, "saved"))) {
		t.Error("renamed, it is a repository on the user's disk")
	}
	for _, dir := range []string{".", "src", "saved"} {
		for _, args := range [][]string{{"status"}, {"diff"}, {"-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"}} {
			cmd := exec.Command("git", args...)
			cmd.Dir = filepath.Join(r.real, dir)
			cmd.CombinedOutput()
		}
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("the user's git ran a program of the sandbox's")
	}
}

// It is empty at each start, whatever the session before has put in or in its place,
// and after a crash as well: nothing of it is the user's to look through.
func TestGitDirIsNewAtEachStart(t *testing.T) {
	for name, c := range map[string]struct {
		left  map[string]string
		crash bool
	}{
		"a repository":                {left: evil("x")},
		"a repository, after a crash": {left: evil("x"), crash: true},
		"a file":                      {left: map[string]string{"": "gitdir: /tmp/x\n"}},
		"a file, after a crash":       {left: map[string]string{"": "gitdir: /tmp/x\n"}, crash: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, true, map[string]string{"README.md": "hi\n"})
			r.must(r.p.GitDir())
			for f, text := range c.left {
				if f == "" {
					r.must(os.RemoveAll(filepath.Join(r.proj, ".git")))
				}
				r.sandboxWrite(filepath.Join(".git", f), text)
			}
			if c.crash {
				r.must(os.WriteFile(r.p.leftFile(), []byte("not a list"), 0o600))
			}
			r.relaunch(nil)
			r.must(r.p.GitDir())
			if got := gitFiles(filepath.Join(r.proj, ".git")); got != "HEAD objects refs" {
				t.Errorf("the new one has %s", got)
			}
			if kept := r.kept("conflicts"); len(kept) > 0 && c.left[""] == "" {
				t.Errorf("set aside for the user: %q", sortedKeys(kept))
			}
		})
	}
}

// The Maven plugin for the id of the commit goes on without a .git, and stops the
// build at one without a commit: jhipster/jhipster-sample-app, spring-projects/spring-petclinic
// and spring-petclinic/spring-petclinic-microservices tell it so (failOnNoGitDirectory).
func TestNoGitDirForMaven(t *testing.T) {
	for _, pom := range []string{"pom.xml", "backend/pom.xml"} {
		for plugin, has := range map[string]bool{"git-commit-id-maven-plugin": false, "maven-surefire-plugin": true} {
			r := newRig(t, true, map[string]string{pom: "<artifactId>" + plugin + "</artifactId>\n", "package.json": "{}\n"})
			r.must(r.p.GitDir())
			if r.inSandbox(".git/HEAD") != has {
				t.Errorf("%s with %s: a .git in the sandbox: %v", pom, plugin, !has)
			}
		}
	}
}
