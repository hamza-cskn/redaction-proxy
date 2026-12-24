package gitexec

import (
	"bytes"
	"context"
	"log/slog"
	"math/rand"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func TestCheckAllows(t *testing.T) {
	for _, line := range []string{
		"status", "status --short --branch", "status -sb", "--no-pager status --porcelain=v1 -z",
		"diff", "diff --cached --stat", "diff HEAD~1 HEAD -- src/main.go", "diff -U5 main...feature",
		"log", "log --oneline -n 5", "log -5 --format=%H --author=me", "log --stat -- docs", "-C sub log -p --follow -- a.go",
		"show HEAD", "show HEAD:src/main.go", "show --stat --format=%s abc123",
		"blame -w src/main.go", "add .", "add -A", "add src/main.go docs",
		"commit -m message", "commit -am message", "commit --amend --no-edit", "commit --allow-empty -m x",
		"branch", "branch -a -vv", "branch feature", "branch -D feature", "branch --show-current",
		"tag v1", "tag -a v1 -m release", "tag -l",
		"switch -c feature", "checkout -b feature",
		"reset", "reset HEAD -- a.go", "reset --soft HEAD~1", "restore --staged a.go",
		// The working tree: the projection follows.
		"checkout main", "checkout HEAD~1 -- .env", "checkout -b x main", "checkout -- a.go", "checkout .", "checkout -",
		"checkout --theirs a.go", "switch main", "switch -c x main", "switch -", "switch --detach HEAD~1",
		"restore a.go", "restore --source=HEAD~1 a.go", "restore -s HEAD~1 a.go", "restore --staged --worktree a.go",
		"restore -W -S a.go", "reset --hard", "reset --hard HEAD~1", "reset --merge", "reset --keep",
		"stash", "stash -u", "stash push -m wip -- a.go", "stash pop", "stash apply stash@{1}", "stash list",
		"stash show -p", "stash drop", "merge main", "merge --no-ff -m merged feature", "merge --abort",
		"merge -X theirs feature", "rebase main", "rebase --onto main a b", "rebase --continue", "rebase --abort",
		"cherry-pick abc", "cherry-pick -x -m 1 abc", "cherry-pick --continue", "revert abc", "revert --no-edit HEAD",
		"rm a.go", "rm -r --cached dir", "mv a.go b.go", "clean -fd", "clean -n", "clean -f -d",
		"rev-parse HEAD", "rev-parse --abbrev-ref HEAD", "rev-parse --show-toplevel", "rev-parse --is-inside-work-tree",
		"ls-files", "ls-files --others --exclude-standard", "merge-base main HEAD",
		"remote", "remote -v", "remote get-url origin",
		"fetch", "fetch origin", "fetch --all --prune", "fetch origin main --depth 1", "fetch --depth=1 origin", "fetch --tags upstream",
		"pull", "pull --rebase", "pull --ff-only origin main", "push", "push origin main", "push -u origin feature",
		"push --force-with-lease origin feature", "push origin --delete old", "push origin HEAD:refs/heads/x", "push --tags",
		"ls-remote --heads origin", "clone https://example.com/org/x.git", "clone https://example.com/org/x.git vendor/x",
		"clone --depth 1 -b main git@example.com:org/x.git", "clone ssh://git@example.com:2222/org/x.git x",
		"config --get user.name", "config user.email", "config --list", "version", "--version",
	} {
		if _, err := Check(strings.Fields(line)); err != nil {
			t.Errorf("git %s: %v", line, err)
		}
	}
	// Claude Code's own calls: a list of hardening settings before each.
	harden := "-c core.fsmonitor= -c core.hooksPath=/dev/null -c core.askPass= -c protocol.ext.allow=never " +
		"-c submodule.recurse=false -c log.showSignature=false -c format.pretty=medium -c gc.auto=0 " +
		"-c maintenance.auto=false -c hook.pre-commit.enabled=false -c hook.post-index-change.enabled=false "
	for _, line := range []string{"--no-optional-locks status --short --ignore-submodules=dirty", "--no-optional-locks log --oneline -n 5",
		"config user.name", "remote", "remote get-url origin", "-C /workspace ls-files --error-unmatch -- :(icase).claude/settings.local.json"} {
		req, err := Check(strings.Fields(harden + line))
		if err != nil || slices.Contains(req.Args, "-c") {
			t.Errorf("git %s: %q %v", line, req.Args, err)
		}
	}
	// A commit message is free text.
	for _, m := range []string{"- fix the /etc/hosts parser", "../x", "--amend"} {
		if _, err := Check([]string{"commit", "-m", m}); err != nil {
			t.Errorf("message %q: %v", m, err)
		}
	}
}

func TestCheckRefuses(t *testing.T) {
	for _, line := range []string{
		// Programs and configuration of the agent's choosing.
		"-c core.pager=sh status", "-c alias.x=!sh x", "--exec-path=/tmp status", "--git-dir=/tmp/x status",
		"--work-tree=/ status", "--namespace=x status", "--bare status", "--super-prefix=x status",
		"-P status",
		"rev-parse --resolve-git-dir x", "-p log", "--config-env=a=b status", "log --ext-diff", "show --textconv",
		"diff --output=/var/lib/redactproxy/store.bin", "log --output=x", "commit -m x -S", "tag -s v1", "tag -v v1",
		"commit -e", "add -p", "add -i", "add -e", "blame --contents x a.go", "config --global --list",
		"config --file /etc/passwd --list", "config user.name mallory", "config --local core.pager sh",
		"config --unset user.name", "config set a b", "rebase --exec sh", "bisect run sh", "difftool -x sh",
		"submodule foreach sh", "filter-branch", "help -a", "status --help",
		// Files of the proxy's: git reads any file an option names, and
		// diff compares any two files once one is outside the repository.
		"commit -F /run/secrets/api_key", "commit --file=/run/secrets/api_key", "commit -t x", "tag -F x v1",
		"diff /run/secrets/api_key /dev/null", "diff --no-index a b", "diff --no-ind a b", "diff ../../etc/passwd a",
		"diff a/../../x b", "add /etc/passwd", "add --pathspec-from-file=/run/secrets/api_key",
		"checkout --pathspec-from-file=x", "log --ignore-revs-file=x", "blame --ignore-revs-file x a.go",
		"ls-files -X /run/secrets/api_key", "ls-files --exclude-from=x", "cat-file --batch", "cat-file --textconv a",
		"show HEAD:../x", "log -- :(top)../x", "ls-files -- :(icase)../x", "ls-files -- :(icase)/etc/passwd",
		"-c core.hooksPath=/dev/null -c core.pager=sh log", "-c hooks.x=y status", "-c core.sshCommand=sh status",
		"status -- /abs", "hash-object /run/secrets/api_key", "apply /tmp/p", "archive HEAD", "bundle create x HEAD",
		// The working tree: nothing interactive, no program, no ignored
		// files, and nothing outside the workspace.
		"reset -p", "checkout -p", "restore -p a.go", "stash push -p", "stash -a", "stash create", "stash branch x",
		"rebase -i HEAD~2", "rebase --exec sh main", "rebase -x sh main", "merge -s x main", "merge -e main",
		"cherry-pick -e abc", "revert -e abc", "clean -fdx", "clean -X", "clean -i", "clean -e x -f",
		"checkout HEAD -- ../x", "mv a.go ../b.go", "rm /etc/passwd", "restore --source=HEAD /abs",
		"checkout --recurse-submodules main", "worktree add ../x",
		"sparse-checkout set x", "read-tree HEAD", "checkout-index -a", "am x",
		// Ways to put lines of files together that the projection would not be
		// told of (sources.go).
		"apply x.patch", "apply --cached x.patch", "apply -3 x.patch", "am -3 x", "checkout -m main", "checkout --conflict=diff3 a.go",
		"switch -m main", "switch --merge main", "restore --merge a.go", "restore --conflict=diff3 a.go", "read-tree -m HEAD main",
		"update-index --cacheinfo 100644,abc,x.go", "merge-file a b c", "merge-tree main x", "commit-tree abc", "mktree", "rerere",
		"format-patch -1", "unpack-file abc", "stash store abc", "merge -s ours main", "merge --autostash main",
		"cherry-pick --strategy=ours abc", "rebase --strategy=ours main", "rebase --apply main", "replace --edit abc",
		// Searches by a pattern of the agent's: they tell what a hidden
		// value is.
		"grep AKIA", "grep -c ^AKIA1 -- .env", "log -S secret", "log -Gsecret", "log --grep=x", "log -L /x/,+1:a.go",
		"blame -L /x/,+1 a.go", "diff -Ix", "diff --word-diff-regex=.", "diff --color-words=.", "log --pickaxe-regex",
		"log -S secret --format=%s", "config --get remote.origin.url ^https://ci:tok", "config --get a b",
		"config --list x", "config a b", "show HEAD^{/release}", "log -1 :/release", "show -s main^{/x}",
		// Formats that print a value in pieces.
		"log --format=%<(21,trunc)%s", "log --pretty=format:%>(5,ltrunc)%an", "show --format=%<|(30)%b", "branch --format=%<(8)x",
		// Remotes and other repositories.
		"push https://example.com/x main", "push ../x", "fetch file:///x", "pull git@example.com:x main", "ls-remote",
		"ls-remote https://example.com/x", "clone", "clone file:///x", "clone ../x", "clone /x y", "clone ext::sh x",
		"clone git://example.com/x", "clone -u sh https://example.com/x", "clone --upload-pack=sh https://example.com/x",
		"clone --template=/x https://example.com/x", "clone -c core.x=y https://example.com/x", "clone https://example.com/x ../y",
		"clone --recurse-submodules https://example.com/x", "fetch --upload-pack=sh origin", "push --receive-pack=sh origin",
		"push --exec=sh origin", "push --repo=https://example.com/x", "push --mirror origin", "fetch --recurse-submodules origin",
		"pull --recurse-submodules", "push --signed origin", "fetch --multiple a b --upload-pack sh",
		"remote add x https://example.com", "remote set-url origin x", "remote show origin", "remote update",
		"init", "gc", "update-ref HEAD abc", "symbolic-ref HEAD refs/heads/x", "symbolic-ref -d HEAD",
		"branch -u origin/main", "branch --edit-description", "notes add", "replace a b", "fsck", "",
		// Not needed, so not there.
		"cat-file -p HEAD", "ls-tree HEAD", "for-each-ref",
		"config --get-regexp .", "commit --author=x -m y", "merge-base --fork-point a",
	} {
		if req, err := Check(strings.Fields(line)); err == nil {
			t.Errorf("git %s: allowed as %q", line, req.Args)
		}
	}
	// Option values never hide an option from the check.
	for _, argv := range [][]string{
		{"log", "-n", "--output=x"}, {"branch", "--contains", "--edit-description"},
		{"tag", "-l", "-F"}, {"commit", "--message", "--file=/run/secrets/api_key"},
		{"commit", "-m"}, {"-C"},
		// "-m=x" is a whole message for git; the next argument is not its value.
		{"commit", "-m=x", "--pathspec-from-file=/run/secrets/api_key"}, {"commit", "-m=x", "-F/run/secrets/api_key"},
		{"tag", "-m=x", "-F/run/secrets/api_key", "v1"}, {"commit", "-am=x", "-t/x"}, {"log", "-n=5"},
	} {
		if req, err := Check(argv); err == nil {
			t.Errorf("git %q: allowed as %q", argv, req.Args)
		}
	}
}

func repo(t *testing.T) (*Server, string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	token := testkit.GitHub(7001)
	for rel, content := range map[string]string{
		"README.md":      "hello\n",
		"deploy/app.env": "GITHUB_TOKEN=" + token + "\n",
		"src/main.go":    "package main\n",
	} {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"commit", "-q", "-m", "init"}} {
		cmd := exec.Command("git", append([]string{"-c", "user.name=Host", "-c", "user.email=host@example.com"}, args...)...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{WorkTree: root, UserName: "Agent Smith", UserEmail: "smith@example.com", Log: slog.New(slog.DiscardHandler)},
		detect.New(st, detect.Config{}))
	return s, root, token
}

func (s *Server) git(t *testing.T, dir string, args ...string) Reply {
	t.Helper()
	return s.Run(context.Background(), Call{Args: args, Dir: dir})
}

// Git asks whose a repository is when it looks for one. Here it is told which, in
// each command: the sandbox works in a repository of another user that the user
// trusts, and in its own clones on such a disk.
func TestRunInSomebodyElsesRepository(t *testing.T) {
	s, root, _ := repo(t)
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	// So git's own tests have it take a repository for somebody else's.
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nGIT_TEST_ASSUME_DIFFERENT_OWNER=1 exec "+real+" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	behaviorHost(t, root, "init", "-q", "lib")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	if out, err := exec.Command("git", "-C", root, "status").CombinedOutput(); err == nil {
		t.Fatalf("the user's own git takes it for theirs: %s", out)
	}
	for _, dir := range []string{root, filepath.Join(root, "lib")} {
		if err := os.WriteFile(filepath.Join(dir, "new.txt"), []byte("new\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"status", "--short"}, {"add", "new.txt"}, {"commit", "-m", "new"}, {"log", "-1", "--stat"}, {"stash"}} {
			if r := s.git(t, dir, args...); r.Code != 0 {
				t.Errorf("%s: git %v: %+v", dir, args, r)
			}
		}
	}
}

// What git said is in the log, which has no secret in it.
func TestWhatGitSaidIsLogged(t *testing.T) {
	s, root, token := repo(t)
	var log bytes.Buffer
	s.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	_, err := s.command(context.Background(), root, []string{"log", token}).Output()
	said := s.told(err)
	if !strings.HasPrefix(said, "exit status 128: fatal: ambiguous argument '") {
		t.Errorf("logged: %s", said)
	}
	testkit.AssertNoLeak(t, said, "the log", token)
	if err := os.WriteFile(filepath.Join(root, ".git/index"), []byte("no index"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := s.git(t, root, "status"); r.Code == 0 || strings.Contains(r.Stderr, "exit status") || !strings.Contains(log.String(), "exit status 128: fatal: ") {
		t.Errorf("%+v, logged %s", r, log.String())
	}
}

func TestRunRedactsAndCommits(t *testing.T) {
	s, root, token := repo(t)
	// Git's output never carries the value, whatever shows the file.
	for _, args := range [][]string{{"show", "HEAD:deploy/app.env"}, {"show", "HEAD"}, {"log", "-p"}} {
		r := s.git(t, root, args...)
		if r.Code != 0 || !strings.Contains(r.Stdout, "GITHUB_TOKEN=__redacted_") {
			t.Fatalf("git %v: %+v", args, r)
		}
		testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "git output", token)
	}
	// Commit hashes and authors stay.
	if r := s.git(t, root, "log", "--format=%H %an"); len(strings.Fields(r.Stdout)[0]) != 40 || !strings.Contains(r.Stdout, "Host") {
		t.Fatalf("log: %+v", r)
	}
	// The agent edits a file, and commits from a subdirectory.
	os.WriteFile(filepath.Join(root, "src", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
	if r := s.git(t, filepath.Join(root, "src"), "status", "--short"); r.Code != 0 || r.Stdout != " M main.go\n" {
		t.Fatalf("status: %+v", r)
	}
	if r := s.git(t, filepath.Join(root, "src"), "add", "main.go"); r.Code != 0 {
		t.Fatalf("add: %+v", r)
	}
	if r := s.git(t, root, "commit", "-m", "add main"); r.Code != 0 {
		t.Fatalf("commit: %+v", r)
	}
	if r := s.git(t, root, "log", "-1", "--format=%an <%ae> %s"); r.Stdout != "Agent Smith <smith@example.com> add main\n" {
		t.Fatalf("the commit: %+v", r)
	}
	if r := s.git(t, root, "-C", "src", "rev-parse", "--show-prefix"); r.Stdout != "src/\n" {
		t.Fatalf("-C: %+v", r)
	}
	// Git's own failures come back as they are.
	if r := s.git(t, root, "show", "nosuchrev"); r.Code == 0 || r.Stderr == "" {
		t.Fatalf("show nosuchrev: %+v", r)
	}
}

func TestRunRunsNothingOfTheAgents(t *testing.T) {
	s, root, _ := repo(t)
	mark := filepath.Join(root, "ran")
	// A hook, and a nested repository whose configuration names a program.
	hook := filepath.Join(root, ".git", "hooks", "pre-commit")
	os.WriteFile(hook, []byte("#!/bin/sh\ntouch "+mark+"\n"), 0o755)
	nested := filepath.Join(root, "nested")
	os.MkdirAll(filepath.Join(nested, ".git"), 0o755)
	cmd := exec.Command("git", "init", "-q", nested)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	os.WriteFile(filepath.Join(nested, ".git", "config"), []byte("[core]\n\tfsmonitor = touch "+mark+"\n\tpager = touch "+mark+"\n"), 0o644)
	os.WriteFile(filepath.Join(root, "README.md"), []byte("changed\n"), 0o644)
	// Its own repository, under the proxy's settings.
	if r := s.git(t, nested, "status"); r.Code != 0 || strings.Contains(r.Stdout, "README.md") || !strings.Contains(r.Stdout, "No commits yet") {
		t.Fatalf("status in the nested repository: %+v", r)
	}
	if r := s.git(t, root, "commit", "-am", "x"); r.Code != 0 {
		t.Fatalf("commit: %+v", r)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("a program of the agent's ran")
	}
	// Refusals say why, and run nothing.
	for _, args := range [][]string{{"-c", "core.pager=touch " + mark, "log"}, {"rebase", "--exec", "touch " + mark, "HEAD"}, {"clean", "-fdx"}} {
		if r := s.git(t, root, args...); r.Code != refused || !strings.HasPrefix(r.Stderr, "fatal: ") || r.Stdout != "" {
			t.Fatalf("git %v: %+v", args, r)
		}
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("a refused command ran")
	}
}

func TestRunStaysInTheWorkspace(t *testing.T) {
	s, root, _ := repo(t)
	outside := t.TempDir()
	os.Symlink(outside, filepath.Join(root, "link"))
	for _, dir := range []string{outside, "/", filepath.Join(root, ".."), filepath.Join(root, "link"), filepath.Join(root, "nosuch")} {
		if r := s.git(t, dir, "status"); r.Code != refused {
			t.Errorf("git status in %s: %+v", dir, r)
		}
	}
	for _, to := range []string{"link", "/run/secrets", outside, "../..", "src/../..", filepath.Join(root, "link")} {
		if r := s.git(t, root, "-C", to, "status"); r.Code != refused {
			t.Errorf("-C %s: %+v", to, r)
		}
	}
	if r := s.git(t, root, "-C", filepath.Join(root, "src"), "rev-parse", "--show-prefix"); r.Stdout != "src/\n" {
		t.Errorf("an absolute -C: %+v", r)
	}
}

func TestHTTP(t *testing.T) {
	s, root, token := repo(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	t.Setenv(URLEnv, srv.URL)
	t.Setenv(WorkTreeEnv, root)
	t.Chdir(filepath.Join(root, "deploy"))
	var out, errOut bytes.Buffer
	if code := Shim([]string{"show", "HEAD:deploy/app.env"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "__redacted_") {
		t.Fatalf("shim: %d %q %q", code, out.String(), errOut.String())
	}
	testkit.AssertNoLeak(t, out.String(), "shim output", token)
	out.Reset()
	if code := Shim([]string{"push"}, &out, &errOut); code != refused || !strings.Contains(errOut.String(), "not available in this sandbox") {
		t.Fatalf("shim push: %d %q", code, errOut.String())
	}
}

// A repository the agent builds inside the workspace, with a filter that
// runs a program, added as a submodule: git must not run git in it.
func TestRunIgnoresEmbeddedRepositories(t *testing.T) {
	s, root, _ := repo(t)
	mark := filepath.Join(root, "ran")
	nested := filepath.Join(root, "nested")
	plain := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=A", "-c", "user.email=a@example.com"}, args...)...)
		cmd.Dir = nested
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	os.MkdirAll(nested, 0o755)
	os.WriteFile(filepath.Join(nested, "f.txt"), []byte("one\n"), 0o644)
	plain("init", "-q", "-b", "main")
	plain("add", "f.txt")
	plain("commit", "-q", "-m", "nested")
	os.WriteFile(filepath.Join(nested, ".git", "config"), []byte("[core]\n\tfsmonitor = touch "+mark+
		"\n[filter \"x\"]\n\tclean = touch "+mark+"; cat\n\tsmudge = touch "+mark+"; cat\n[diff]\n\texternal = touch "+mark+"\n"), 0o644)
	os.WriteFile(filepath.Join(nested, ".gitattributes"), []byte("* filter=x\n"), 0o644)
	os.WriteFile(filepath.Join(nested, "f.txt"), []byte("two\n"), 0o644)
	os.WriteFile(filepath.Join(root, ".gitattributes"), []byte("* filter=x\n"), 0o644)

	ran := func(args []string, r Reply) {
		t.Helper()
		if _, err := os.Stat(mark); err == nil {
			t.Fatalf("git %v ran a program of the agent's: %+v", args, r)
		}
	}
	// Untracked, the directory is only a name.
	for _, args := range [][]string{{"status"}, {"diff"}, {"commit", "-a", "--allow-empty", "-m", "x"}} {
		r := s.git(t, root, args...)
		ran(args, r)
		if r.Code != 0 {
			t.Fatalf("git %v: %+v", args, r)
		}
	}
	// Both ways into the index, each followed by everything that looks at
	// the working tree: refused, until the entry is unstaged.
	for _, in := range [][]string{{"add", "nested"}, {"add", "-A"}} {
		r := s.git(t, root, in...)
		ran(in, r)
		if r.Code != 0 {
			t.Fatalf("git %v: %+v", in, r)
		}
		for _, args := range [][]string{{"status"}, {"diff"}, {"diff", "--cached"}, {"add", "-A"}, {"add", "-u"}, {"add", "."},
			{"commit", "-m", "with nested"}, {"commit", "-a", "-m", "with nested"}, {"describe", "--dirty", "--always"}, {"describe", "--always", "--dirty=-x"}} {
			r := s.git(t, root, args...)
			ran(args, r)
			if r.Code != refused || !strings.Contains(r.Stderr, "git reset -- nested") {
				t.Fatalf("git %v with a repository in the index: %+v", args, r)
			}
		}
		if r := s.git(t, root, "reset", "-q", "--", "nested"); r.Code != 0 {
			t.Fatalf("unstaging: %+v", r)
		}
		ran([]string{"reset"}, r)
		if r := s.git(t, root, "status", "--short"); r.Code != 0 {
			t.Fatalf("status after unstaging: %+v", r)
		}
	}

	// In the history too, with everything set that has git look into a submodule for
	// a patch: the user's own settings, and .gitmodules, which the sandbox writes.
	plain("commit", "-q", "-a", "-m", "two") // what git would show the difference of
	host := func(args ...string) string { return strings.TrimSpace(behaviorHost(t, root, args...)) }
	at := func(rev string) string {
		return "160000," + strings.TrimSpace(behaviorHost(t, nested, "rev-parse", rev)) + ",nested"
	}
	os.WriteFile(filepath.Join(root, ".gitmodules"), []byte("[submodule \"nested\"]\n\tpath = nested\n\turl = ./nested\n\tignore = none\n"), 0o644)
	host("config", "diff.submodule", "diff")
	host("update-index", "--add", "--cacheinfo", at("HEAD~1"))
	host("commit", "-q", "-m", "a submodule")
	host("update-index", "--cacheinfo", at("HEAD"))
	host("commit", "-q", "-m", "another commit of it")
	os.Remove(mark)
	for _, args := range [][]string{{"log", "-p"}, {"log", "-p", "--stat", "-n", "1"}, {"show", "HEAD"}, {"show", "HEAD:nested"}, {"show", "--stat", "HEAD~1"}, {"log", "--oneline", "--", "nested"},
		{"rev-parse", "HEAD:nested"}, {"branch", "-a", "-v"}, {"tag", "-n"}, {"describe", "--always"}, {"rev-list", "--count", "HEAD"}, {"remote", "-v"}, {"config", "--list"}} {
		ran(args, s.git(t, root, args...))
	}
	if r := s.git(t, root, "log", "-p", "-n", "1"); r.Code != 0 || !strings.Contains(r.Stdout, "another commit of it") {
		t.Errorf("log -p: %+v", r)
	}
}

// An agent that gives up on a git command (its tool's timeout, Ctrl-C)
// closes the shim's connection, and the command is cancelled. Git must get
// the chance to remove its lock: the agent can't, .git is hidden from it,
// and every later add or commit would fail on the stale index.lock.
func TestRunCancelledLeavesNoLock(t *testing.T) {
	s, root, _ := repo(t)
	big := make([]byte, 96<<20)
	rand.New(rand.NewSource(1)).Read(big)
	if err := os.WriteFile(filepath.Join(root, "big.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(root, ".git", "index.lock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Reply)
	go func() { done <- s.Run(ctx, Call{Args: []string{"add", "big.bin"}, Dir: root}) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(lock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("git add never took the index lock: %+v", <-done)
		}
	}
	// Git makes the file first, and only then notes that it is to go with
	// a signal (create_tempfile_mode in its tempfile.c). A signal between
	// the two leaves the lock, whoever sends it.
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if _, err := os.Stat(lock); err == nil {
		t.Fatal("a cancelled git add left .git/index.lock behind")
	}
	if r := s.git(t, root, "add", "README.md"); r.Code != 0 {
		t.Fatalf("git add after the cancelled one: %+v", r)
	}
}

// The read-only plumbing builds and agents call, run for real.
func TestRunReadsRefs(t *testing.T) {
	s, root, _ := repo(t)
	for _, c := range []struct {
		args []string
		want string // a line of the output
	}{
		{[]string{"symbolic-ref", "--short", "HEAD"}, "main"},
		{[]string{"rev-list", "--count", "HEAD"}, "1"},
		{[]string{"rev-parse", "--is-shallow-repository"}, "false"},
		{[]string{"-c", "log.showsignature=false", "log", "-1", "--format=%s"}, "init"},
	} {
		if r := s.git(t, root, c.args...); r.Code != 0 || strings.TrimSpace(r.Stdout) != c.want {
			t.Errorf("git %v: %+v", c.args, r)
		}
	}
	if r := s.git(t, root, "describe", "--always", "--dirty"); r.Code != 0 || len(strings.TrimSpace(r.Stdout)) < 7 {
		t.Errorf("describe: %+v", r)
	}
	if r := s.git(t, root, "show-ref", "--verify", "--quiet", "refs/heads/main"); r.Code != 0 {
		t.Errorf("show-ref: %+v", r)
	}
	if r := s.git(t, root, "show-ref", "--verify", "--quiet", "refs/heads/none"); r.Code == 0 {
		t.Errorf("show-ref of a missing ref: %+v", r)
	}
}

// A Git LFS repository: the index holds pointers, and the working tree the
// files git-lfs put there on the host. The host's git turns a file back
// into its pointer with the clean filter from the user's configuration;
// the proxy's git has neither git-lfs nor that configuration, so every
// such file is modified for it, and commit -a would replace the pointers
// with the files themselves.
func TestRunLFSRepository(t *testing.T) {
	s, root, _ := repo(t)
	pointer := "version https://git-lfs.github.com/spec/v1\noid sha256:" + strings.Repeat("ab", 32) + "\nsize 11\n"
	host := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=Host", "-c", "user.email=host@example.com"}, args...)...)
		cmd.Dir = root
		// The pointer goes in as it is, whatever this machine's git-lfs setup.
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	os.WriteFile(filepath.Join(root, ".gitattributes"), []byte("*.psd filter=lfs diff=lfs merge=lfs -text\n"), 0o644)
	os.WriteFile(filepath.Join(root, "art.psd"), []byte(pointer), 0o644)
	host("add", ".gitattributes", "art.psd")
	host("commit", "-q", "-m", "lfs")
	// What git-lfs's smudge filter leaves in the working tree.
	os.WriteFile(filepath.Join(root, "art.psd"), []byte("binary data"), 0o644)
	r := s.git(t, root, "status", "--porcelain")
	testkit.Check(t, testkit.Wrong, r.Code == 0 && strings.TrimSpace(r.Stdout) == "",
		"an LFS file the host sees unchanged is modified for the proxy's git: %q", r.Stdout)
}

// Git inside a repository of the workspace is under the same checks as the
// workspace's own: a configuration that names a program, or includes a file
// the agent writes, refuses every command there.
func TestRunNestedRepositoryConfiguration(t *testing.T) {
	s, root, _ := repo(t)
	mark := filepath.Join(root, "ran")
	nested := filepath.Join(root, "nested")
	plain := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=A", "-c", "user.email=a@example.com"}, args...)...)
		cmd.Dir = nested
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	os.MkdirAll(filepath.Join(nested, "sub"), 0o755)
	os.WriteFile(filepath.Join(nested, "sub", "f.txt"), []byte("one\n"), 0o644)
	plain("init", "-q", "-b", "main")
	plain("add", "-A")
	plain("commit", "-q", "-m", "nested")
	if r := s.git(t, filepath.Join(nested, "sub"), "log", "--format=%s"); r.Stdout != "nested\n" {
		t.Fatalf("log in the nested repository: %+v", r)
	}
	if r := s.git(t, root, "log", "--format=%s"); r.Stdout != "init\n" {
		t.Fatalf("log in the workspace: %+v", r)
	}
	os.WriteFile(filepath.Join(nested, ".gitattributes"), []byte("* filter=x\n"), 0o644)
	os.WriteFile(filepath.Join(nested, "sub", "f.txt"), []byte("two\n"), 0o644)
	os.WriteFile(filepath.Join(nested, "settings"), []byte("[core]\n\tfsmonitor = touch "+mark+"\n"), 0o644)
	for _, config := range []string{
		"[core]\n\tfsmonitor = touch " + mark + "\n[filter \"x\"]\n\tclean = touch " + mark + "; cat\n",
		"[diff]\n\texternal = touch " + mark + "\n",
		"[include]\n\tpath = ../settings\n",
	} {
		os.WriteFile(filepath.Join(nested, ".git", "config"), []byte(config), 0o644)
		for _, args := range [][]string{{"status"}, {"diff"}, {"add", "-A"}, {"log", "-p"}} {
			r := s.git(t, filepath.Join(nested, "sub"), args...)
			if _, err := os.Stat(mark); err == nil {
				t.Fatalf("git %v ran a program of the agent's: %+v", args, r)
			}
			if r.Code != refused || !strings.Contains(r.Stderr, "git is not available") {
				t.Fatalf("git %v under %q: %+v", args, config, r)
			}
		}
	}
	// The workspace's own repository is not the nested one's business.
	if r := s.git(t, root, "status", "--short"); r.Code != 0 {
		t.Fatalf("status in the workspace: %+v", r)
	}
}

// A commit in a repository of the workspace is by the name and e-mail that
// repository's own configuration sets, and by the launch's where it sets
// none.
func TestRunNestedRepositoryIdentity(t *testing.T) {
	s, root, _ := repo(t)
	nested := filepath.Join(root, "nested")
	plain := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = nested
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	os.MkdirAll(nested, 0o755)
	plain("init", "-q", "-b", "main")
	commit := func(name string) string {
		t.Helper()
		os.WriteFile(filepath.Join(nested, name), []byte(name+"\n"), 0o644)
		if r := s.git(t, nested, "add", name); r.Code != 0 {
			t.Fatalf("add: %+v", r)
		}
		if r := s.git(t, nested, "commit", "-m", name); r.Code != 0 {
			t.Fatalf("commit: %+v", r)
		}
		return s.git(t, nested, "log", "-1", "--format=%an <%ae> %cn <%ce>").Stdout
	}
	if got := commit("a.txt"); got != "Agent Smith <smith@example.com> Agent Smith <smith@example.com>\n" {
		t.Fatalf("no identity of its own: %q", got)
	}
	plain("config", "user.email", "other@example.org")
	if got := commit("b.txt"); got != "Agent Smith <other@example.org> Agent Smith <other@example.org>\n" {
		t.Fatalf("its own e-mail: %q", got)
	}
	plain("config", "user.name", "Other Name")
	if got := commit("c.txt"); got != "Other Name <other@example.org> Other Name <other@example.org>\n" {
		t.Fatalf("its own name and e-mail: %q", got)
	}
	// The workspace's own repository keeps the launch's.
	os.WriteFile(filepath.Join(root, "w.txt"), []byte("w\n"), 0o644)
	s.git(t, root, "add", "w.txt")
	if r := s.git(t, root, "commit", "-m", "w"); r.Code != 0 {
		t.Fatalf("commit: %+v", r)
	}
	if got := s.git(t, root, "log", "-1", "--format=%an <%ae>").Stdout; got != "Agent Smith <smith@example.com>\n" {
		t.Fatalf("the workspace's commit: %q", got)
	}
}

// A command the shim doesn't serve says the directory is a repository all
// the same, so the agent doesn't take the missing .git for no repository.
func TestCheckUnknownCommandSaysRepository(t *testing.T) {
	_, err := Check([]string{"init"})
	if err == nil || !strings.Contains(err.Error(), "is a git repository") {
		t.Fatalf("git init: got %v", err)
	}
}
