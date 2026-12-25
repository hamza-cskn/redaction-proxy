package gitexec

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

// The attributes of our own come by a common directory of ours, which git knows
// from repositories with several worktrees. Whatever the user's repository is
// like, a command leaves behind what his own git would.
func TestCommandsLeaveWhatGitLeaves(t *testing.T) {
	t.Parallel()
	put := func(p *projected, text string) { p.write(p.real, "a.txt", text) }
	mine := func(p *projected) { put(p, "one\nmine\nthree\n"); p.host("commit", "-q", "-am", "mine") }
	for _, c := range []struct {
		name    string
		prepare func(p *projected)
		run     string // commands of the sandbox's
	}{
		{"branches", nil, "switch -c new;commit --allow-empty -m x;switch side;switch -C main;checkout -b other;branch -m last;branch -m side aside"},
		{"branches that follow others", func(p *projected) {
			p.host("remote", "add", "origin", "https://"+remoteHost+"/repo.git")
			p.host("update-ref", "refs/remotes/origin/feature", "side")
		}, "switch feature;checkout -b mine --track origin/feature;switch -c two --track side"},
		{"HEAD's branch is the one to rebase", nil, "rebase side main;switch side"},
		{"HEAD's branch gets another's name", nil, "branch -M side"},
		{"a branch of another worktree", nil, "switch elsewhere;checkout -B elsewhere;branch -D elsewhere;branch -D main;rebase side elsewhere"},
		{"a merge with a conflict", mine, "merge side;checkout --theirs a.txt;add a.txt;merge --continue"},
		{"a rebase with a conflict", mine, "rebase side;rebase --abort;rebase side;rebase --skip"},
		{"a conflict that git remembers", func(p *projected) { mine(p); p.host("config", "rerere.enabled", "true") }, "merge side;merge --abort"},
		{"picks", nil, "cherry-pick side~1;revert --no-edit HEAD;reset --hard HEAD~1;reset --soft HEAD~1"},
		{"a stash", func(p *projected) { put(p, "one\nmine\nthree\n"); p.write(p.real, "new.txt", "new\n") }, "stash push -u -m x;stash list;stash pop;stash;stash drop"},
		{"packed refs", func(p *projected) { p.host("pack-refs", "--all") }, "switch -c a/b/c;commit --allow-empty -m x;switch main;merge side"},
		{"settings in a file beside the others", func(p *projected) {
			p.write(p.real, ".git/more.config", "[core]\n\tautocrlf = true\n")
			p.host("config", "include.path", "more.config")
		}, "checkout side -- a.txt;switch -f side"},
		{"settings of the worktree", func(p *projected) {
			p.host("config", "extensions.worktreeConfig", "true")
			p.host("config", "--worktree", "core.autocrlf", "true")
		}, "switch side"},
		{"the user's attributes and what he ignores", func(p *projected) {
			p.write(p.real, ".git/info/attributes", "*.txt eol=crlf\n*.gen merge=ours\n")
			p.write(p.real, ".git/info/exclude", "*.log\n")
			p.write(p.real, "x.log", "x\n")
		}, "switch side;add -A;commit --allow-empty -m x"},
		{"a part of the files only", func(p *projected) { p.host("sparse-checkout", "set", "sub") }, "switch side;status;merge main --no-edit"},
		{"an index in two files", func(p *projected) { p.host("update-index", "--split-index"); put(p, "one\nmine\nthree\n") }, "add -A;commit -m x;switch side"},
		{"objects of another repository", func(p *projected) {
			other := p.t.TempDir()
			p.host("clone", "-q", "--bare", ".", other)
			p.host("repack", "-adq")
			p.write(p.real, ".git/objects/info/alternates", other+"/objects\n")
			p.host("repack", "-adlq")
		}, "switch side;merge main --no-edit"},
		{"no log, no info", func(p *projected) {
			os.RemoveAll(filepath.Join(p.real, ".git/logs"))
			os.RemoveAll(filepath.Join(p.real, ".git/info"))
			put(p, "one\nmine\nthree\n")
		}, "commit -am x;switch side"},
		{"the repository of a submodule", func(p *projected) { p.write(p.real, ".git/modules/lib/HEAD", "ref: refs/heads/main\n") }, "switch side;status"},
	} {
		tree := func(prepare func(p *projected)) *projected {
			return newProjected(t, map[string]string{"a.txt": "one\ntwo\nthree\n", "sub/b.txt": "b\n"}, func(p *projected) {
				p.host("switch", "-q", "-c", "side")
				p.write(p.real, "side.txt", "side\n")
				p.host("add", "-A")
				p.host("commit", "-q", "-m", "a file")
				put(p, "one\nside\nthree\n")
				p.host("commit", "-q", "-am", "a line")
				p.host("switch", "-q", "main")
				p.write(p.real, "main.txt", "main\n")
				p.host("add", "-A")
				p.host("commit", "-q", "-m", "another file")
				p.host("worktree", "add", "-q", p.t.TempDir()+"/linked", "-b", "elsewhere")
				if prepare != nil {
					prepare(p)
				}
			})
		}
		ours, users := tree(c.prepare), tree(c.prepare)
		for _, line := range strings.Split(c.run, ";") {
			args := strings.Fields(line)
			got, want := ours.s.git(t, ours.proj, args...), users.asHost(args...)
			if got.Code != want {
				t.Errorf("%s: git %s: %+v; the user's ends with %d", c.name, line, got, want)
			}
			if got, want := ours.state(), users.state(); !slices.Equal(got, want) {
				t.Errorf("%s: after git %s:\n%s\nafter the user's:\n%s", c.name, line, strings.Join(without(got, want), "\n"), strings.Join(without(want, got), "\n"))
				break
			}
		}
	}
}

// Of a repository that has only the last commits, git keeps where they end in a
// file of its own, and deletes that when it has got them all.
func TestPullOfAllTheCommits(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	other := filepath.Join(filepath.Dir(o.bare), "work")
	o.host("clone", "-q", o.bare, other)
	for _, n := range []string{"two", "three", "four"} {
		o.write(other, "n.txt", n+"\n")
		o.host("-C", other, "add", "-A")
		o.host("-C", other, "commit", "-q", "-m", n)
	}
	o.host("-C", other, "push", "-q")
	o.host("fetch", "-q", "--depth", "1", "file://"+o.bare, "+main:refs/remotes/origin/main")
	o.host("reset", "-q", "--hard", "origin/main")
	if got := o.host("log", "--format=%s"); got != "four\n" {
		t.Fatalf("the repository has %q", got)
	}
	if r := o.run("pull", "--unshallow", "origin", "main"); r.Code != 0 {
		t.Fatalf("pull: %+v", r)
	}
	if got := o.host("log", "--format=%s"); got != "four\nthree\ntwo\ninit\n" {
		t.Errorf("the repository has %q", got)
	}
	if _, err := os.Stat(filepath.Join(o.real, ".git/shallow")); err == nil {
		t.Error("git still takes the last commit for the first")
	}
	o.host("fsck", "--strict")
}

// asHost runs a command of the sandbox's with the user's git.
func (p *projected) asHost(args ...string) int {
	cmd := p.s.command(p.t.Context(), p.real, args)
	cmd.Run()
	return cmd.ProcessState.ExitCode()
}

// without returns the lines of a that b doesn't have.
func without(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(l string) bool { return slices.Contains(b, l) })
}

// state is what a repository has: refs by what they hold, the index, the files,
// and what git keeps for a command under way.
func (p *projected) state() []string {
	// A commit's hash has its time in it, and what is named after one as well.
	hash, short := regexp.MustCompile(`\b[0-9a-f]{40}\b`), regexp.MustCompile(`\b[0-9a-f]{7}\b`)
	named := regexp.MustCompile(`^\.git/(?:objects/|sharedindex|logs/refs/stash)`)
	var b strings.Builder
	for _, args := range [][]string{{"for-each-ref", "--format=%(refname) %(tree) %(subject)"}, {"log", "-1", "--format=%D %T %P %s"},
		{"log", "--all", "--format=%T %s", "--author-date-order"}, {"ls-files", "-s"}, {"status", "--porcelain", "-b"}, {"stash", "list"}, {"config", "--local", "-l"}} {
		cmd := p.s.command(p.t.Context(), p.real, args)
		out, err := cmd.Output()
		text := string(out)
		if args[0] == "log" && len(args) > 2 || args[0] == "config" {
			lines := strings.Split(text, "\n")
			slices.Sort(lines)
			text = strings.Join(lines, "\n")
		}
		if args[1] == "-1" { // the parents have other times
			text = hash.ReplaceAllString(text, "#")
		}
		fmt.Fprintf(&b, "%v %v\n%s", args[:2], err, text)
	}
	for _, f := range p.files(".") {
		if fi, err := os.Lstat(filepath.Join(p.real, f)); err != nil || fi.IsDir() || named.MatchString(f) {
			continue
		} else if !strings.HasPrefix(f, ".git") {
			fmt.Fprintf(&b, "%s: %q\n", f, p.read(p.real, f))
		} else {
			fmt.Fprintln(&b, f)
		}
	}
	return strings.Split(short.ReplaceAllString(b.String(), "#"), "\n")
}

// A command that only reads writes nothing into the .git, which can be on a
// disk for reading. A workspace without a .git of its own (a linked worktree or
// a submodule, where it is a file, or a bare repository) has no git here, and
// stays as it is too.
func TestReadingLeavesTheRepositoryAlone(t *testing.T) {
	stamp := func(p *projected) (s string) {
		for _, f := range p.files(".") {
			if fi, err := os.Lstat(filepath.Join(p.real, f)); err == nil {
				s += fmt.Sprintln(f, fi.Size(), fi.ModTime().UnixNano())
			}
		}
		return s
	}
	for name, c := range map[string]struct {
		prepare func(p *projected)
		has     bool
	}{
		"a repository": {nil, true},
		"no info":      {func(p *projected) { os.RemoveAll(filepath.Join(p.real, ".git/info")) }, true},
		"a file": {func(p *projected) {
			os.Rename(filepath.Join(p.real, ".git"), filepath.Join(filepath.Dir(p.real), "elsewhere"))
			p.write(p.real, ".git", "gitdir: ../elsewhere\n")
		}, false},
		"a bare one": {func(p *projected) {
			for _, f := range p.files(".git")[1:] {
				if filepath.Dir(f) == ".git" {
					os.Rename(filepath.Join(p.real, f), filepath.Join(p.real, filepath.Base(f)))
				}
			}
			os.Remove(filepath.Join(p.real, ".git"))
		}, false},
	} {
		dir := t.TempDir()
		p := &projected{t: t, real: filepath.Join(dir, "real"), proj: filepath.Join(dir, "proj")}
		p.init(map[string]string{"a.txt": "a\n"})
		if c.prepare != nil {
			c.prepare(p)
		}
		os.MkdirAll(p.proj, 0o755)
		st, err := store.Open(filepath.Join(dir, "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
		if err != nil {
			t.Fatal(err)
		}
		p.s = New(Config{WorkTree: p.real, Sandbox: p.proj, Log: slog.New(slog.DiscardHandler)}, detect.New(st, detect.Config{}))
		before := stamp(p)
		for _, args := range [][]string{{"status"}, {"diff"}, {"log", "-p"}, {"show"}, {"blame", "a.txt"}, {"ls-files", "-m"}} {
			if r := p.s.git(t, p.proj, args...); (r.Code == 0) != c.has {
				t.Errorf("%s: git %v: %+v", name, args, r)
			}
		}
		if after := stamp(p); after != before {
			t.Errorf("%s: before\n%s\nafter\n%s", name, before, after)
		}
	}
}

// Two sandboxes of one repository at the same time.
func TestTwoSandboxesOfARepository(t *testing.T) {
	const own = "*.txt eol=lf\n"
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	one := newProjected(t, map[string]string{"a.txt": "a\n"}, func(p *projected) {
		p.write(p.real, ".git/info/attributes", own)
		p.host("branch", "side")
	})
	two := &projected{t: t, real: one.real, proj: t.TempDir()}
	two.launch()
	var wg sync.WaitGroup
	for p, args := range map[*projected][][]string{one: {{"status"}, {"diff"}, {"log"}}, two: {{"switch", "side"}, {"switch", "main"}}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				for _, a := range args {
					if r := p.s.git(t, p.proj, a...); r.Code != 0 {
						t.Errorf("git %v: %+v", a, r)
					}
				}
			}
		}()
	}
	wg.Wait()
	if got := one.read(one.real, ".git/info/attributes"); got != own {
		t.Errorf("the user's attributes: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(tmp, "redactproxy-git-*")); len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}
}
