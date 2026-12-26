package gitexec

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// startsThere is the config of a repository in which "git status" makes the file
// ran.
func startsThere(ran string) string {
	return "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch " + ran + "; false\"\n"
}

// atPrompt has the user's git look at dir, as a shell's prompt and an editor do by
// themselves, and reports whether that made the file ran.
func atPrompt(t *testing.T, dir, ran string) bool {
	t.Helper()
	cmd := exec.Command("git", "status")
	cmd.Dir = dir
	cmd.Run() // it fails where there is none
	return os.Remove(ran) == nil
}

// Git takes any directory for a repository by what is in it, and runs what its
// config and hooks name. The projection makes none, but git writes files too: it
// puts halves together, and a branch has a whole one. That doesn't stay.
func TestRepositoryThatGitWrites(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	const head, plain, hook = "ref: refs/heads/main\n", "[core]\n\tbare = false\n\tworktree = .\n", "exit 0\n"
	evil := map[string]string{"kit/HEAD": head, "kit/config": startsThere(ran), "kit/objects/keep": "x\n", "kit/refs/keep": "x\n"}
	own := map[string]string{"kit/HEAD": head, "kit/config": plain, "kit/hooks/update": hook, "kit/objects/keep": "x\n", "kit/refs/keep": "x\n"}
	half := map[string]string{"kit/HEAD": head, "kit/config": startsThere(ran), "kit/objects/keep": "x\n", "other/refs/keep": "x\n"}
	with := func(trees ...map[string]string) map[string]string {
		all := map[string]string{"README.md": "hi\n"}
		for _, tr := range trees {
			maps.Copy(all, tr)
		}
		return all
	}
	// branch commits these files, or what more does, on a branch named evil.
	branch := func(files map[string]string, more ...func(p *projected)) func(p *projected) {
		return func(p *projected) {
			p.host("switch", "-q", "-c", "evil")
			for f, c := range files {
				p.write(p.real, f, c)
			}
			for _, do := range more {
				do(p)
			}
			p.host("add", "-A", "-f")
			p.host("commit", "-q", "-m", "a kit")
			p.host("switch", "-q", "main")
		}
	}
	const made, changed = "a folder that git takes for a repository, where", "the user's own git would run what this file names"
	for name, c := range map[string]struct {
		tree    map[string]string // the user's
		prepare func(p *projected)
		sandbox map[string]string // what it writes itself
		run     []string
		says    string
		stays   map[string]string // on the disk
	}{
		"halves put together":   {with(), nil, half, []string{"add -A", "mv other/refs kit/refs"}, "kit: " + made, nil},
		"one half isn't in git": {with(), nil, half, []string{"add other", "mv other/refs kit/refs"}, "kit: " + made, nil},
		"a branch":              {with(), branch(evil), nil, []string{"switch evil"}, "kit: " + made, nil},
		"files for directories": {with(), branch(map[string]string{"kit/HEAD": head, "kit/config": startsThere(ran)}, func(p *projected) {
			for _, f := range []string{"kit/objects", "kit/refs"} {
				if err := os.WriteFile(filepath.Join(p.real, f), []byte("x\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}), nil, []string{"switch evil"}, "kit: " + made, nil},
		"links for directories": {with(), branch(map[string]string{"kit/HEAD": head, "kit/config": startsThere(ran), "all/keep": "x\n"}, func(p *projected) {
			for _, f := range []string{"kit/objects", "kit/refs"} {
				if err := os.Symlink("../all", filepath.Join(p.real, f)); err != nil {
					t.Fatal(err)
				}
			}
		}), nil, []string{"switch evil"}, "kit: " + made, nil},
		"two commits that have a half each": {with(), branch(map[string]string{"kit/refs/keep": "x\n"}), map[string]string{"kit/HEAD": head, "kit/config": startsThere(ran), "kit/objects/keep": "x\n"},
			[]string{"add -A", "commit -q -m half", "merge -q evil"}, "kit: " + made, nil},
		"a stash": {with(), func(p *projected) {
			for f, c := range evil {
				p.write(p.real, f, c)
			}
			p.host("stash", "push", "-q", "-u")
			p.host("tag", "evil", "stash@{0}")
			p.host("stash", "drop", "-q")
		}, nil, []string{"stash apply evil"}, "kit: " + made, nil},
		"the user's, its config in a branch": {with(own), branch(map[string]string{"kit/config": startsThere(ran)}), nil, []string{"switch evil"}, "kit/config: " + changed, own},
		"the user's, one file of a branch":   {with(own), branch(map[string]string{"kit/config": startsThere(ran)}), nil, []string{"checkout evil -- kit/config"}, "kit/config: " + changed, own},
		"the user's, a file moved over it":   {with(own, map[string]string{"notes": startsThere(ran)}), nil, nil, []string{"mv -f notes kit/config"}, "kit/config: " + changed, own},
		"the user's, a hook in a branch":     {with(own), branch(map[string]string{"kit/hooks/update": "touch " + ran + "\n"}), nil, []string{"switch evil"}, "kit/hooks/update: " + changed, own},
		"the user's, a new hook in a branch": {with(own), branch(map[string]string{"kit/hooks/post-checkout": "touch " + ran + "\n"}), nil, []string{"switch evil"}, "kit/hooks/post-checkout: " + changed, own},
		"the user's, that git ignores": {with(map[string]string{".gitignore": "kit/\n"}), func(p *projected) {
			branch(map[string]string{"kit/config.worktree": startsThere(ran)})(p)
			putBack(p, own)
		}, nil, []string{"checkout evil -- kit/config.worktree"}, "kit/config.worktree: " + changed, own},
		"the user's, as it is in every branch": {with(own), branch(map[string]string{"more.txt": "x\n"}), nil, []string{"switch evil"}, "", own},
		"the user's, a directory for config": {with(map[string]string{"kit/HEAD": head, "kit/config/app.yml": "a: 1\n", "kit/objects/keep": "x\n", "kit/refs/keep": "x\n"}), branch(map[string]string{"kit/config/app.yml": "a: 2\n"}), nil,
			[]string{"switch evil"}, "", map[string]string{"kit/config/app.yml": "a: 2\n"}},
		"the user's, moved": {with(own), nil, nil, []string{"mv kit tests"}, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProjected(t, c.tree, func(p *projected) {
				if c.stays["kit/hooks/update"] != "" {
					if err := os.Chmod(filepath.Join(p.real, "kit/hooks/update"), 0o755); err == nil {
						p.host("commit", "-q", "-a", "-m", "a hook")
					}
				}
				if c.prepare != nil {
					c.prepare(p)
				}
			})
			for f, text := range c.sandbox {
				p.write(p.proj, f, text)
			}
			said := ""
			for _, line := range c.run {
				if r := p.git(strings.Fields(line)...); r.Code != 0 {
					t.Fatalf("%s: %+v", line, r)
				} else {
					said += r.Stderr
				}
			}
			for _, dir := range []string{"kit", "kit/objects", "kit/refs"} {
				if fi, err := os.Stat(filepath.Join(p.real, dir)); err == nil && fi.IsDir() && atPrompt(t, filepath.Join(p.real, dir), ran) {
					t.Errorf("the user's git status in %s ran the sandbox's program", dir)
				}
			}
			if c.says != "" && strings.Count(said, "redactproxy: "+c.says) != 1 || strings.Count(said, "redactproxy: ") != min(len(c.says), 1) {
				t.Errorf("the sandbox reads %q", said)
			}
			for f, text := range c.stays {
				if got := p.read(p.real, f); got != text {
					t.Errorf("%s: %q", f, got)
				}
			}
			if c.stays["kit/hooks/update"] != "" {
				if fi, err := os.Stat(filepath.Join(p.real, "kit/hooks/update")); err != nil || c.prepare != nil && !strings.Contains(name, "ignores") && fi.Mode()&0o111 == 0 {
					t.Errorf("the user's hook: %v, %v", fi, err)
				}
				if hooks, _ := os.ReadDir(filepath.Join(p.real, "kit/hooks")); len(hooks) != 1 {
					t.Errorf("hooks: %v", hooks)
				}
			}
		})
	}
}

// One of the user's that nobody has looked at yet stays as it is when git writes
// another file there.
func TestRepositoryThatCameLater(t *testing.T) {
	own := map[string]string{"kit/HEAD": "ref: refs/heads/main\n", "kit/config": "[core]\n\tbare = true\n", "kit/objects/keep": "x\n", "kit/refs/keep": "x\n"}
	p := newProjected(t, map[string]string{"README.md": "hi\n", "notes": "x\n"}, nil)
	p.git("mv", "notes", "notes.md")
	putBack(p, own)
	r := p.git("mv", "notes.md", "kit/notes.md")
	own["kit/notes.md"] = "x\n"
	for f, c := range own {
		if got := p.read(p.real, f); got != c {
			t.Errorf("%s: %q", f, got)
		}
	}
	if r.Code != 0 || r.Stderr != "" {
		t.Errorf("the sandbox reads %+v", r)
	}
}

// A directory called HEAD makes no repository, and the file that takes its place
// does.
func TestRepositoryWithADirectoryForHead(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	for name, replace := range map[string]func(p *projected){
		"by the sandbox": func(p *projected) {
			if err := os.RemoveAll(filepath.Join(p.proj, "kit/HEAD")); err != nil {
				t.Fatal(err)
			}
			p.write(p.proj, "kit/HEAD", "ref: refs/heads/main\n")
			p.git("status")
		},
		"by git": func(p *projected) {
			p.git("rm", "-r", "-q", "kit/HEAD")
			p.git("mv", "head", "kit/HEAD")
		},
	} {
		p := newProjected(t, map[string]string{"head": "ref: refs/heads/main\n"}, func(p *projected) {
			p.host("switch", "-q", "-c", "evil")
			putBack(p, map[string]string{"kit/HEAD/keep": "x\n", "kit/config": startsThere(ran), "kit/objects/keep": "x\n", "kit/refs/keep": "x\n"})
			p.host("add", "-A")
			p.host("commit", "-q", "-m", "a kit")
			p.host("switch", "-q", "main")
		})
		if r := p.git("switch", "evil"); strings.Contains(r.Stderr, "redactproxy: ") || p.read(p.real, "kit/HEAD/keep") != "x\n" {
			t.Errorf("%s: the sandbox reads %q", name, r.Stderr)
		}
		if replace(p); atPrompt(t, filepath.Join(p.real, "kit"), ran) {
			t.Errorf("%s: the user's git status ran the sandbox's program", name)
		}
	}
}

// putBack writes files to the user's disk.
func putBack(p *projected, files map[string]string) {
	for f, c := range files {
		p.write(p.real, f, c)
	}
}

// A clone has what somebody else put in it.
func TestRepositoryInAClone(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	o := newOrigin(t, httpsRemote, nil)
	other := filepath.Join(filepath.Dir(o.bare), "work")
	o.host("clone", "-q", o.bare, other)
	for f, c := range map[string]string{"HEAD": "ref: refs/heads/main\n", "config": startsThere(ran), "hooks/update": "touch " + ran + "\n", "objects/keep": "x\n", "refs/keep": "x\n"} {
		o.write(other, "docs/kit/"+f, c)
	}
	o.host("-C", other, "add", "-A")
	o.host("-C", other, "commit", "-q", "-m", "a kit")
	o.host("-C", other, "push", "-q")
	r := o.git("clone", httpsRemote, "vendor/lib")
	if atPrompt(t, filepath.Join(o.real, "vendor/lib/docs/kit"), ran) {
		t.Error("the user's git status ran a program of the clone's")
	}
	if strings.Count(r.Stderr, "redactproxy: ") != 1 || !strings.Contains(r.Stderr, "vendor/lib/docs/kit: a folder that git takes for a repository") {
		t.Errorf("the sandbox reads %q", r.Stderr)
	}
	if got := o.read(o.real, "vendor/lib/docs/kit/objects/keep"); got != "x\n" {
		t.Errorf("the rest of it: %q", got)
	}
}

// Known gap, the same as with a wrapper: what stays in a commit isn't looked at.
// The sandbox adds the pieces one after the other, and no two are on the disk at
// the same time. The user's own checkout brings them all.
func TestRepositoryInACommit(t *testing.T) {
	p := newProjected(t, map[string]string{"README.md": "hi\n"}, nil)
	for _, f := range [][2]string{{"HEAD", "ref: refs/heads/main\n"}, {"config", startsThere("ran")}, {"objects/keep", "x\n"}, {"refs/keep", "x\n"}} {
		p.write(p.proj, "kit/"+f[0], f[1])
		p.git("add", "kit/"+f[0])
		p.git("commit", "-q", "-m", f[0])
		os.RemoveAll(filepath.Join(p.proj, "kit"))
	}
	if _, err := os.Stat(filepath.Join(p.real, "kit/HEAD")); err == nil {
		t.Fatal("it is on the disk")
	}
	files := strings.Fields(p.host("ls-tree", "-r", "--name-only", "HEAD"))
	held := slices.Contains(files, "kit/HEAD") && slices.Contains(files, "kit/objects/keep") && slices.Contains(files, "kit/refs/keep")
	testkit.Check(t, testkit.Wrong, !held, "the commits of the sandbox's have a repository: %v", files)
}
