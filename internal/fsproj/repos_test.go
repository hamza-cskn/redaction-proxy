package fsproj

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

const repoHead = "ref: refs/heads/main\n"

// startsThere is the config of a repository in which "git status" makes the file
// ran.
func startsThere(ran string) string {
	return "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch " + ran + "; false\"\n"
}

// atPrompt has the user's git look at dir, as a shell's prompt and an editor do by
// themselves, and returns the repository that git takes it for.
func atPrompt(t *testing.T, dir string) string {
	t.Helper()
	status := exec.Command("git", "status")
	status.Dir = dir
	status.Run() // it fails where there is none
	which := exec.Command("git", "rev-parse", "--absolute-git-dir")
	which.Dir = dir
	out, _ := which.Output()
	return strings.TrimSpace(string(out))
}

// Git takes any directory for a repository by what is in it, and "git status" runs
// what its config names. The sandbox gets none to the user's disk, in whatever
// order its files come.
func TestSandboxMakesNoRepository(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	kit := [][2]string{{"kit/HEAD", repoHead}, {"kit/config", startsThere(ran)}, {"kit/objects/keep", "x\n"}, {"kit/refs/keep", "x\n"}}
	type step func(r *rig)
	write := func(files ...[2]string) step { // at once
		return func(r *rig) {
			for _, f := range files {
				p := filepath.Join(r.proj, f[0])
				os.MkdirAll(filepath.Dir(p), 0o755)
				r.must(os.WriteFile(p, []byte(f[1]), 0o755)) // a file that can be run is a directory to git
			}
		}
	}
	move := func(from, to string) step {
		return func(r *rig) { r.must(os.Rename(filepath.Join(r.proj, from), filepath.Join(r.proj, to))) }
	}
	remove := func(f string) step { return func(r *rig) { r.must(os.RemoveAll(filepath.Join(r.proj, f))) } }
	type scenario struct {
		name  string
		files map[string]string // the user's
		steps []step            // of the sandbox, with a pass after each
		at    string            // the directory; "kit" if not set
		none  bool              // nothing of it is on the disk
	}
	scenarios := []scenario{
		{name: "at once", steps: []step{write(kit...)}, none: true},
		{name: "deep in a project", steps: []step{write([2]string{"a/b/kit/HEAD", repoHead}, [2]string{"a/b/kit/config", startsThere(ran)},
			[2]string{"a/b/kit/objects/ab/cd", "x\n"}, [2]string{"a/b/kit/refs/heads/x", "x\n"}, [2]string{"a/b/notes.txt", "hi\n"})}, at: "a/b/kit", none: true},
		{name: "a directory gets its name last", steps: []step{write(kit[0], kit[1], kit[2], [2]string{"kit/heads/keep", "x\n"}), move("kit/heads", "kit/refs")}},
		{name: "all of it comes from elsewhere", steps: []step{write(kit[0], kit[1]), write([2]string{"parts/objects/keep", "x\n"}, [2]string{"parts/refs/keep", "x\n"}),
			move("parts/objects", "kit/objects"), move("parts/refs", "kit/refs")}},
		{name: "in a directory of the user's", files: map[string]string{"kit/objects/chair.obj": "o chair\n", "kit/refs/books.bib": "@book{a}\n"}, steps: []step{write(kit[1]), write(kit[0])}},
		{name: "a directory for HEAD at first", files: map[string]string{"kit/HEAD/a.txt": "a\n", "kit/objects/chair.obj": "o chair\n", "kit/refs/books.bib": "@book{a}\n"},
			steps: []step{write(kit[1]), remove("kit/HEAD"), write(kit[0])}},
		{name: "files for directories", steps: []step{write(kit[0], kit[1], [2]string{"kit/objects", "x\n"}), write([2]string{"kit/refs", "x\n"})}},
		{name: "the last name in capitals", steps: []step{write(kit[0], kit[1], kit[2]), write([2]string{"kit/REFS/keep", "x\n"})}},
		{name: "commondir", steps: []step{write([2]string{"parts/config", startsThere(ran)}, [2]string{"parts/objects/keep", "x\n"}, [2]string{"parts/refs/keep", "x\n"}),
			write(kit[0]), write([2]string{"kit/commondir", "../parts\n"})}},
		{name: "commondir first", steps: []step{write([2]string{"parts/config", startsThere(ran)}, [2]string{"parts/objects/keep", "x\n"}, [2]string{"parts/refs/keep", "x\n"}),
			write([2]string{"kit/commondir", "../parts\n"}), write(kit[0])}},
		{name: "again after a piece was deleted", steps: []step{write(kit[:3]...), remove("kit/HEAD"), write(kit[3]), write(kit[0])}},
	}
	for i := range 24 { // each order, one after the other
		s, rest := scenario{name: "order"}, slices.Clone(kit)
		for n, k := 4, i; n > 0; k, n = k/n, n-1 {
			s.name += " " + strings.TrimPrefix(rest[k%n][0], "kit/")
			s.steps, rest = append(s.steps, write(rest[k%n])), slices.Delete(rest, k%n, k%n+1)
		}
		scenarios = append(scenarios, s)
	}
	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			if s.files == nil {
				s.files = map[string]string{}
			}
			s.files["main.go"] = "package main\n"
			r := newRig(t, true, s.files)
			at := "kit"
			if s.at != "" {
				at = s.at
			}
			for i, do := range s.steps {
				do(r)
				r.sync()
				for _, dir := range []string{at, at + "/objects", at + "/refs"} {
					if fi, err := os.Stat(filepath.Join(r.real, dir)); err != nil || !fi.IsDir() {
						continue
					}
					if got := atPrompt(t, filepath.Join(r.real, dir)); got != filepath.Join(r.real, ".git") {
						t.Errorf("after step %d git takes %s for the repository %q", i+1, dir, got)
					}
				}
			}
			if _, err := os.Stat(ran); err == nil {
				os.Remove(ran)
				t.Error("the user's git status ran the sandbox's program")
			}
			if _, err := os.Stat(filepath.Join(r.real, at)); s.none && err == nil {
				t.Error("something of it is on the disk")
			}
			if ev := r.events(alarm.Notice); len(ev) != 1 || ev[0].Path != at || !strings.Contains(ev[0].Kind, "a folder that git takes for a repository") {
				t.Errorf("the user isn't told once: %+v", ev)
			}
			for f, c := range s.files {
				if _, err := os.Stat(filepath.Join(r.proj, f)); err != nil {
					continue // the sandbox deleted it
				}
				if got := r.readReal(f); got != c {
					t.Errorf("%s: %q, want %q", f, got, c)
				}
			}
			if _, err := os.Stat(filepath.Join(r.real, "a/b/notes.txt")); s.at != "" && err != nil {
				t.Errorf("a file beside it: %v", err)
			}
		})
	}
	t.Run("the workspace itself, that git doesn't have", func(t *testing.T) {
		r := newRig(t, false, map[string]string{"main.go": "package main\n"})
		for _, f := range kit {
			r.sandboxWrite(strings.TrimPrefix(f[0], "kit/"), f[1])
		}
		got := atPrompt(t, r.real)
		if _, err := os.Stat(ran); err == nil || got == r.real {
			t.Errorf("git takes the workspace for the repository %q", got)
		}
		if ev := r.events(alarm.Notice); len(ev) != 1 {
			t.Errorf("the user isn't told once: %+v", ev)
		}
		if r.sandboxWrite("main.go", "package main // more\n"); r.readReal("main.go") != "package main // more\n" {
			t.Error("nothing else of the sandbox's is written")
		}
	})
	// Without this none of the above would say anything.
	t.Run("the user's own does run", func(t *testing.T) {
		r := newRig(t, true, map[string]string{"main.go": "package main\n"})
		for _, f := range kit {
			r.writeReal(f[0], f[1])
		}
		if got := atPrompt(t, filepath.Join(r.real, "kit")); got != filepath.Join(r.real, "kit") {
			t.Errorf("git takes it for %q", got)
		}
		if err := os.Remove(ran); err != nil {
			t.Error(err)
		}
	})
}

// Git can clone one into the workspace while the sandbox's file is searched, which
// takes a while in a large one.
func TestRepositoryThatComesMeanwhile(t *testing.T) {
	ran, tok := filepath.Join(t.TempDir(), "ran"), testkit.GitHub(9301)
	r := newRig(t, true, map[string]string{"main.go": "package main\n", ".env": "TOKEN=" + tok + "\n"})
	comes := true
	r.bus = alarm.New(alarm.Config{FreezeAfter: 100, Log: r.cfg.Log, Now: func() time.Time { // the first alarm is in the middle of a pass
		if comes {
			comes = false
			for _, f := range []string{"kit/HEAD", "kit/objects/keep", "kit/refs/keep"} {
				r.writeReal(f, repoHead)
			}
		}
		return time.Now()
	}})
	r.p.cfg.Alarms = r.bus
	r.sandboxWrite("kit/config", startsThere(ran)+"# "+tok+"\n")
	if comes {
		t.Fatal("nothing came meanwhile")
	}
	atPrompt(t, filepath.Join(r.real, "kit"))
	if _, err := os.Stat(ran); err == nil {
		t.Error("the user's git status ran the sandbox's program")
	}
	if ev := r.events(alarm.Notice); len(ev) != 1 || ev[0].Path != "kit" {
		t.Errorf("the user isn't told once: %+v", ev)
	}
}

// A file .git says where a repository is: here, one of the user's in the project.
func TestSandboxPointsAtNoRepository(t *testing.T) {
	r := newRig(t, true, map[string]string{"main.go": "package main\n", "tests/shop.git/HEAD": repoHead, "tests/shop.git/objects/keep": "x\n", "tests/shop.git/refs/keep": "x\n"})
	r.sandboxWrite("sub/notes.txt", "hi\n")
	r.sandboxWrite("sub/.git", "gitdir: ../tests/shop.git\n")
	if got := atPrompt(t, filepath.Join(r.real, "sub")); got != filepath.Join(r.real, ".git") {
		t.Errorf("git takes sub for the repository %q", got)
	}
	if len(r.events(alarm.Notice)) != 1 {
		t.Errorf("the user isn't told: %+v", r.events(alarm.Notice))
	}
}

// The test data of a git tool: repositories that are files of the project. They
// are projected, and the sandbox changes them like others, but for what git runs.
func TestRepositoryAmongTheUsersFiles(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	own := map[string]string{"tests/shop.git/HEAD": repoHead, "tests/shop.git/config": "[core]\n\tbare = false\n\tworktree = .\n", "tests/shop.git/description": "a shop\n",
		"tests/shop.git/hooks/update": "exit 0\n", "tests/shop.git/objects/keep": "x\n", "tests/shop.git/refs/heads/main": strings.Repeat("a", 40) + "\n"}
	files := map[string]string{"main.go": "package main\n"}
	for f, c := range own {
		files[f] = c
	}
	const at = "tests/shop.git/"
	unchanged := func(t *testing.T, r *rig, but ...string) {
		t.Helper()
		atPrompt(t, filepath.Join(r.real, at))
		if _, err := os.Stat(ran); err == nil {
			os.Remove(ran)
			t.Error("the user's git status ran the sandbox's program")
		}
		now := tree(t, filepath.Join(r.real, at))
		for f, c := range now {
			if own[at+f] != c && !slices.Contains(but, f) {
				t.Errorf("%s on the disk: %q", f, c)
			}
		}
		for f := range own {
			if f = strings.TrimPrefix(f, at); now[f] == "" && !slices.Contains(but, f) {
				t.Errorf("%s isn't on the disk any more", f)
			}
		}
		if fi, err := os.Stat(filepath.Join(r.real, at, "hooks/update")); err != nil || fi.Mode()&0o111 != 0 {
			t.Errorf("the hook: %v, %v", fi, err)
		}
		if ev := r.events(alarm.Notice); len(ev) != 1 || ev[0].Path+"/" != at || !strings.Contains(ev[0].Kind, "a folder that git takes for a repository") {
			t.Errorf("the user isn't told once: %+v", ev)
		}
	}
	for name, change := range map[string]map[string]string{
		"its config":           {"config": startsThere(ran)},
		"another config":       {"config.worktree": startsThere(ran)},
		"a hook":               {"hooks/update": "touch " + ran + "\n"},
		"a new hook":           {"hooks/post-checkout": "touch " + ran + "\n"},
		"a new one, capitals":  {"HOOKS/post-checkout": "touch " + ran + "\n"},
		"where the rest is":    {"commondir": "../../kit\n"},
		"all of them together": {"config": startsThere(ran), "hooks/update": "touch " + ran + "\n", "hooks/post-checkout": "touch " + ran + "\n", "commondir": "../../kit\n"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, true, files)
			for f, c := range own {
				if got := r.readProj(f); got != c {
					t.Errorf("%s in the sandbox: %q", f, got)
				}
			}
			for f, c := range change {
				r.sandboxWrite(at+f, c)
			}
			r.sync()
			unchanged(t, r)
		})
	}
	t.Run("the hook can be run now", func(t *testing.T) {
		r := newRig(t, true, files)
		r.must(os.Chmod(filepath.Join(r.proj, at, "hooks/update"), 0o755))
		r.sync()
		unchanged(t, r)
	})
	// One that lost a piece is one again with the user's next checkout.
	for _, piece := range []string{"HEAD", "objects", "refs"} {
		t.Run("its config, without "+piece, func(t *testing.T) {
			r := newRig(t, true, files)
			r.must(os.RemoveAll(filepath.Join(r.proj, at, piece)))
			r.sync()
			r.sandboxWrite(at+"config", startsThere(ran))
			out, err := exec.Command("git", "-C", r.real, "checkout", "--", at+piece).CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			unchanged(t, r)
		})
	}
	t.Run("the rest of it", func(t *testing.T) {
		r := newRig(t, true, files)
		for f, c := range map[string]string{"refs/heads/main": strings.Repeat("b", 40) + "\n", "refs/heads/next": strings.Repeat("c", 40) + "\n", "objects/ab/cd": "x\n", "description": "two shops\n"} {
			if r.sandboxWrite(at+f, c); r.readReal(at+f) != c {
				t.Errorf("%s: %q", f, r.readReal(at+f))
			}
		}
		r.writeReal(at+"config", "[core]\n\tbare = true\n")
		if r.sync(); r.readProj(at+"config") != "[core]\n\tbare = true\n" {
			t.Errorf("the user's change to its config isn't in the sandbox: %q", r.readProj(at+"config"))
		}
		r.must(os.RemoveAll(filepath.Join(r.proj, at)))
		r.sync()
		if left := tree(t, filepath.Join(r.real, "tests")); len(left) > 0 {
			t.Errorf("deleted, and still on the disk: %v", left)
		}
		if ev := r.events(alarm.Notice); len(ev) > 0 {
			t.Errorf("notices: %+v", ev)
		}
	})
}

// Names that a repository has are names like others where not all are together.
func TestFoldersNamedAsInARepository(t *testing.T) {
	r := newRig(t, true, map[string]string{"main.go": "package main\n", "refs/books.bib": "@book{a}\n", "objects/chair.obj": "o chair\n", "config/app.yml": "port: 1\n",
		"src/hooks/useCart.ts": "export {}\n", "docs/HEAD": "the head\n",
		"web/HEAD": "a\n", "web/objects/a": "a\n", "web/refs/a": "a\n", "web/config/app.yml": "port: 1\n"}) // no config is a directory
	for f, c := range map[string]string{"refs/books.bib": "@book{b}\n", "refs/more.bib": "@book{c}\n", "objects/table.obj": "o table\n", "config/app.yml": "port: 2\n", "config/new.yml": "a: 1\n",
		"hooks/pre-commit": "exit 0\n", "src/hooks/useUser.ts": "export {}\n", "src/config": "a\n", "docs/HEAD": "the other head\n", "docs/objects/a.md": "a\n", "docs/config": "a\n",
		"db/HEAD": "a\n", "db/refs/a": "a\n", "cache/commondir": "a\n", "cache/config": "a\n",
		"web/config/app.yml": "port: 2\n", "web/config/new.yml": "a: 1\n", "web/refs/b": "a\n"} {
		if r.sandboxWrite(f, c); r.readReal(f) != c {
			t.Errorf("%s: %q", f, r.readReal(f))
		}
	}
	if ev := r.events(alarm.Notice); len(ev) > 0 {
		t.Errorf("notices: %+v", ev)
	}
}
