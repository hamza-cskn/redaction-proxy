package gitexec

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/fsproj"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Reading what git prints has bounds, and the sandbox chooses the command: it has
// git print something of its own beside the user's old commit, and that reaches the
// bound. What can't be read with all that stands around it isn't shown then.

// inTerraform is a file with a password whose name stands above it, behind so many
// bytes of description.
func inTerraform(pw string, between int) string {
	return "variable \"db_password\" {\n  description = \"" + strings.TrimSpace(strings.Repeat("of the shop ", between/12+1)) +
		"\"\n  # one\n  # two\n  # three\n  default     = \"" + pw + "\"\n}\n"
}

// oldPassword is a repository whose history has such a password, and no file has it
// any more. HEAD~1 is the commit that prints it, in a line of its own.
func oldPassword(t *testing.T, pw string, between int, prepare ...func(p *projected)) *projected {
	p := newProjected(t, map[string]string{"a.txt": "a\n", "variables.tf": inTerraform("TODO", between)}, func(p *projected) {
		p.write(p.real, "variables.tf", inTerraform(pw, between))
		p.host("commit", "-qam", "two")
		p.host("rm", "-q", "variables.tf")
		p.host("commit", "-qm", "gone")
		for _, f := range prepare {
			f(p)
		}
	})
	testkit.AssertNoLeak(t, p.git("show", "-U0", "HEAD~1").Stdout, "the old commit alone", pw)
	return p.first()
}

const (
	hiddenDefault = "+  default     = \"__redacted_password_"
	notice        = "redactproxy: these lines are not shown, the file is "
)

// 100,000 changed lines in one file of the sandbox's: a second, and 2 MB. All of it
// can be read, so all of it is shown.
func TestManyHunksBesideAnOldCommit(t *testing.T) {
	pw := testkit.Entropy(14, 9101)
	p := oldPassword(t, pw, 600)
	var a, b strings.Builder
	for i := range 100_000 {
		fmt.Fprintf(&a, "%d\n.\n", i)
		fmt.Fprintf(&b, "%d\n,\n", i)
	}
	for _, text := range []string{a.String(), b.String()} {
		p.write(p.proj, "mine.txt", text)
		p.git("add", "-A")
		p.git("commit", "-m", "mine")
	}
	out := p.git("show", "-U0", "HEAD~3", "HEAD").Stdout
	testkit.AssertNoLeak(t, out, "the old commit with one of many hunks", pw)
	if n := strings.Count(out, "\n-.\n+,\n"); n != 100_000 || !strings.Contains(out, hiddenDefault) {
		t.Errorf("%d of the lines are shown, and of the old commit: %.900s", n, out)
	}
}

// The time of a command is up when its first file is read: that one is shown, and
// what comes behind it is told to be left out.
func TestOldCommitBehindTheBound(t *testing.T) {
	pw := testkit.Entropy(14, 9102)
	p := oldPassword(t, pw, 600)
	p.write(p.proj, "mine.txt", "mine\n")
	p.write(p.proj, "yours.txt", "yours\n")
	p.git("add", "-A")
	p.git("commit", "-m", "mine")
	const old, mine, yours = "HEAD~2", "HEAD", "+yours\n"
	for _, c := range []struct {
		name        string
		left        time.Duration
		args        []string
		shown       []string
		notShown    int
		hidden, not string
	}{
		{"in time", forText, []string{mine, old}, []string{"+mine\n", yours, hiddenDefault}, 0, "", ""},
		{"the old one is first", timeout, []string{old, mine}, []string{hiddenDefault}, 2, "+mine\n", yours},
		{"the old one is behind", timeout, []string{mine, old}, []string{"+mine\n", "\n    two\n"}, 2, yours, hiddenDefault},
	} {
		p = p.first()
		p.s.forText = c.left
		out := p.git(append([]string{"show", "-U0"}, c.args...)...).Stdout
		testkit.AssertNoLeak(t, out, c.name, pw)
		for _, s := range c.shown {
			if !strings.Contains(out, s) {
				t.Errorf("%s: no %q: %s", c.name, s, out)
			}
		}
		if n := strings.Count(out, notice+"one of too many to be searched for secrets in one command; ask for fewer files or commits\n"); n != c.notShown ||
			n > 0 && (strings.Contains(out, c.hidden) || strings.Contains(out, c.not)) {
			t.Errorf("%s: %d files are left out: %s", c.name, n, out)
		}
	}
}

// Git gives another content for a version than the one whose lines it has printed,
// or none.
func TestVersionThatGitDoesNotGive(t *testing.T) {
	const twoLines = "a.txt\nb"
	lost := ""
	commit := func(p *projected, name, message string) {
		p.write(p.proj, name, "mine\n")
		p.git("add", "-A")
		p.git("commit", "-m", message)
	}
	for i, c := range []struct {
		name  string
		setup func(p *projected) // the sandbox's
		args  []string
		shown bool // the old commit is read all the same
	}{
		{"a tag has the name of its hash", func(p *projected) {
			p.git("tag", strings.TrimSpace(p.git("rev-parse", "--short", "HEAD~1:variables.tf").Stdout), "HEAD")
		}, []string{"HEAD~1"}, false},
		{"a name of two lines before it", func(p *projected) { commit(p, twoLines, "mine") }, []string{"HEAD:" + twoLines, "HEAD~2"}, true},
		{"a file before it that git ends at", func(p *projected) {
			commit(p, "b.txt", "of it\n\ndiff --git a/b.txt b/b.txt\nindex "+lost+".."+lost+" 100644\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-one\n+two")
		}, []string{"--format=%B", "HEAD", "HEAD~2"}, true},
	} {
		pw := testkit.Entropy(14, uint64(9110+i))
		p := oldPassword(t, pw, 10, func(p *projected) { lost = p.lacks("lost.txt") })
		c.setup(p)
		out := p.git(append([]string{"show", "-U0"}, c.args...)...).Stdout
		testkit.AssertNoLeak(t, out, c.name, pw)
		if strings.Contains(out, hiddenDefault) != c.shown || !strings.Contains(out, "two\n") || !c.shown && !strings.Contains(out, notice+"one that git has no such version of") {
			t.Errorf("%s: %s", c.name, out)
		}
	}
}

// lacks makes the repository a partial clone that lacks a file, whose remote is
// gone. It returns the file's hash: git ends when it is asked for it.
func (p *projected) lacks(name string) (hash string) {
	git := func(in string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Stdin = p.real, strings.NewReader(in)
		out, err := cmd.Output()
		if err != nil {
			p.t.Fatalf("git %q: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	hash = git(name, "hash-object", "-w", "--stdin")
	tree := git("100644 blob "+hash+"\t"+name+"\n", "mktree")
	pack := ".git/objects/pack/pack"
	p.write(p.real, pack+"-"+git(tree, "pack-objects", "-q", pack)+".promisor", "")
	for key, to := range map[string]string{"remote.origin.url": "file:///nowhere", "remote.origin.promisor": "true",
		"extensions.partialClone": "origin", "core.repositoryFormatVersion": "1"} {
		p.host("config", key, to)
	}
	if err := os.Remove(filepath.Join(p.real, ".git/objects", hash[:2], hash[2:])); err != nil {
		p.t.Fatal(err)
	}
	return hash
}

// No version over 16 MiB is read, and no file on the disk.
func TestVersionTooLargeToBeRead(t *testing.T) {
	pw := testkit.Entropy(14, 9120)
	big := strings.Repeat(strings.Repeat("x y ", 20)+"\n", maxVersion/81+1)
	p := newProjected(t, map[string]string{"big.tf": big + inTerraform("TODO", 10)}, func(p *projected) {
		p.write(p.real, "big.tf", big+inTerraform(pw, 10))
		p.host("commit", "-qam", "two")
		p.write(p.real, "small.txt", "small\n")
		p.write(p.real, "big.tf", big+inTerraform("TODO", 10))
		p.host("add", "-A")
		p.host("commit", "-qm", "three")
		p.write(p.real, "big.tf", big+inTerraform(pw, 10))
	})
	for args, small := range map[string]string{"show -U0 HEAD~1": "", "show HEAD": "+small\n", "diff": "", "log -p -2": "+small\n"} {
		r := p.s.git(t, p.proj, strings.Fields(args)...)
		testkit.AssertNoLeak(t, r.Stdout, "git "+args, pw)
		if !strings.Contains(r.Stdout, notice+"larger than 16 MiB") || !strings.Contains(r.Stdout, small) {
			t.Errorf("git %s: %+v", args, r)
		}
	}
}

// The file on the disk is another one by the time it is read, or there is none.
func TestFileThatChangesMeanwhile(t *testing.T) {
	pw := testkit.Entropy(14, 9121)
	text := inTerraform(pw, 10)
	for name, change := range map[string]func(p *projected){
		"the same":       func(p *projected) {},
		"a line is gone": func(p *projected) { p.write(p.real, "variables.tf", strings.SplitN(text, "\n", 2)[1]) },
		"the file is":    func(p *projected) { os.Remove(filepath.Join(p.real, "variables.tf")) },
		"it is a link": func(p *projected) {
			os.Remove(filepath.Join(p.real, "variables.tf"))
			os.Symlink("a", filepath.Join(p.real, "variables.tf"))
		},
		"it is no text":    func(p *projected) { p.write(p.real, "variables.tf", "\x7fELF\x00\x00\x01\n") },
		"it is far down":   func(p *projected) { p.write(p.real, "variables.tf", strings.Repeat("#\n", 1000)+text) },
		"another in place": func(p *projected) { p.write(p.real, "variables.tf", strings.Repeat("#\n", 9)) },
	} {
		p := newProjected(t, map[string]string{"variables.tf": inTerraform("TODO", 10)}, nil)
		p.write(p.real, "variables.tf", text)
		said := p.host("diff", "-U0")
		change(p)
		out, _, why, err := p.s.readFiles(t.Context(), p.real, Request{Args: []string{"diff", "-U0"}}, output{}, []byte(said))
		if err != nil || why != nil {
			t.Fatalf("%s: %v, %v", name, why, err)
		}
		testkit.AssertNoLeak(t, string(out), name, pw)
		if same := name == "the same"; same != strings.Contains(string(out), hiddenDefault) || same == strings.Contains(string(out), notice) {
			t.Errorf("%s: %s", name, out)
		}
	}
}

// Behind the numbers of a hunk stands a line from above it, or what a pattern finds
// in one. Which pattern that is, an attributes file says, and the sandbox writes it.
func TestPlaceInTheMiddleOfALine(t *testing.T) {
	pw := testkit.Entropy(14, 9122)
	more := strings.Repeat("  # more;\n", 9)
	settings := "env:\n  - name: DB_PASSWORD\n    value: " + pw + "\n" + more
	code := "class A:\n    def connect(self):\n        a = 1\n        b = 2\n        c = 3\n        d = 4\n        e = 5\n"
	p := newProjected(t, map[string]string{"app.yml": settings + "  # last;\n", "app.py": code}, func(p *projected) {
		p.host("config", "diff.of.xfuncname", "value: (.*)$")
		p.write(p.real, "app.yml", settings+"  # end;\n")
		p.write(p.real, "app.py", strings.Replace(code, "e = 5", "e = 6", 1))
		p.host("commit", "-qam", "two")
		p.host("rm", "-q", "app.yml")
		p.host("commit", "-qm", "gone")
	})
	for driver, place := range map[string]string{"": " env:", "dts": " value: __redacted_password_", "of": ""} {
		p = p.first()
		p.write(p.proj, ".gitattributes", "*.py diff=python\n*.yml diff="+driver+"\n")
		out := p.git("show", "HEAD~1").Stdout
		testkit.AssertNoLeak(t, out, "diff="+driver, pw)
		if !strings.Contains(out, "\n@@ -10,4 +10,4 @@"+place) || place == "" && !strings.Contains(out, "\n@@ -10,4 +10,4 @@\n") || !strings.Contains(out, " @@ def connect(self):\n") {
			t.Errorf("diff=%s: %s", driver, out)
		}
	}
}

// Without lines around a hunk, one that only adds some has the line right above them
// behind its numbers.
func TestPlaceRightAboveAHunk(t *testing.T) {
	pw := testkit.Entropy(14, 9127)
	text := "env:\n  - name: DB_PASSWORD\n    value: " + pw + "\n"
	p := newProjected(t, map[string]string{"app.yml": text, ".gitattributes": "*.yml diff=dts\n"}, func(p *projected) {
		p.write(p.real, "app.yml", text+"  - name: MODE\n")
		p.host("commit", "-qam", "two")
		p.host("rm", "-q", "app.yml")
		p.host("commit", "-qm", "gone")
	}).first()
	out := p.git("show", "-U0", "HEAD~1").Stdout
	testkit.AssertNoLeak(t, out, "the place", pw)
	if !strings.Contains(out, "\n@@ -3,0 +4 @@ value: __redacted_password_") {
		t.Error(out)
	}
}

// What a value is called stands far below it, and it stands in many other lines
// before that.
func TestValueInManyPlaces(t *testing.T) {
	pw := testkit.Entropy(14, 9204)
	call := "login(\"" + pw + "\")\n"
	text := "def login(x):\n    pass\n" + strings.Repeat(call+strings.Repeat("pass\n", 5), 7) + strings.Repeat("x = 1\n", 900) + "password = \"" + pw + "\"\n"
	p := newProjected(t, map[string]string{"t.py": strings.Replace(text, call, "", 1)}, func(p *projected) {
		p.write(p.real, "t.py", text)
		p.host("commit", "-qam", "two")
		p.host("rm", "-q", "t.py")
		p.host("commit", "-qm", "gone")
	}).first()
	out := p.git("show", "-U0", "HEAD~1").Stdout
	testkit.AssertNoLeak(t, out, "the first call", pw)
	if !strings.Contains(out, "\n+login(\"__redacted_password_") {
		t.Error(out)
	}
}

// Git doesn't say where a file begins that it prints as it is. What stands in it can
// stand in what it has printed before, too.
func TestFileBesideACommit(t *testing.T) {
	word, pw := testkit.Word(77), testkit.Entropy(14, 9124)      // the word is one that a rule has to find each time
	place := "@@ -1 +1 @@ " + strings.Repeat("long ", 30) + "\n" // of a patch that is a file
	p := newProjected(t, map[string]string{"a.txt": "a\n"}, func(p *projected) {
		p.write(p.real, ".db_password", word+"\n")
		p.write(p.real, "fix.patch", place+"-a\n+b\n")
		p.write(p.real, "variables.tf", inTerraform(pw, 10))
		p.host("add", "-A", "-f")
		p.host("commit", "-qm", "two")
		p.host("tag", "-m", "of a file\n\nand more", "one", "HEAD:variables.tf")
		p.host("rm", "-q", ".db_password", "variables.tf")
		p.host("commit", "-qm", "gone")
	})
	const file, commit, tag = "HEAD~1:.db_password", "HEAD~1", "one"
	for _, c := range []struct {
		args   []string
		hidden int // how many markers there are, 0: it is refused
	}{
		{[]string{file}, 1}, {[]string{commit, file}, 3}, {[]string{file, commit}, 3}, {[]string{file, file, commit, file}, 5}, {[]string{commit, file, "HEAD"}, 0},
		{[]string{"HEAD~1..HEAD", file}, 0}, {[]string{tag}, 1}, {[]string{commit, tag}, 3}, {[]string{tag, commit}, 3}, {[]string{file, tag, file, commit, tag, file}, 7},
		{[]string{"HEAD:fix.patch", file, "HEAD:fix.patch"}, 1}, {[]string{file, "--", "a.txt"}, 1}, {[]string{file, "a.txt"}, 1},
	} {
		p = p.first()
		r := p.s.git(t, p.proj, append([]string{"show"}, c.args...)...)
		testkit.AssertNoLeak(t, r.Stdout, fmt.Sprintf("git show %q", c.args), word, pw)
		if n := strings.Count(r.Stdout, "__redacted_password_"); n != c.hidden || n == 0 && !strings.Contains(r.Stderr, "ask for it alone") {
			t.Errorf("git show %q: %d markers, want %d: %+v", c.args, n, c.hidden, r)
		}
		if n := strings.Count(fmt.Sprint(c.args), "fix.patch"); n > 0 && strings.Count(r.Stdout, place) != n {
			t.Errorf("git show %q: %s", c.args, r.Stdout)
		}
	}
}

// 2,000 commits and more stand before the one that git takes the line from. What
// git puts together is a file then, and no output.
func TestOldCommitBehindManyPicks(t *testing.T) {
	pw := testkit.Entropy(14, 9125)
	p := newProjected(t, map[string]string{"variables.tf": inTerraform("TODO", 600), "b.txt": "b\n"}, func(p *projected) {
		p.host("checkout", "-q", "-b", "side")
		p.write(p.real, "variables.tf", inTerraform(pw, 600))
		p.host("commit", "-qam", "two")
		p.write(p.real, "b.txt", "side\n")
		p.host("commit", "-qam", "git stops here")
		in := "commit refs/heads/side\ncommitter Host <host@example.com> 1700000000 +0000\ndata 1\n.\nfrom refs/heads/side^0\n\n" +
			strings.Repeat("commit refs/heads/side\ncommitter Host <host@example.com> 1700000000 +0000\ndata 1\n.\n\n", 2100)
		cmd := exec.Command("git", "fast-import", "--quiet")
		cmd.Dir, cmd.Stdin = p.real, strings.NewReader(in)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		p.host("checkout", "-q", "main")
	})
	p.write(p.proj, "variables.tf", strings.Replace(inTerraform("TODO", 600), "db_password", "db_name", 1))
	p.write(p.proj, "b.txt", "main\n")
	p.git("commit", "-am", "mine")
	p.tries("cherry-pick", "main~1..side")
	got := p.read(p.proj, "variables.tf")
	testkit.AssertNoLeak(t, got, "the file", pw)
	if !strings.Contains(got, "db_name") || !strings.Contains(got, "\n"+hiddenDefault[1:]) {
		t.Errorf("the file is %s", got)
	}
}

// Git takes a line from a version that is too large to be read: nobody can say what
// the line is there, so all of it is hidden, in a file and in a commit.
func TestLineOfAVersionTooLargeToBeRead(t *testing.T) {
	pw := testkit.Entropy(14, 9130)
	big := strings.Repeat(strings.Repeat("# y ", 20)+"\n", maxVersion/81+1)
	small := strings.Replace(inTerraform("TODO", 10), "db_password", "db_name", 1)
	p := newProjected(t, map[string]string{"variables.tf": big + inTerraform("TODO", 10)}, func(p *projected) {
		p.host("checkout", "-q", "-b", "side")
		for _, v := range []string{pw, "TODO"} {
			p.write(p.real, "variables.tf", big+inTerraform(v, 10))
			p.host("commit", "-qam", "side")
		}
		p.host("checkout", "-q", "main")
		p.write(p.real, "variables.tf", small)
		p.host("commit", "-qam", "small")
	})
	p.git("cherry-pick", "side~2..side")
	if got := p.host("show", "HEAD~1:variables.tf") + p.read(p.real, "variables.tf"); got != strings.Replace(small, "TODO", pw, 1)+small {
		t.Fatalf("git put together %.300q", got)
	}
	out := p.git("show", "HEAD~1").Stdout
	testkit.AssertNoLeak(t, out, "the commit", pw)
	if !strings.Contains(out, "+  __redacted_token_") {
		t.Errorf("the commit is %s", out)
	}
	p.git("reset", "--hard", "HEAD~2")
	p.git("cherry-pick", "side~1")
	for _, p := range []*projected{p, p.relaunch()} {
		got := p.read(p.proj, "variables.tf")
		testkit.AssertNoLeak(t, got, "the file", pw)
		if !strings.Contains(got, "db_name") || !strings.Contains(got, "\n  # three\n  __redacted_token_") {
			t.Errorf("the file is %s", got)
		}
	}
}

// Git is stopped when its time is up, and what it has printed until then can end in
// the middle of a value.
func TestOutputOfAGitThatIsStopped(t *testing.T) {
	pw := testkit.GitHub(9126)
	p := newProjected(t, map[string]string{"a.txt": "a\n"}, nil)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	said := filepath.Join(bin, "said")
	script := "#!/bin/sh\ncase \" $* \" in *' log '*) printf 'It was %s' '" + pw[:len(pw)/2] + "'; touch " + said + "; exec sleep 60;; esac\nexec " + git + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(said); err == nil {
				stop()
				return // the next one isn't this one's to stop
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if r := p.s.Run(ctx, Call{Args: []string{"log", "-1", "--format=%B"}, Dir: p.proj}); r.Code != refused || r.Stdout != "" || !strings.Contains(r.Stderr, "git was stopped") {
		t.Errorf("git log: %+v", r)
	}
	// Git has ended by itself, and the projection takes longer than the command had.
	p.write(p.proj, "a.txt", "b\n")
	ctx, stop = context.WithCancel(t.Context())
	whileGit := p.s.cfg.WhileGit
	p.s.cfg.WhileGit = func(ctx context.Context, git func() fsproj.GitsWork) error {
		defer stop()
		return whileGit(ctx, git)
	}
	if r := p.s.Run(ctx, Call{Args: []string{"checkout", "--", "a.txt"}, Dir: p.proj}); r.Code != 0 || p.read(p.proj, "a.txt") != "a\n" {
		t.Errorf("git checkout: %+v", r)
	}
}

// What a push adds is read with the lines beside it, which the remote can have
// long since, and with those above when it is so long that it is read in parts.
func TestPushIsReadWithWhatIsAround(t *testing.T) {
	pw := testkit.Entropy(14, 9128)
	const part = 8 << 10
	none, text := strings.Replace(inTerraform("", 10), `""`, "null", 1), inTerraform(pw, 10)
	far := strings.NewReplacer("  # one\n", strings.Repeat("\n", 900))
	described := strings.NewReplacer("  # one\n", strings.Repeat("  # of the shop\n", 300))
	above, below, _ := strings.Cut(text, "  # one\n")
	long := strings.Repeat("# of the shop\n", part/14)
	long = long[len(long)+len(above)-part-1:] // the part ends with the line below the name
	for name, c := range map[string]struct {
		before, after string
		held          bool
	}{
		"the value alone is new":         {none, text, true},
		"the name is in the part before": {"", long + above + "  # one\n" + below, true},
		"a line beside it":               {text, text + "# more\n", false},
		"the name is 900 lines above it": {far.Replace(none), far.Replace(text), true},
		"a long text is between them":    {described.Replace(none), described.Replace(text), true},
		"an empty line before it":        {strings.Replace(none, "  # two\n", "\n", 1), strings.Replace(text, "  # two\n", "\n", 1), true},
	} {
		o := newOrigin(t, httpsRemote, nil)
		o.s.pushPart = part
		o.host("config", "diff.suppressBlankEmpty", "true")
		for i, s := range []string{c.before, c.after} {
			o.write(o.real, "variables.tf", s)
			o.host("add", "-A")
			o.host("commit", "-q", "-m", "one")
			if i == 0 { // the user's push
				o.host("push", "-q", o.bare, "main")
				o.host("update-ref", "refs/remotes/origin/main", "HEAD")
			}
		}
		o.host("rm", "-q", "variables.tf")
		o.host("commit", "-qm", "gone")
		if err := o.held("push", "origin", "main"); (err == nil) != c.held {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A marker that the remote has beside a line that the push adds isn't sent.
func TestPushBesideAMarkerThatIsThere(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	mk, err := o.st.Register(testkit.GitHub(9129), marker.Token, store.Origin{Source: store.SourceFile, Ref: "test"})
	if err != nil {
		t.Fatal(err)
	}
	o.write(o.real, "notes.md", "As it is shown: "+mk+"\n")
	o.host("add", "-A")
	o.host("commit", "-q", "-m", "one")
	o.host("push", "-q", o.bare, "main")
	o.host("update-ref", "refs/remotes/origin/main", "HEAD")
	o.write(o.real, "notes.md", "As it is shown: "+mk+"\nAnd more.\n")
	o.host("commit", "-qam", "two")
	o.git("push", "origin", "main")
	if got := o.remoteGit("show", "main:notes.md"); !strings.HasSuffix(got, "And more.\n") {
		t.Errorf("the remote has %q", got)
	}
}
