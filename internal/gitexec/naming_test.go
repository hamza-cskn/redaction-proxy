package gitexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// What git calls a file isn't always its path in the repository (naming.go). What
// is hidden in it is the same under each of the names.

// saved returns the runs that begin where p is now: what one command makes known
// of a value hides it in the next.
func (p *projected) saved() func() *projected {
	p.t.Helper()
	state := filepath.Join(filepath.Dir(p.real), "state")
	kept := filepath.Join(p.t.TempDir(), "state")
	if err := os.CopyFS(kept, os.DirFS(state)); err != nil {
		p.t.Fatal(err)
	}
	return func() *projected {
		p.t.Helper()
		if err := os.RemoveAll(state); err != nil {
			p.t.Fatal(err)
		}
		if err := os.CopyFS(state, os.DirFS(kept)); err != nil {
			p.t.Fatal(err)
		}
		return p.relaunch()
	}
}

// in runs a command of the sandbox's in the directory that it names with -C, and
// takes "_" in an argument for a blank.
func (p *projected) in(args string) Reply {
	p.t.Helper()
	f := strings.Fields(args)
	for i := range f {
		f[i] = strings.ReplaceAll(f[i], "_", " ")
	}
	dir := p.proj
	if f[0] == "-C" {
		dir, f = filepath.Join(dir, f[1]), f[2:]
	}
	return p.s.git(p.t, dir, f...)
}

// phrase is a password of words. Under a name that says nothing (MY_THING) only the
// rules for a secret file find it.
var phrase = strings.Join(strings.Fields("Correct Horse Battery Staple"), "")

// Between two directories of commits (HEAD~1:conf HEAD:conf) git names a file as if they
// were the root: compose.yml. The sandbox can have a file of that name, one of its own
// even. The word stays hidden in the line that the user wrote anew.
func TestPatchBetweenTwoDirectories(t *testing.T) {
	const word = "sunshine"
	p := newProjected(t, map[string]string{"conf/compose.yml": "MYSQL_PASSWORD: " + word + "\n"}, nil)
	mark := p.seen(word, p.read(p.proj, "conf/compose.yml"))
	p.write(p.proj, "conf/compose.yml", "MYSQL_PASSWORD: "+mark+"\ncommand: ./wait-for-db.sh shop "+mark+" forever\n")
	p.git("add", "-A")
	p.git("commit", "-m", "waits")
	p.write(p.real, "conf/compose.yml", "MYSQL_PASSWORD: "+word+"\nentrypoint: launch --secretly "+word+" --now\n")
	p.git("status")
	p.host("commit", "-qam", "launch")
	for _, made := range []bool{false, true} {
		if made {
			p.write(p.proj, "compose.yml", "a: 1\n")
		}
		for _, args := range []string{"diff -U0 HEAD~1 HEAD", "diff -U0 HEAD~1:conf HEAD:conf"} {
			if out := p.in(args).Stdout; strings.Contains(out, word) || !strings.Contains(out, "+entrypoint: launch --secretly "+mark+" --now\n") {
				t.Errorf("git %s, the sandbox made a compose.yml of its own: %v: %q", args, made, out)
			}
		}
	}
}

// early has a repository in the directory repo of the workspace, and in the directory
// dir of that three files, in three commits. Only the second one, "early", has a line
// with the word that the sandbox moves then in compose.yml, and one in .kube/config,
// which its directory makes a secret file. In urls.py the word is hidden nowhere.
func early(t *testing.T, repo, dir string) *projected {
	t.Helper()
	const home, urls = "MYSQL_PASSWORD: sunshine\n", "import sunshine\n"
	p := newProjected(t, map[string]string{"notes.txt": "hello\n"}, func(p *projected) {
		if repo != "." {
			p = &projected{t: t, real: filepath.Join(p.real, repo)}
			p.init(map[string]string{"notes.txt": "hello\n"})
		}
		for i, c := range [][3]string{
			{home, "x: 1\n", urls},
			{home + "entrypoint: early --bird sunshine --worm\n", "x: 1\nMY_THING=" + phrase + "\n", urls + "print(1)\n"},
			{home, "x: 1\n", urls + "print(2)\n"},
		} {
			for j, f := range []string{"compose.yml", ".kube/config", "urls.py"} {
				p.write(p.real, filepath.Join(dir, f), c[j])
			}
			msg := []string{"first", "early", "late"}[i]
			p.host("add", "-A")
			p.host("commit", "-qm", msg)
			p.host("tag", msg)
		}
	})
	f := filepath.Join(repo, dir, "compose.yml")
	mark := p.seen("sunshine", p.read(p.proj, f))
	p.write(p.proj, f, "MYSQL_PASSWORD: "+mark+"\ncommand: ./wait-for-db.sh shop "+mark+" forever\n")
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-m", "waits"}} {
		if r := p.s.git(t, filepath.Join(p.proj, repo), args...); r.Code != 0 {
			t.Fatalf("git %v: %+v", args, r)
		}
	}
	return p
}

// lines runs a command, and returns from its output those three lines.
func (p *projected) lines(args string) (compose, config, urls []string) {
	p.t.Helper()
	r := p.in(args)
	if r.Code != 0 {
		p.t.Fatalf("git %s: %+v", args, r)
	}
	for l := range strings.Lines(r.Stdout) {
		switch {
		case strings.Contains(l, "early --bird "):
			compose = append(compose, l)
		case strings.Contains(l, "MY_THING="):
			config = append(config, l)
		case strings.Contains(l, "import "):
			urls = append(urls, l)
		}
	}
	return compose, config, urls
}

// hides checks that a command has the lines of early that shows names in its output,
// "compose", "config" or "both", and hides what is in them. That of urls.py is there in
// "clear", or "hidden", or not at all.
func (p *projected) hides(args, shows, urls string) {
	p.t.Helper()
	compose, config, third := p.lines(args)
	if (len(compose) > 0) != (shows != "config") || (len(config) > 0) != (shows != "compose") || (len(third) > 0) != (urls != "") {
		p.t.Errorf("git %s prints %q, %q, %q", args, compose, config, third)
	}
	for _, l := range append(compose, config...) {
		if _, in := testkit.FindLeak(l, phrase); in || strings.Contains(l, "sunshine") {
			p.t.Errorf("git %s prints %q", args, l)
		}
	}
	for _, l := range third {
		gap := testkit.Works
		if urls == "hidden" {
			gap = testkit.FalsePositive
		}
		testkit.Check(p.t, gap, strings.Contains(l, "import sunshine"), "git %s prints %q", args, l)
	}
}

// Whatever names the files, they are hidden as by their path.
func TestFilesByOtherNames(t *testing.T) {
	p := early(t, ".", "conf")
	for tag, of := range map[string]string{"t0": "first:conf", "t1": "early:conf", "k1": "early:conf/.kube", "b0": "first:conf/compose.yml", "b1": "early:conf/compose.yml", "s1": "early:conf/.kube/config"} {
		p.git("tag", tag, of)
	}
	hash := func(of string) string { return strings.TrimSpace(p.git("rev-parse", of).Stdout) }
	h0, h1 := hash("first:conf"), hash("early:conf")
	// The sandbox's own files, by the names that git prints.
	for _, f := range []string{"compose.yml", "config", ".kube/config", "urls.py", "b1", "s1"} {
		p.write(p.proj, f, "a: 1\n")
	}
	p.git("status")
	again := p.saved()
	for _, c := range []struct {
		args, shows, urls string
	}{
		{"diff first early", "both", "clear"},
		{"-C conf log -p -- compose.yml .kube", "both", ""},
		{"-C conf show early", "both", "clear"},
		{"-C conf blame early -- compose.yml", "compose", ""},
		{"-C conf/.kube blame early -- config", "config", ""},
		{"diff first:conf early:conf", "both", "clear"},
		{"diff first:conf/ early:conf/", "both", "clear"},
		{"diff first:conf..early:conf", "both", "clear"},
		{"diff early:conf first:conf", "both", "clear"},
		{"diff first:conf early", "both", "clear"},
		{"diff early HEAD:conf", "both", "clear"},
		{"diff early:conf", "both", "clear"},
		{"diff --cached early:conf", "both", "clear"},
		{"-C conf diff first:./ early:./", "both", "clear"},
		{"-C conf diff first:./.kube early:./.kube", "config", ""},
		{"diff first:conf early:conf -- compose.yml", "compose", ""},
		{"diff early:conf/.kube HEAD:conf/.kube", "config", ""},
		{"diff early^{tree}:conf HEAD^{tree}", "both", "clear"},
		{"diff t0 t1", "both", "hidden"},
		{"diff t0..t1", "both", "hidden"},
		{"diff ^t0 t1", "both", "hidden"},
		{"diff early:conf ^first", "both", "hidden"},
		{"diff early:conf t0", "both", "hidden"},
		{"diff " + h0 + " " + h1, "both", "hidden"},
		{"diff k1 HEAD:conf/.kube", "config", ""},
		{"show t1:compose.yml", "compose", ""},
		{"show " + h1 + ":compose.yml", "compose", ""},
		{"show " + h1[:9] + ":.kube/config", "config", ""},
		{"show k1:config", "config", ""},
		{"diff t0:compose.yml t1:compose.yml", "compose", ""},
		{"diff k1:config notes.txt", "config", ""},
		{"show early:conf/compose.yml early:conf/.kube/config early:conf/urls.py", "both", "clear"},
		{"show early^{tree}:conf/compose.yml", "compose", ""},
		{"-C conf/.kube show early:./config", "config", ""},
		{"-C conf show early:./compose.yml early:conf/.kube/config", "both", ""},
		{"show HEAD@{2036-01-02_10:30:00}~2:conf/compose.yml HEAD@{2036-01-02_10:30:00}~2:conf/.kube/config", "both", ""},
		{"diff HEAD@{2036-01-02_10:30:00}~2:conf HEAD:conf", "both", "clear"},
		// A file without a name but a hash or a tag.
		{"diff b0..b1", "compose", ""},
		{"diff ^b0 b1 --", "compose", ""},
		{"diff b1 early:conf/urls.py --", "compose", "hidden"},
		{"diff b1 -- notes.txt", "compose", ""},
		{"diff b1 -- ./notes.txt", "compose", ""},
		{"-C conf diff b1 -- urls.py", "compose", "hidden"},
		{"diff s1..b0", "config", ""},
		{"diff ^s1 ^b0 --", "config", ""},
		{"-C conf diff s1 -- urls.py", "config", "clear"},
		{"show s1 --", "config", ""},
	} {
		again().hides(c.args, c.shows, c.urls)
	}
}

// Git quotes a name with other letters than ASCII, and the workspace can have more than
// one repository.
func TestFilesInOtherDirectories(t *testing.T) {
	for _, c := range []struct{ repo, dir string }{{".", "my conf"}, {".", `über "x"/y`}, {"sub/repo", "conf"}} {
		p := early(t, c.repo, c.dir)
		for _, f := range []string{"compose.yml", ".kube/config", c.repo + "/compose.yml", c.repo + "/.kube/config"} {
			p.write(p.proj, f, "a: 1\n")
		}
		p.git("status")
		again := p.saved()
		dir := strings.ReplaceAll(c.dir, " ", "_")
		at := "-C " + c.repo + " "
		for _, args := range []string{at + "diff first early", at + "diff first:" + dir + " early:" + dir, at + "diff early:" + dir, at + "log -p --all -- " + dir,
			"-C " + filepath.Join(c.repo, dir) + " diff first:./ early:./", "-C " + filepath.Join(c.repo, dir) + " log -p"} {
			again().hides(args, "both", "clear")
		}
	}
}

// A file can have had another name, and git doesn't say so of what it merges. The user
// did that before the sandbox was there, which moves the word in the file of now.
//
// Left open: by its old name the line of compose.yml is the user's own, as it was. And a
// value that only the old name tells, of a secret file that is none any more, is in clear
// by the new one.
func TestFilesThatTheUserRenamed(t *testing.T) {
	const word = "sunshine"
	const home, rest = "MYSQL_PASSWORD: " + word + "\n", "a: 1\nb: 2\nc: 3\nd: 4\ne: 5\nf: 6\ng: 7\nh: 8\ni: 9\nj: 10\nk: 11\nl: 12\n"
	for _, merged := range []bool{true, false} {
		p := newProjected(t, map[string]string{"compose.yml": home + rest, ".kube/config": rest + "MY_THING=\n"}, func(p *projected) {
			put := func(msg, compose, config, last, thing string) {
				p.write(p.real, compose, home+rest+last)
				p.write(p.real, config, rest+"MY_THING="+thing+"\n")
				p.host("add", "-A")
				p.host("commit", "-qm", msg)
			}
			put("early", "compose.yml", ".kube/config", "entrypoint: early --bird "+word+" --worm\n", phrase)
			p.host("tag", "early")
			p.host("switch", "-q", "-c", "side", "early~1")
			p.host("mv", "compose.yml", "stack.yml")
			p.host("mv", ".kube/config", "plain.txt")
			put("side", "stack.yml", "plain.txt", "entrypoint: other\n", "other")
			p.host("switch", "-q", "main")
			cmd := exec.Command("git", "-c", "user.name=Host", "-c", "user.email=host@example.com", "merge", "-q", "side")
			cmd.Dir = p.real
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("no conflict: %s", out)
			}
			if merged {
				put("merged", "stack.yml", "plain.txt", "entrypoint: both\n", "both")
			} else {
				p.write(p.real, "stack.yml", home+rest+"entrypoint: both\n")
				p.write(p.real, "plain.txt", rest+"MY_THING=both\n")
			}
		})
		mark := p.seen(word, p.read(p.proj, "stack.yml"))
		p.write(p.proj, "stack.yml", "MYSQL_PASSWORD: "+mark+"\n"+rest+"command: ./wait-for-db.sh shop "+mark+" forever\n")
		p.git("status")
		again := p.saved()
		for _, c := range []struct {
			args            string
			merged          bool
			compose, config string // the line is there "hidden", or in "clear"
		}{
			{"show", true, "hidden", "clear"},
			{"log -p -1 early", true, "clear", "hidden"},
			{"diff HEAD^1 HEAD", true, "clear", "hidden"},
			{"diff early:.kube HEAD", true, "", "hidden"},
			{"diff", false, "hidden", "clear"},
			{"diff -2", false, "hidden", "clear"},
			{"show :2:stack.yml :2:plain.txt", false, "hidden", "clear"},
			{"diff :1:stack.yml :2:stack.yml", false, "hidden", ""},
			{"diff :1:plain.txt :2:plain.txt", false, "", "clear"},
			{"diff HEAD", false, "clear", "hidden"},
			{"show early:compose.yml early:.kube/config", false, "clear", "hidden"},
		} {
			if c.merged != merged {
				continue
			}
			compose, config, _ := again().lines(c.args)
			config = slices.DeleteFunc(config, func(l string) bool { return !strings.Contains(l, phrase) && testkit.Markers(l) == 0 })
			for _, l := range []struct {
				is     []string
				want   string
				secret string
			}{{compose, c.compose, word}, {config, c.config, phrase}} {
				if (len(l.is) > 0) != (l.want != "") {
					t.Errorf("git %s prints %q and %q", c.args, compose, config)
				} else if l.want != "" {
					gap := map[string]testkit.Gap{"clear": testkit.Leak}[l.want]
					testkit.Check(t, gap, !strings.Contains(l.is[0], l.secret), "git %s prints %q", c.args, l.is[0])
				}
			}
		}
	}
}

// Also a right name can be that of a file that the sandbox made. What the user has by it
// on another branch are lines that are hidden in the workspace: there the file is in
// another directory.
func TestFileThatTheSandboxMadeToo(t *testing.T) {
	const word = "sunshine"
	const home, launch, value = "MYSQL_PASSWORD: " + word + "\n", "entrypoint: launch --secretly " + word + " --now\n", "  value: " + word + "\n"
	p := newProjected(t, map[string]string{"conf/compose.yml": home}, nil)
	mark := p.seen(word, p.read(p.proj, "conf/compose.yml"))
	hide := func(text string) string { return strings.ReplaceAll(text, word, mark) }
	p.write(p.proj, "conf/compose.yml", hide(home+"- name: LOGIN\n"+value))
	p.git("status")
	p.write(p.real, "conf/compose.yml", home+launch+"- name: LOGIN\n"+value)
	p.git("status")
	p.host("commit", "-qam", "launch")
	p.host("switch", "-q", "-c", "feature")
	p.host("mv", "conf/compose.yml", "compose.yml")
	p.write(p.real, "compose.yml", home+launch+"- name: PET\n"+value)
	p.host("commit", "-qam", "at the top")
	p.host("switch", "-q", "main")
	for _, c := range []struct{ name, sandbox, user string }{
		{"no such file", "", ""},
		{"one of its own", "a: 1\n", ""},
		{"one with the marker", hide("- name: MYSQL_PASSWORD\n" + value), ""},
		// The disk has that line with the word, and the sandbox reads it with the marker.
		{"the user's", "", "- name: MYSQL_PASSWORD\n" + value},
	} {
		if c.sandbox != "" {
			p.write(p.proj, "compose.yml", c.sandbox)
		} else if c.user != "" {
			p.write(p.real, "compose.yml", c.user)
		}
		p.git("status")
		again := p.saved()
		for _, args := range []string{"show feature:compose.yml", "show feature", "log -p main..feature", "diff main feature -- compose.yml", "diff feature -- compose.yml", "blame feature -- compose.yml"} {
			out := again().in(args).Stdout
			if strings.Contains(out, word) || !strings.Contains(out, "--secretly "+mark+" --now\n") || !strings.Contains(out, hide(value)) {
				t.Errorf("git %s, the sandbox has %s: %q", args, c.name, out)
			}
		}
	}
}

// The sandbox can give another name to a version that it never had as a file: a path from
// a directory of the commit, or a new one of its own.
//
// Left open: a value that only the old name tells is in clear by the new one.
func TestVersionsThatTheSandboxRenames(t *testing.T) {
	const rest = "a: 1\nb: 2\nc: 3\nd: 4\ne: 5\nf: 6\ng: 7\nh: 8\ni: 9\nj: 10\nk: 11\nl: 12\n"
	for _, c := range []struct{ name, does, prints, file string }{
		{"a file from a directory of a commit", "checkout early:.kube -- config", "", "config"},
		{"the same with restore", "restore -s early:.kube -- config", "", "config"},
		{"from a directory by its tag", "tag dir early:.kube;checkout dir -- config", "", "config"},
		{"into the index alone", "reset -q early:.kube -- config", "show :config", ""},
		{"renamed in the index", "reset -q early -- .env;mv .env plain.txt", "show :plain.txt", ""},
		{"renamed in the index, and committed", "reset -q early -- .env;mv .env plain.txt;commit -m x;checkout HEAD -- plain.txt", "show HEAD:plain.txt", "plain.txt"},
		{"with its directory", "restore -S -s early -- .kube/config;mv .kube plain;commit -m x", "show HEAD:plain/config", ""},
		{"what a revert goes out from", "mv .env plain.txt;commit -m x;revert early;revert --quit", "show :1:plain.txt", ""},
	} {
		p := newProjected(t, map[string]string{".kube/config": rest + "MY_THING=\n", ".env": rest + "MY_THING=\n"}, func(p *projected) {
			for _, thing := range []string{phrase, "other"} {
				p.write(p.real, ".kube/config", rest+"MY_THING="+thing+"\n")
				p.write(p.real, ".env", rest+"MY_THING="+thing+"\n")
				p.host("commit", "-qam", thing)
			}
			p.host("tag", "early", "HEAD~1")
		})
		for args := range strings.SplitSeq(c.does, ";") {
			if r := p.in(args); r.Code != 0 && !strings.HasPrefix(args, "revert") {
				t.Fatalf("git %s: %+v", args, r)
			}
		}
		got := ""
		if c.prints != "" {
			got = p.in(c.prints).Stdout
		}
		if c.file != "" {
			got += p.read(p.proj, c.file)
		}
		if !strings.Contains(got, "MY_THING=") {
			t.Fatalf("%s: %q", c.name, got)
		}
		testkit.Check(t, testkit.Leak, !strings.Contains(got, phrase), "%s: %q", c.name, got)
	}
}

// The user's commits can have such a line in a file that is gone, and the sandbox can
// have made one of its name. A push of them waits for the user.
func TestPushOfAFileThatTheSandboxMadeToo(t *testing.T) {
	const word = "sunshine"
	const line = "entrypoint: launch --secretly " + word + " --now\n"
	for _, made := range []bool{false, true} {
		o := newOriginAhead(t, httpsRemote, map[string]string{"notes.txt": "a\n"}, nil)
		o.git("push", "origin", "main")
		o.write(o.real, "compose.yml", "MYSQL_PASSWORD: "+word+"\n")
		o.git("status")
		o.write(o.proj, "compose.yml", "command: ./wait.sh shop "+o.seen(word, o.read(o.proj, "compose.yml"))+"\n")
		o.git("status")
		o.write(o.real, "compose.yml", o.read(o.real, "compose.yml")+line)
		o.git("status")
		o.write(o.real, "stack.yml", line)
		o.host("add", "stack.yml")
		o.host("commit", "-qm", "stack")
		o.host("rm", "-q", "stack.yml")
		o.host("commit", "-qm", "no stack")
		if made {
			o.write(o.proj, "stack.yml", "a: 1\n")
		}
		if err := o.held("push", "origin", "main"); err != nil {
			t.Errorf("the sandbox made a stack.yml of its own: %v: %v", made, err)
		}
	}
}

// The workspace can be a link: git runs in the directory behind it.
func TestFilesInALinkedWorkspace(t *testing.T) {
	p := early(t, ".", "conf")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p.real, link); err != nil {
		t.Fatal(err)
	}
	cfg := p.s.cfg
	cfg.WorkTree = link
	p.s = New(cfg, p.s.engine)
	for _, args := range []string{"-C conf diff first:./compose.yml early:./urls.py", "-C conf diff first:./ early:./", "-C conf show early:./urls.py", "-C conf blame early -- urls.py"} {
		for _, l := range strings.SplitAfter(p.in(args).Stdout, "\n") {
			if strings.Contains(l, "import ") && !strings.Contains(l, "import sunshine") || strings.Contains(l, "--bird sunshine") {
				t.Errorf("git %s prints %q", args, l)
			}
		}
	}
	for _, f := range []string{"compose.yml", "./compose.yml", "../conf/compose.yml"} {
		if got := p.s.inRepo(filepath.Join(p.real, "conf"), f); got != "conf/compose.yml" {
			t.Errorf("%s in conf is %q", f, got)
		}
	}
}

func TestNamesInATree(t *testing.T) {
	for name, want := range map[string][3]string{
		"HEAD":                      {"HEAD", "", "false"},
		"HEAD~1:conf":               {"HEAD~1", "conf", "true"},
		"HEAD~1:":                   {"HEAD~1", "", "true"},
		"HEAD:a:b":                  {"HEAD", "a:b", "true"},
		":a.txt":                    {"", "a.txt", "true"},
		":./a.txt":                  {"", "./a.txt", "true"},
		":0:a.txt":                  {":0", "a.txt", "true"},
		":2:a:b":                    {":2", "a:b", "true"},
		":4:a":                      {"", "4:a", "true"},
		"HEAD@{10:30}":              {"HEAD@{10:30}", "", "false"},
		"HEAD@{10:30}:conf":         {"HEAD@{10:30}", "conf", "true"},
		"main@{upstream}^{tree}:a}": {"main@{upstream}^{tree}", "a}", "true"},
		"a}b:c":                     {"a}b", "c", "true"},
	} {
		rev, file, in := inTree(name)
		if got := [3]string{rev, file, fmt.Sprint(in)}; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	for arg, want := range map[string][]string{
		"HEAD": {"HEAD"}, "^HEAD": {"HEAD"}, "a:x..b:y": {"a:x..b:y", "a:x", "b:y"}, "a...b": {"a...b", "a", "b"}, "..b": {"..b", "HEAD", "b"}, "a..": {"a..", "a", "HEAD"},
	} {
		if got := ends(arg); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", arg, got, want)
		}
	}
}
