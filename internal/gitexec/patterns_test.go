package gitexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// hiddenNames is a project where an address of .env stands in the names of files,
// of a directory, of a tag and of branches. In its place the sandbox sees another
// address, which begins with a 1 (p.seen).
func hiddenNames(t *testing.T) (p *projected, address string) {
	t.Helper()
	address = strings.Join([]string{"84", "16", "47", "33"}, ".")
	tree := map[string]string{
		".env": "DB_HOST=" + address + "\n", "certs/" + address + ".pem": "a certificate\n", "certs/list.txt": "one\n",
		"hosts/" + address + "/notes.txt": "notes\n", "hosts/readme.md": "all hosts\n", "images/shot-" + address: "a picture\n",
		"src/main.go": "package main\n", "src/lib/lib.go": "package lib\n", "go.mod": "module shop\n", "go.lock": "locked\n",
	}
	p = newProjected(t, tree, func(p *projected) {
		p.write(p.real, "old/"+address+".key", "an old one\n")
		p.host("add", "-A")
		p.host("commit", "-qm", "old keys")
		p.host("rm", "-qr", "old")
		p.host("commit", "-qm", "no old keys")
		p.host("tag", "deploy-"+address)
		p.host("tag", "v1.0")
		p.host("tag", "v1.1")
		p.host("branch", "fix/"+address)
		p.host("branch", "fix/typo")
		p.host("update-ref", "refs/remotes/origin/at-"+address, "HEAD~1")
		p.host("update-ref", "refs/remotes/origin/main", "HEAD")
		// Changed by the user, and new.
		p.write(p.real, "certs/"+address+".pem", "another certificate\n")
		p.write(p.real, "certs/list.txt", "one\ntwo\n")
		p.write(p.real, "new/"+address+".csr", "a request\n")
		p.write(p.real, "new/open.txt", "open\n")
	})
	return p, address
}

// Git answers a pattern with what matches it. Whether it is right about a part
// of the hidden address must not be seen: not in the list, not in the exit code,
// not in what git complains of.
func TestPatternTellsNothingOfAHiddenName(t *testing.T) {
	t.Parallel()
	p, address := hiddenNames(t)
	const right, wrong = "84.16.4", "85.17.5"
	if !strings.HasPrefix(address, right) {
		t.Fatal(address)
	}
	for _, c := range []string{
		"ls-files certs/#*", "ls-files -- *#*", "ls-files *#*.pem", "ls-files certs/#* src/*", "ls-files --error-unmatch certs/#*", "ls-files -m certs/#*",
		"ls-files -o --exclude-standard new/#*", "ls-files :(icase)certs/#*", "ls-files -- :!certs/#*", "ls-files -- certs :!certs/#*", "ls-files -- :^*#*",
		"ls-files -- :!/certs/#*", "ls-files hosts/#*/notes.txt", "ls-files hosts/#*", "ls-files images/*#*", "ls-files certs/?4.*",
		"ls-files -- certs/* :!xxxxxx#*", "ls-files -- certs/* :!hosts/#*", // see knownList
		"status --short -- certs/#*", "status --short new/#*", "status --short -- :!certs/#*",
		"log --format=%s -- certs/#*", "log --format=%s -- old/#*", "log --format=%s old/#*", "log --format=%s --name-only -- . :!old/#*", "log --stat -- hosts/#*",
		"log --format=%s HEAD~2..HEAD -- old/#*", "log --follow --format=%s -- certs/#*",
		"rev-list --count HEAD -- old/#*", "show --format=%s HEAD~1 -- old/#*", "diff --stat -- certs/#*", "diff --name-only HEAD~1 HEAD -- old/#*",
		"diff --name-only HEAD~1 HEAD old/#*", "diff --name-only HEAD~1...HEAD -- old/#*", "diff --quiet -- certs/#*", "diff --name-only -- :!certs/#*",
		"diff --name-only --unified certs/#*", "log --format=%s --author A old/#*", // a value behind one of them, and none behind the other
		"add -n certs/#*", "add -n new/#*", "add -n -- certs new :!certs/#*", "rm -n certs/#*", "rm -n --cached --ignore-unmatch certs/#*",
		"rm -n -- certs :!certs/#*", "clean -n new/#*", "clean -n -- :!new/#*",
		"checkout HEAD~1 -- old/#*", "restore --source=HEAD~1 -- old/#*", "restore -s HEAD~1 old/#*", "commit --allow-empty -m x certs/#*", "stash push -- certs/#*", "stash push -u -- new/#*", "checkout HEAD -- certs/#*",
		"tag -l deploy-#*", "tag -l v1.* deploy-#*", "tag -n deploy-#*", "tag --list *#*", "branch --list fix/#*", "branch -a --list *#*", "branch -r --list origin/at-#*",
		"branch --merged HEAD fix/#*", "describe --tags --match deploy-#*", "describe --tags --match=deploy-#*", "describe --tags --exclude deploy-#* --exclude v*",
		"log --format=%s --branches=fix/#*", "log --format=%s --tags=deploy-#*", "log --format=%s --remotes=origin/at-#*", "rev-list --count --tags=deploy-#*",
		"log --format=%s old/#* --tags=deploy-#*", "log -1 --format=%h:%(describe:tags,match=deploy-#*)", "show -s --format=%(describe:tags=true,exclude=deploy-#*,exclude=v*)",
		"show-ref --tags deploy-#*", "show-ref fix/#*", // where a star is only a star
	} {
		says := func(guess string) string {
			r := p.s.git(t, p.proj, strings.Fields(strings.ReplaceAll(c, "#", guess))...)
			testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "git "+c, address)
			return strings.ReplaceAll(fmt.Sprintf("exit %d\n%s%s", r.Code, r.Stdout, r.Stderr), guess+"*", "#*")
		}
		if right, wrong := says(right), says(wrong); right != wrong {
			t.Errorf("git %s says %q where it is right, and %q where not", c, right, wrong)
		}
	}
}

// The sandbox has another name for such a file, and a pattern sees that one.
func TestPatternSeesTheNameInTheSandbox(t *testing.T) {
	t.Parallel()
	p, address := hiddenNames(t)
	mark := p.seen(address, p.read(p.proj, ".env"))
	begins := mark[:len(mark)-4] // of what stands in its place; one sign is enough
	for _, c := range []struct{ command, want string }{
		{"ls-files certs/@*", "certs/#.pem\n"},
		{"ls-files certs/1*", "certs/#.pem\n"},
		{"ls-files certs/@* src/*.go", "certs/#.pem\nsrc/lib/lib.go\nsrc/main.go\n"},
		{"ls-files -- certs :!certs/@*", "certs/list.txt\n"},
		{"ls-files hosts/@*/*.txt", "hosts/#/notes.txt\n"},
		{"ls-files --error-unmatch images/shot-@*", "images/shot-#\n"},
		{"status --short certs/@*", " M certs/#.pem\n"},
		{"status --short new/@*", "?? new/#.csr\n"},
		{"diff --name-only -- certs/@*", "certs/#.pem\n"},
		{"diff --name-only HEAD~1 HEAD -- old/@*", "old/#.key\n"},
		{"log --format=%s -- old/@*", "no old keys\nold keys\n"},
		{"rev-list --count HEAD -- old/@*", "2\n"},
		{"add -n certs/@*", "add 'certs/#.pem'\n"},
		{"add -n new/@*", "add 'new/#.csr'\n"},
		{"rm -n --cached hosts/@*", "rm 'hosts/#/notes.txt'\n"},
		{"tag -l deploy-@*", "deploy-#\n"},
		{"tag -l deploy-@* v1.*", "deploy-#\nv1.0\nv1.1\n"},
		{"branch --list fix/@*", "  fix/#\n"},
		{"branch -r --list origin/at-@*", "  origin/at-#\n"},
		{"describe --tags --match deploy-@*", "deploy-#\n"},
		{"log --format=%s -1 --tags=deploy-@*", "no old keys\n"},
		{"log --format=%(describe:tags,match=deploy-@*) -1", "deploy-#\n"},
		{"log --format=%s -1 --remotes=origin/at-@*", "old keys\n"},
	} {
		r := p.git(strings.Fields(strings.ReplaceAll(c.command, "@", begins))...)
		if got := strings.ReplaceAll(r.Stdout, mark, "#"); got != c.want {
			t.Errorf("git %s: %q, want %q", c.command, got, c.want)
		}
	}
}

// What an agent types all day finds what it found before, whether the project
// has a hidden name or not.
func TestPatternFindsTheOtherNames(t *testing.T) {
	t.Parallel()
	plain := newProjected(t, map[string]string{"certs/list.txt": "one\n", "hosts/readme.md": "all hosts\n", "src/main.go": "package main\n",
		"src/lib/lib.go": "package lib\n", "go.mod": "module shop\n", "go.lock": "locked\n"}, func(p *projected) {
		for _, m := range []string{"old keys", "no old keys"} { // as in the other
			p.host("commit", "-q", "--allow-empty", "-m", m)
		}
		p.host("tag", "v1.0")
		p.host("tag", "v1.1")
		p.host("branch", "fix/typo")
		p.write(p.real, "certs/list.txt", "one\ntwo\n")
		p.write(p.real, "new/open.txt", "open\n")
	})
	hidden, address := hiddenNames(t)
	mark := hidden.seen(address, hidden.read(hidden.proj, ".env"))
	for _, c := range []struct {
		command, want string
		more          string // what else there is in the project with hidden names, in the same order
	}{
		{"ls-files *.go", "src/lib/lib.go\nsrc/main.go\n", ""},
		{"ls-files src/*", "src/lib/lib.go\nsrc/main.go\n", ""},
		{"ls-files src/**/lib.go", "src/lib/lib.go\n", ""},
		{"ls-files s*c/[lm]*", "src/lib/lib.go\nsrc/main.go\n", ""},
		{"ls-files *.go go.*", "go.lock\ngo.mod\nsrc/lib/lib.go\nsrc/main.go\n", ""},
		{"ls-files -- src :!*/lib/*", "src/main.go\n", ""},
		{"ls-files -- :!*.lock :!src/* :!.env", "certs/list.txt\ngo.mod\nhosts/readme.md\n", "certs/#.pem\ncerts/list.txt\ngo.mod\nhosts/#/notes.txt\nhosts/readme.md\nimages/shot-#\n"},
		{"ls-files certs/*", "certs/list.txt\n", "certs/#.pem\ncerts/list.txt\n"},
		{"ls-files -- certs/* :!certs/l*", "", "certs/#.pem\n"},
		{"ls-files :(icase)SRC/*", "src/lib/lib.go\nsrc/main.go\n", ""},
		{"status --short c*", " M certs/list.txt\n", " M certs/#.pem\n M certs/list.txt\n"},
		{"status --short *.txt", " M certs/list.txt\n?? new/open.txt\n", ""},
		{"diff --name-only -- *.txt", "certs/list.txt\n", ""},
		{"diff --name-only -- . :!*.lock", "certs/list.txt\n", "certs/#.pem\ncerts/list.txt\n"},
		{"diff --name-only HEAD -- . :!certs/l*", "", "certs/#.pem\n"},
		{"log --format=%s -- src/*", "init\n", ""},
		{"log --format=%s src/*.go", "init\n", ""},
		{"log --format=%s HEAD -- . :!old/*", "init\n", ""},
		{"log --format=%s --author Host -- *.go", "init\n", ""},
		{"log --format=%s --follow -- src/main.go", "init\n", ""},
		{"rev-list --count HEAD -- *.md", "1\n", ""},
		{"show --format=%s --name-only HEAD~2 -- *.go", "init\n\nsrc/lib/lib.go\nsrc/main.go\n", ""},
		{"add -n *.txt", "add 'certs/list.txt'\nadd 'new/open.txt'\n", ""},
		{"rm -n --cached *.go", "rm 'src/lib/lib.go'\nrm 'src/main.go'\n", ""},
		{"rm -n -r -- src/* :!*/lib/*", "rm 'src/main.go'\n", ""},
		{"tag -l", "v1.0\nv1.1\n", "deploy-#\nv1.0\nv1.1\n"},
		{"tag -l v*", "v1.0\nv1.1\n", ""},
		{"tag -l *0", "v1.0\n", ""},
		{"tag -l d* v1.1", "v1.1\n", "deploy-#\nv1.1\n"},
		{"branch --list fix/*", "  fix/typo\n", "  fix/#\n  fix/typo\n"},
		{"branch --list --format %(refname:short)* *t*", "fix/typo*\n", ""},
		{"describe --tags --match v*", "v1.0\n", ""},
		{"describe --tags --match v*1", "v1.1\n", ""},
		{"log --format=%s -1 --tags=v*", "no old keys\n", ""},
		{"log --format=%(describe:tags,match=v*0) -1", "v1.0\n", ""},
	} {
		if c.more == "" {
			c.more = c.want
		}
		if got := plain.git(strings.Fields(c.command)...).Stdout; got != c.want {
			t.Errorf("git %s without a hidden name: %q, want %q", c.command, got, c.want)
		}
		if got := strings.ReplaceAll(hidden.git(strings.Fields(c.command)...).Stdout, mark, "#"); got != c.more {
			t.Errorf("git %s with hidden names: %q, want %q", c.command, got, c.more)
		}
	}
}

// The commands that change something do so for the files that the sandbox means.
func TestPatternThatChangesFiles(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		commands string // one after the other
		want     string // the user's status then, "" for none
	}{
		{"add certs/@*", "M  certs/#.pem\n M certs/list.txt\n?? new/\n"},
		{"add *.txt", " M certs/#.pem\nM  certs/list.txt\nA  new/open.txt\n?? new/#.csr\n"},
		{"add -- certs new :!*.pem", " M certs/#.pem\nM  certs/list.txt\nA  new/#.csr\nA  new/open.txt\n"},
		{"add -- certs new :!certs/8*", "M  certs/#.pem\nM  certs/list.txt\nA  new/#.csr\nA  new/open.txt\n"},
		{"add -- certs new :!certs/1*", " M certs/#.pem\nM  certs/list.txt\nA  new/#.csr\nA  new/open.txt\n"},
		{"add -u -- *84* c*/l*", " M certs/#.pem\n M certs/list.txt\n?? new/\n"}, // git adds nothing then
		{"commit -q -m list certs/l*", " M certs/#.pem\n?? new/\n"},
		{"commit -q -m certificate certs/@*", " M certs/list.txt\n?? new/\n"},
		{"checkout -- certs/l*", " M certs/#.pem\n?? new/\n"},
		{"checkout -- certs/@*", " M certs/list.txt\n?? new/\n"},
		{"checkout -- certs/*", "?? new/\n"},
		{"restore certs/@*", " M certs/list.txt\n?? new/\n"},
		{"restore --source=HEAD~1 old/@*", " M certs/#.pem\n M certs/list.txt\n?? new/\n?? old/\n"},
		{"checkout HEAD~1 -- old/*", " M certs/#.pem\n M certs/list.txt\nA  old/#.key\n?? new/\n"},
		{"add certs;reset -q -- certs/@*", " M certs/#.pem\nM  certs/list.txt\n?? new/\n"},
		{"add certs;restore --staged certs/l*", "M  certs/#.pem\n M certs/list.txt\n?? new/\n"},
		{"add new;checkout HEAD -- *1*.*", " M certs/list.txt\nA  new/#.csr\nA  new/open.txt\n"}, // of what only the index has git says nothing
		{"stash push -q -- certs/@*", " M certs/list.txt\n?? new/\n"},
		{"stash push -q -u -- new/@*", " M certs/#.pem\n M certs/list.txt\n?? new/\n"},
		{"stash push -q -m notes -- certs/l*", " M certs/#.pem\n?? new/\n"},
		{"rm -q --cached hosts/@*", " M certs/#.pem\n M certs/list.txt\nD  hosts/#/notes.txt\n?? hosts/#/\n?? new/\n"},
		{"clean -f -q new/o*", " M certs/#.pem\n M certs/list.txt\n?? new/\n"},
	} {
		p, address := hiddenNames(t)
		mark := p.seen(address, p.read(p.proj, ".env"))
		for _, args := range strings.Split(strings.ReplaceAll(c.commands, "@", mark[:len(mark)-4]), ";") {
			if r := p.s.git(t, p.proj, strings.Fields(args)...); r.Code != 0 && !strings.Contains(args, "*84*") {
				t.Errorf("git %s: %+v", args, r)
			}
		}
		if got := strings.ReplaceAll(p.host("status", "--short"), address, "#"); got != c.want {
			t.Errorf("after git %s: %q, want %q", c.commands, got, c.want)
		}
	}
}

// A directory with nothing but new files is one name for git status, and git
// clean takes it as a whole.
func TestPatternOnANewDirectory(t *testing.T) {
	address := strings.Join([]string{"84", "16", "47", "33"}, ".")
	fresh := func() *projected {
		return newProjected(t, map[string]string{".env": "DB_HOST=" + address + "\n", "a.txt": "a\n"}, func(p *projected) {
			p.write(p.real, "hosts/"+address+"/key.txt", "a key\n")
			p.write(p.real, "hosts/"+address+"/cert.txt", "a certificate\n")
			p.write(p.real, "hosts/open/key.txt", "a key\n")
		})
	}
	p := fresh()
	mark := p.seen(address, p.read(p.proj, ".env"))
	says := func(command string) string {
		r := p.s.git(t, p.proj, strings.Fields(command)...)
		return strings.ReplaceAll(fmt.Sprint(r.Code, " ", r.Stdout, r.Stderr), mark, "#")
	}
	for _, c := range []struct{ command, want string }{
		{"status --short -- hosts/8?.??.??.??", "0 "},
		{"status --short -- hosts/7?.??.??.??", "0 "},
		{"status --short -- hosts/8*", "0 "},
		{"status --short -- hosts/" + mark[:len(mark)-1] + "?", "0 ?? hosts/#/\n"},
		{"status --short -- hosts/*", "0 ?? hosts/\n"},
		{"status --short -- hosts/o*", "0 ?? hosts/open/\n"},
		{"status --short -- hosts/*/key.txt", "0 ?? hosts/#/key.txt\n?? hosts/open/key.txt\n"},
		{"clean -n -d -- hosts/8?.??.??.??", "0 "},
		{"clean -n -d -- hosts/7?.??.??.??", "0 "},
		{"clean -n -d -- hosts/8*", "0 "},
		{"clean -n -- hosts/8*", "0 "},
		{"clean -n -d -- hosts/o*", "0 Would remove hosts/open/\n"},
		{"clean -n -d -- hosts/1*", "128 fatal: the pattern takes a file or a directory whose name is redacted here: delete that in the workspace\n"},
	} {
		if got := says(c.command); got != c.want {
			t.Errorf("git %s: %q, want %q", c.command, got, c.want)
		}
	}
	// One pattern may be for the directory and for a file in it.
	for _, guess := range []string{"3", "7"} {
		if got := says("status --short -- hosts/*[" + guess + "t]"); !strings.HasPrefix(got, "128 fatal: the pattern takes something of a directory whose name") {
			t.Errorf("hosts/*[%st]: %q", guess, got)
		}
	}
	p.git("clean", "-f", "-d", "--", "hosts/8*", "hosts/o*")
	if p.read(p.real, "hosts/"+address+"/key.txt") == "" {
		t.Error("git clean deleted it")
	}
	if _, err := os.Stat(filepath.Join(p.real, "hosts/open")); err == nil {
		t.Error("git clean left hosts/open")
	}
}

// In a directory a pattern begins there.
func TestPatternInADirectory(t *testing.T) {
	p, address := hiddenNames(t)
	mark := p.seen(address, p.read(p.proj, ".env"))
	in := func(dir string, args ...string) string {
		r := p.s.git(t, filepath.Join(p.proj, dir), args...)
		return strings.ReplaceAll(fmt.Sprint(r.Code, " ", r.Stdout, r.Stderr), mark, "#")
	}
	for _, c := range []struct{ dir, command, want string }{
		{"certs", "ls-files 8*", "0 "},
		{"certs", "ls-files " + mark[:6] + "*", "0 #.pem\n"},
		{"certs", "ls-files *", "0 #.pem\nlist.txt\n"},
		{"certs", "ls-files -- :!8*", "0 #.pem\nlist.txt\n"},
		{"certs", "log --format=%s -- 8*", "0 "},
		{"certs", "log --format=%s -- " + mark[:6] + "*", "0 init\n"},
		{"certs", "add -n 8*", "128 fatal: pathspec '8*' did not match any files\n"},
		{"src/lib", "ls-files *.go", "0 lib.go\n"},
		{"src", "log --format=%s -- ./*.go", "0 init\n"},
	} {
		if got := in(c.dir, strings.Fields(c.command)...); got != c.want {
			t.Errorf("in %s, git %s: %q, want %q", c.dir, c.command, got, c.want)
		}
	}
}

// Files that the user or the agent adds later, and values that the proxy learns
// later, count from then on.
func TestPatternAfterMoreIsKnown(t *testing.T) {
	password := testkit.Entropy(16, 9801)
	p := newProjected(t, map[string]string{"a.txt": "a\n", "keys/" + strings.ToLower(password) + ".txt": "b\n"}, nil)
	name := strings.ToLower(password)
	if out := p.git("log", "--format=%s", "--", "keys/"+name[:3]+"*").Stdout; out != "init\n" {
		t.Fatalf("the name is open: %q", out)
	}
	p.write(p.real, ".env", "DB_PASSWORD="+name+"\n")
	p.git("status")
	for _, args := range []string{"log --format=%s -- keys/#*", "ls-files keys/#*"} {
		right, wrong := p.git(strings.Fields(strings.ReplaceAll(args, "#", name[:3]))...), p.git(strings.Fields(strings.ReplaceAll(args, "#", "-"))...)
		if right.Stdout != wrong.Stdout {
			t.Errorf("git %s: %q and %q", args, right.Stdout, wrong.Stdout)
		}
	}
	p.host("commit", "-q", "--allow-empty", "-m", "more")
	p.write(p.real, "keys/new-"+name+".txt", "c\n")
	p.host("add", "keys")
	p.host("commit", "-qm", "a new one")
	if out := p.git("log", "--format=%s", "--", "keys/new-"+name[:3]+"*").Stdout; out != "" {
		t.Errorf("the commit since then: %q", out)
	}
	if out := p.git("log", "--format=%s", "--", "keys/new-*").Stdout; out != "a new one\n" {
		t.Errorf("the commit since then: %q", out)
	}
}

// The user has thrown away a branch whose history was read, and git with it.
func TestPatternAfterAHistoryIsGone(t *testing.T) {
	p, address := hiddenNames(t)
	p.host("checkout", "-q", "-f", "-b", "side")
	p.host("commit", "-q", "--allow-empty", "-m", "side")
	p.git("log", "--format=%s", "--", "old/9*")
	p.host("checkout", "-q", "-f", "main")
	p.host("branch", "-D", "side")
	p.host("reflog", "expire", "--expire=now", "--all")
	p.host("gc", "-q", "--prune=now")
	p.host("commit", "-q", "--allow-empty", "-m", "on")
	for _, guess := range []string{address[:3], "9"} {
		if out := p.git("log", "--format=%s", "--", "old/"+guess+"*").Stdout; out != "" {
			t.Errorf("%q: %q", guess, out)
		}
	}
	if out := p.git("log", "--format=%s", "--", "src/*").Stdout; out != "init\n" {
		t.Errorf("src: %q", out)
	}
}

// A pattern is asked about the history that the command reads. Another one that
// git can't read doesn't stand in the way; one that takes for ever does, and one
// with something missing.
func TestPatternOnAHistoryThatGitCantRead(t *testing.T) {
	p, _ := hiddenNames(t)
	p.write(p.real, ".git/refs/remotes/origin/gone", strings.Repeat("12", 20)+"\n")
	if out := p.git("log", "--format=%s", "--", "src/*").Stdout; out != "init\n" {
		t.Errorf("log: %q", out)
	}
	refuses := func(why string) {
		t.Helper()
		if r := p.s.git(t, p.proj, "log", "--format=%s", "--", "src/*"); r.Code != refused || !strings.Contains(r.Stderr, "the names in the history can't be read") {
			t.Errorf("log, %s: %+v", why, r)
		}
	}
	p.host("commit", "-q", "--allow-empty", "-m", "on")
	wait := p.s.names.wait
	p.s.names.wait = 0
	refuses("in no time")
	if out := p.git("log", "--format=%s", "--", "src").Stdout; out != "init\n" {
		t.Errorf("log of a directory: %q", out)
	}
	p.s.names.wait, p.s.names.past = wait, nil
	tree := strings.TrimSpace(p.host("rev-parse", "HEAD~2^{tree}"))
	if err := os.Remove(filepath.Join(p.real, ".git/objects", tree[:2], tree[2:])); err != nil {
		t.Fatal(err)
	}
	refuses("a tree is missing")
}

// There is no commit yet, and no file.
func TestPatternInANewRepository(t *testing.T) {
	p := newProjected(t, map[string]string{"a.txt": "a\n"}, func(p *projected) {
		p.host("checkout", "-q", "--orphan", "new")
		p.host("rm", "-rfq", ".")
	})
	for command, want := range map[string]string{
		"ls-files *.go": "0 ", "status --short *.go": "0 ", "diff --name-only -- *.go": "0 ", "tag -l v*": "0 ",
		"add *.go": "128 fatal: pathspec '*.go' did not match any files\n",
	} {
		r := p.s.git(t, p.proj, strings.Fields(command)...)
		if got := fmt.Sprint(r.Code, " ", r.Stdout, r.Stderr); got != want {
			t.Errorf("git %s: %q, want %q", command, got, want)
		}
	}
	if r := p.s.git(t, p.proj, "log", "--", "*.go"); !strings.Contains(r.Stderr, "does not have any commits yet") {
		t.Errorf("git log: %+v", r)
	}
	p.write(p.proj, "main.go", "package main\n")
	p.git("add", "*.go")
	p.git("commit", "-m", "one", "--", "*.go")
	if out := p.git("log", "--format=%s", "--", "*.go").Stdout; out != "one\n" {
		t.Errorf("git log: %q", out)
	}
}

// In a project whose files are named after what is hidden, each pattern would be
// a long list, but a star that takes in all of the name needs none.
func TestPatternOverManyHiddenNames(t *testing.T) {
	t.Parallel()
	tree := map[string]string{"src/main.go": "package main\n"}
	for i := range 1000 {
		tree[fmt.Sprintf("customers/%s%d@shop.example.com/invoice-%d.json", strings.ToLower(testkit.Entropy(6, uint64(i))), i, i)] = "{}\n"
	}
	p := newProjected(t, tree, nil)
	if out := p.git("ls-files", "*.go").Stdout; out != "src/main.go\n" {
		t.Errorf("*.go: %q", out)
	}
	if out := p.git("ls-files", "customers/*").Stdout; strings.Count(out, "\n") != 1000 {
		t.Errorf("customers/*: %d", strings.Count(out, "\n"))
	}
	if out := p.git("ls-files", "customers/a*").Stdout; strings.Contains(out, "customers") {
		t.Errorf("customers/a*: %.300q", out)
	}
	if out := p.git("log", "--format=%s", "--", "customers/a*").Stdout; out != "" {
		t.Errorf("log: %.300q", out)
	}
}

// More names than a command line holds.
func TestPatternOverTooManyHiddenNames(t *testing.T) {
	specs := []pathspec{newPathspec("", "customers/a*")}
	for _, c := range []struct {
		names int
		ok    bool
	}{{5_000, true}, {10_000, false}} {
		var all []name
		for i := range c.names {
			real := fmt.Sprintf("customers/%06d/invoice.json", i)
			all = append(all, name{real: real, parts: []rune("customers/x/invoice.json"), shown: "customers/__redacted/invoice.json"})
			all[i].parts[len("customers/")] = hole
		}
		list, why := knownList(specs, all, false)
		if (why == nil) != c.ok || c.ok && len(list) != c.names+1 {
			t.Errorf("%d names: %d arguments, %v", c.names, len(list), why)
		}
	}
}

// The remote says which refs it has, and is asked for all: what matches is
// looked for in what the sandbox gets of them.
func TestPatternOnARemote(t *testing.T) {
	t.Parallel()
	address := strings.Join([]string{"84", "16", "47", "33"}, ".")
	o := newOriginAhead(t, httpsRemote, map[string]string{".env": "DB_HOST=" + address + "\n"}, nil)
	for _, ref := range []string{"refs/tags/deploy-" + address, "refs/tags/v1.0", "refs/heads/fix/" + address, "refs/heads/fix/typo"} {
		o.remoteGit("update-ref", ref, "main")
	}
	o.host("tag", "host-"+address)
	o.git("status")
	mark := o.seen(address, o.read(o.proj, ".env"))
	refs := func(args ...string) string {
		r := o.run(args...)
		var names []string
		for _, l := range strings.Split(strings.TrimSpace(r.Stdout), "\n") {
			_, ref, _ := strings.Cut(l, "\t")
			names = append(names, ref)
		}
		return strings.ReplaceAll(fmt.Sprint(r.Code, " ", strings.Join(names, " "), r.Stderr), mark, "#")
	}
	for _, c := range []struct{ command, want string }{
		{"ls-remote --tags origin deploy-8*", "0 "},
		{"ls-remote --tags origin deploy-9*", "0 "},
		{"ls-remote --exit-code origin deploy-8*", "2 "},
		{"ls-remote --exit-code origin deploy-9*", "2 "},
		{"ls-remote origin deploy-" + mark[:len(mark)-4] + "*", "0 refs/tags/deploy-#"},
		{"ls-remote --tags origin v1.*", "0 refs/tags/v1.0"},
		{"ls-remote origin fix/*", "0 refs/heads/fix/# refs/heads/fix/typo"},
		{"ls-remote --heads origin main fix/t*", "0 refs/heads/fix/typo refs/heads/main"},
		{"ls-remote origin main", "0 refs/heads/main"},
	} {
		if got := refs(strings.Fields(c.command)...); got != c.want {
			t.Errorf("git %s: %q, want %q", c.command, got, c.want)
		}
	}
	for _, c := range []string{"fetch origin refs/heads/fix/8*:refs/remotes/origin/fix/8*", "fetch origin refs/heads/fix/9*:refs/remotes/origin/fix/9*",
		"fetch origin tag deploy-*", "fetch origin ^refs/heads/fix/8* refs/heads/*:refs/remotes/origin/*", "pull origin refs/heads/fix/8*",
		"push origin refs/tags/host-8*", "push origin refs/tags/host-9*", "push -n origin refs/tags/*-8*", "push -n --prune origin refs/tags/v*:refs/tags/v*"} {
		if r := o.run(strings.Fields(c)...); r.Code != refused || !strings.Contains(r.Stderr, "a star stands for a whole part of a name") {
			t.Errorf("git %s: %+v", c, r)
		}
	}
	for _, c := range []string{"fetch origin refs/heads/*:refs/remotes/origin/*", "fetch origin +refs/heads/fix/*:refs/remotes/origin/fix/*", "push -n origin refs/tags/v*",
		"push -n origin refs/heads/*:refs/heads/*"} {
		if r := o.run(strings.Fields(c)...); r.Code != 0 {
			t.Errorf("git %s: %+v", c, r)
		}
	}
}

// What a message of the proxy's says of a file is no more than git's own.
func TestRefusalHidesAName(t *testing.T) {
	p, address := hiddenNames(t)
	p.write(p.real, ".gitignore", "*.p12\n")
	p.write(p.real, "keys/"+address+".p12", "a key\n")
	r := p.s.git(t, p.proj, "add", "-f", "keys")
	if testkit.AssertNoLeak(t, r.Stderr, "git add -f", address); !strings.Contains(r.Stderr, "is a secret file the repository ignores") {
		t.Errorf("git add -f: %+v", r)
	}
	if err := os.MkdirAll(filepath.Join(p.real, "sub-"+address, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	p.host("update-index", "--add", "--cacheinfo", "160000,"+strings.TrimSpace(p.host("rev-parse", "HEAD"))+",sub-"+address)
	r = p.s.git(t, p.proj, "status")
	if testkit.AssertNoLeak(t, r.Stderr, "git status", address); !strings.Contains(r.Stderr, "the index holds a repository") {
		t.Errorf("git status: %+v", r)
	}
}

// What the sandbox knows of a name without a pattern of the command line. Each
// takes as many questions as a pattern did.
func TestOtherWaysToAHiddenName(t *testing.T) {
	p, address := hiddenNames(t)
	mark := p.seen(address, p.read(p.proj, ".env"))
	says := func(f, content string, args ...string) string {
		p.write(p.proj, f, content)
		defer os.Remove(filepath.Join(p.proj, f))
		return p.git(args...).Stdout
	}
	right, wrong := address[:3], "85."
	testkit.Check(t, testkit.Leak, says(".gitattributes", "certs/"+right+"* -diff\n", "diff", "--stat", "--", "certs") ==
		says(".gitattributes", "certs/"+wrong+"* -diff\n", "diff", "--stat", "--", "certs"), "an attribute for certs/%s* shows in the diff", right)
	testkit.Check(t, testkit.Leak, says(".gitignore", "new/"+right+"*\n", "status", "--short", "-uall", "new") ==
		says(".gitignore", "new/"+wrong+"*\n", "status", "--short", "-uall", "new"), "new/%s* in a .gitignore shows in the status", right)
	// Git's lists go by the real name: it stands before one of the sandbox's or
	// behind it.
	before := func(own string) bool {
		out := says("new/"+own, "x\n", "ls-files", "-o", "--exclude-standard", "new")
		return strings.Index(out, mark) < strings.Index(out, own)
	}
	testkit.Check(t, testkit.Leak, before("83") == before("85"), "the place in a list says that the name lies between two others")
}

// Which option takes the next argument for its value is git's to say. A pattern
// behind one that doesn't is a path, and has to be read as one.
func TestOptionsWithAValue(t *testing.T) {
	p := newProjected(t, map[string]string{"a.txt": "a\n"}, nil)
	git := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = p.real
		out, _ := cmd.CombinedOutput() // that of a usage, or of an error
		return string(out)
	}
	usage := regexp.MustCompile(`(?m)^ +(-\S+(?:, -\S+)*)( <)?`)
	for _, sub := range append([]string{"branch", "tag"}, takesPaths...) {
		takes := map[string]bool{}
		if slices.Contains([]string{"log", "show", "diff", "rev-list"}, sub) {
			for _, opts := range commands[sub].opts {
				for o := range opts {
					if out := git(sub, o, "no-such*", "--"); !strings.Contains(out, "unrecognized argument: "+o) {
						takes[o] = !strings.Contains(out, "bad revision 'no-such*'")
					}
				}
			}
		} else {
			help := git(append(strings.Fields(strings.ReplaceAll(sub, "stash", "stash push")), "-h")...)
			for _, m := range usage.FindAllStringSubmatch(help, -1) {
				for _, o := range strings.Split(m[1], ", ") {
					o, _, _ = strings.Cut(strings.ReplaceAll(o, "[no-]", ""), "[")
					takes[o] = m[2] != ""
				}
			}
		}
		if len(takes) < 5 {
			t.Errorf("git %s: options %v", sub, takes)
		}
		for _, opts := range commands[sub].opts {
			for o := range opts {
				if want, known := takes[o]; known && slices.Contains(valued[sub], o) != want {
					t.Errorf("git %s %s takes the next argument: %v", sub, o, want)
				}
			}
		}
	}
}

func TestPathspecIsReadAsGitDoes(t *testing.T) {
	for _, c := range []struct {
		prefix, arg string
		takes, not  []string
	}{
		{"", "certs", []string{"certs", "certs/a"}, []string{"certs2", "x/certs"}},
		{"", "certs/", []string{"certs/a"}, []string{"certs"}},
		{"", ".", []string{"a", "b/c"}, nil},
		{"src/", ".", []string{"src/a"}, []string{"a"}},
		{"src/", "*.go", []string{"src/a.go", "src/b/a.go"}, []string{"a.go"}},
		{"src/", ":!/*.go", []string{"src/a.go", "a.go"}, nil},
		{"src/", ":!:a", []string{"src/a"}, []string{"a"}},
		{"", ":(icase)SRC", []string{"src/a", "SRC"}, []string{"srcs"}},
		{"", ":(icase)*.GO", []string{"a.go"}, nil},
		{"", "./src//*.go", []string{"src/a.go"}, []string{"a.go"}},
		{"s[x/", "*.go", []string{"s[x/a.go"}, []string{"sx/a.go"}},
	} {
		p := newPathspec(c.prefix, c.arg)
		if p.not != strings.HasPrefix(c.arg, ":!") {
			t.Errorf("%q: %+v", c.arg, p)
		}
		for _, f := range slices.Concat(c.takes, c.not) {
			if want := slices.Contains(c.takes, f); p.takes(f) != want {
				t.Errorf("in %q, %q takes %q: %v", c.prefix, c.arg, f, !want)
			}
		}
	}
}
