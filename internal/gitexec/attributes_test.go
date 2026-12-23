package gitexec

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"redactproxy/internal/testkit"
)

// inUTF16 is s as git's working-tree-encoding=UTF-16LE writes it.
func inUTF16(s string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return string(b)
}

// What an attributes file says of a file's encoding doesn't hold for the
// sandbox's git, wherever that file is and whoever wrote it: a checkout writes
// the text as it is committed, and a diff compares it as it is. A password that
// is a plain word is known nowhere but in its place, so nothing else would hide
// it in another encoding.
func TestEncodingOfTheSandboxIsOff(t *testing.T) {
	t.Parallel()
	const word = "sunshine"
	secret := testkit.Entropy(24, 8701)
	conf := "db:\n  password: \"" + secret + "\"\n  user: app\nmail:\n  password: " + word + "\n"
	for _, enc := range []string{"UTF-16LE", "UTF-16", "UTF-32BE", "IBM037", "UTF-7"} {
		attr := " working-tree-encoding=" + enc
		for name, attributes := range map[string]map[string]string{
			"for the file":           {".gitattributes": "conf/app.yml" + attr + "\n"},
			"for all files":          {".gitattributes": "*" + attr + "\n"},
			"in the file's folder":   {"conf/.gitattributes": "app.yml" + attr + "\n"},
			"by a name for them all": {".gitattributes": "[attr]wide" + attr + "\nconf/app.yml wide\n"},
		} {
			p := newProjected(t, map[string]string{"conf/app.yml": conf, "a.txt": "a\n"}, nil)
			seen := p.read(p.proj, "conf/app.yml")
			for f, c := range attributes {
				p.write(p.proj, f, c)
			}
			// As git reads the file: two bytes of it as one character, and so in
			// a diff and in the index.
			p.write(p.proj, "conf/app.yml", seen+"port: 1\n")
			shown := []string{p.git("diff", "conf/app.yml").Stdout, p.git("status").Stdout}
			p.git("add", "conf/app.yml")
			shown = append(shown, p.git("show", ":conf/app.yml").Stdout, p.git("diff", "--cached").Stdout)
			p.git("reset", "--hard")
			// As git writes it.
			for f, c := range attributes {
				p.write(p.proj, f, c)
			}
			if err := os.Remove(filepath.Join(p.proj, "conf/app.yml")); err != nil {
				t.Fatal(err)
			}
			p.git("checkout", "--", "conf/app.yml")
			for _, s := range append(shown, p.read(p.proj, "conf/app.yml")) {
				if i := strings.IndexFunc(s, func(r rune) bool { return r > 0x7e || r == 0 }); i >= 0 {
					t.Errorf("%s, %s: the sandbox sees %q", enc, name, s[i:min(i+60, len(s))])
				}
				testkit.AssertNoLeak(t, s, enc, secret, word)
			}
			if got := p.read(p.real, "conf/app.yml"); got != conf {
				t.Errorf("%s, %s: the real file is %q", enc, name, got)
			}
		}
	}
}

// The commit that the sandbox checks out brings the attributes. The hash of a
// file's content ($Id$) isn't written into it either. Then the user's own git
// goes by them as ever.
func TestEncodingOfACommitIsOff(t *testing.T) {
	secret := testkit.GitHub(8702)
	p := newProjected(t, map[string]string{"README.md": "hi\n"}, func(p *projected) {
		p.host("switch", "-q", "-c", "other")
		p.write(p.real, "creds.txt", "TOKEN="+secret+"\n")
		p.write(p.real, "app.conf", "id: $Id$\nMODE=x\n")
		p.write(p.real, "notes.txt", "one\n")
		p.host("add", "-A")
		p.host("commit", "-q", "-m", "files")
		p.write(p.real, ".gitattributes", "creds.txt working-tree-encoding=UTF-16LE\nnotes.txt working-tree-encoding=UTF-8\napp.conf ident\n")
		p.host("add", ".gitattributes")
		p.host("commit", "-q", "-m", "attributes")
		p.host("switch", "-q", "main")
	})
	r := p.git("switch", "other")
	if got := p.read(p.real, "creds.txt"); got != "TOKEN="+secret+"\n" {
		t.Errorf("the real file: %q", got)
	}
	if !strings.Contains(r.Stderr, "creds.txt: written in UTF-8, not in the encoding") || strings.Contains(r.Stderr, "notes.txt") {
		t.Errorf("the sandbox reads %q", r.Stderr)
	}
	if seen := p.read(p.proj, "creds.txt"); !strings.Contains(seen, "TOKEN=__redacted_") {
		t.Errorf("the sandbox sees %q", seen)
	}
	if got := p.read(p.real, "app.conf"); got != "id: $Id$\nMODE=x\n" {
		t.Errorf("the real app.conf: %q", got)
	}
	for _, line := range []string{"reset --hard", "switch main"} { // it is said once
		if r := p.git(strings.Fields(line)...); strings.Contains(r.Stderr, "UTF-8") {
			t.Errorf("git %s: %q", line, r.Stderr)
		}
	}
	p.host("switch", "-q", "other")
	if got := p.read(p.real, "creds.txt"); got != inUTF16("TOKEN="+secret+"\n") {
		t.Errorf("the user's git wrote %q", got)
	}
	if got := p.read(p.real, "app.conf"); !strings.Contains(got, "$Id: ") {
		t.Errorf("the user's git wrote %q", got)
	}
}

// The projection knows the lines that git puts around a conflict, by their
// length too.
func TestConflictHasTheUsualMarks(t *testing.T) {
	secret := testkit.GitHub(8703)
	p := newProjected(t, map[string]string{".gitattributes": "* conflict-marker-size=30\n", "a.env": "MODE=a\nTOKEN=" + secret + "\n"}, func(p *projected) {
		p.host("switch", "-q", "-c", "side")
		p.write(p.real, "a.env", "MODE=b\nTOKEN="+secret+"\n")
		p.host("commit", "-q", "-am", "b")
		p.host("switch", "-q", "main")
		p.write(p.real, "a.env", "MODE=c\nTOKEN="+secret+"\n")
		p.host("commit", "-q", "-am", "c")
	})
	if r := p.s.git(t, p.proj, "merge", "side"); r.Code == 0 {
		t.Fatalf("no conflict: %+v", r)
	}
	seen := p.read(p.proj, "a.env")
	if !strings.HasPrefix(seen, "<<<<<<< HEAD\nMODE=c\n=======\nMODE=b\n>>>>>>> side\nTOKEN=__redacted_") {
		t.Errorf("the sandbox sees %q", seen)
	}
	testkit.AssertNoLeak(t, seen, "the conflict", secret)
}

// A file that is in another encoding on the disk, as its attributes say, would
// go into a commit as raw bytes, and in UTF-8 onto the disk. A command that does
// either is refused, and says so. All others run.
func TestFilesInTheirEncodingAreLeft(t *testing.T) {
	const script = "Write-Output 'Ünal'\r\n"
	in := map[string]string{"committed": ".gitattributes", "not committed yet": ".gitattributes", "the user's alone": ".git/info/attributes"}
	if testkit.AnyCase(t, t.TempDir()) {
		in["by a name that git finds on a Mac"] = ".GitAttributes"
	}
	for where, f := range in {
		p := newProjected(t, map[string]string{"main.go": "package main\n", "README.md": "hi\n"}, func(p *projected) {
			p.write(p.real, f, "*.ps1 text working-tree-encoding=UTF-16LE eol=crlf\n*.md working-tree-encoding=UTF-8\n")
			p.write(p.real, "tools/run.ps1", inUTF16(script))
			old := time.Now().Add(-time.Hour) // git looks into a file as new as its index
			if err := os.Chtimes(filepath.Join(p.real, "tools/run.ps1"), old, old); err != nil {
				t.Fatal(err)
			}
			p.host("add", "-A")
			if where == "not committed yet" {
				p.host("reset", "-q", f)
			}
			p.host("commit", "-q", "-m", "a script")
			p.host("branch", "other")
		})
		blob := p.host("rev-parse", "HEAD:tools/run.ps1")
		p.write(p.proj, "main.go", "package main // changed\n")
		p.write(p.proj, "README.md", "hello\n")
		for _, args := range [][]string{{"status"}, {"diff"}, {"log", "-p"}, {"add", "main.go", "README.md"}, {"commit", "-m", "mine"}, {"switch", "-c", "new"},
			{"stash", "list"}, {"reset"}, {"restore", "--staged", "README.md"}, {"show", "HEAD:tools/run.ps1"}} {
			p.git(args...)
		}
		// The user's editor saves it, or the disk says so in a container.
		p.write(p.real, "tools/run.ps1", inUTF16(script+"exit\r\n"))
		p.write(p.proj, "main.go", "package main // again\n")
		p.git("add", "main.go")
		p.git("commit", "-m", "mine too")
		for _, args := range [][]string{{"add", "-A"}, {"add", "tools"}, {"commit", "-am", "x"}, {"stash"}, {"switch", "other"},
			{"checkout", "--", "tools/run.ps1"}, {"checkout", "other"}, {"restore", "."}, {"reset", "--hard"}, {"merge", "other"}, {"rebase", "other"},
			{"revert", "HEAD"}, {"cherry-pick", "HEAD~1"}} {
			if r := p.s.git(t, p.proj, args...); r.Code != refused || !strings.Contains(r.Stderr, "tools/run.ps1 stands on the disk in the encoding") {
				t.Errorf("%s: git %v: %+v", where, args, r)
			}
		}
		if got := p.read(p.real, "tools/run.ps1"); got != inUTF16(script+"exit\r\n") {
			t.Errorf("%s: the script is %q", where, got)
		}
		if got := p.host("rev-parse", "HEAD:tools/run.ps1"); got != blob {
			t.Errorf("%s: the script in the commit is %q", where, p.host("show", "HEAD:tools/run.ps1"))
		}
	}
}

// aside puts a script in the place of git: it runs before each command that has
// attributes of ours, and then git.
func aside(t *testing.T, script string) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	sh := "#!/bin/sh\nif [ -n \"$GIT_COMMON_DIR\" ]; then\n(\nunset GIT_COMMON_DIR\nPATH=" + filepath.Dir(git) + ":$PATH\n" + script + "\n) >&2\nfi\nexec " + git + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(sh), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

// While the sandbox's git runs, the user commits on the host: his attributes
// are there, and his script goes into the commit in UTF-8. When that git is
// killed, or the proxy, they are still what they were.
func TestUsersAttributesMeanwhile(t *testing.T) {
	const own = "*.ps1 working-tree-encoding=UTF-16LE\n"
	p := newProjected(t, map[string]string{"a.txt": "a\n"}, func(p *projected) { p.write(p.real, ".git/info/attributes", own) })
	before := p.files(".git")
	aside(t, "cd "+p.real+`
printf 'e\000x\000i\000t\000' > run.ps1
git add run.ps1
git -c user.name=Host -c user.email=host@example.com commit -q -m "by hand" run.ps1`)
	p.git("status")
	if got := p.host("show", "HEAD:run.ps1"); got != "exit" {
		t.Errorf("the user's commit has %q", got)
	}
	aside(t, "kill -9 $$")
	if r := p.s.git(t, p.proj, "status"); r.Code == 0 {
		t.Fatalf("git was not killed: %+v", r)
	}
	if got := p.read(p.real, ".git/info/attributes"); got != own {
		t.Errorf("the user's attributes: %q", got)
	}
	for _, f := range p.files(".git") {
		if !slices.Contains(before, f) && !strings.HasPrefix(f, ".git/objects/") && f != ".git/COMMIT_EDITMSG" {
			t.Errorf("left behind: %s", f)
		}
	}
}

// files lists the files below a directory of the real repository.
func (p *projected) files(dir string) (files []string) {
	filepath.WalkDir(filepath.Join(p.real, dir), func(f string, _ os.DirEntry, err error) error {
		rel, _ := filepath.Rel(p.real, f)
		files = append(files, rel)
		return err
	})
	return files
}
