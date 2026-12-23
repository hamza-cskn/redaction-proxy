package gitexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// A Mac's disk, and a Windows drive's, takes names that differ in case only for one,
// and a Mac's takes é for e with an accent behind it. With TMPDIR on such a disk the
// tests run on it here.

// hostRename gives the user's file from the name to, in two steps: not each disk that
// takes both for one name does it at once.
func (p *projected) hostRename(from, to string) {
	p.t.Helper()
	tmp := filepath.Join(p.real, from+".tmp")
	for _, r := range [][2]string{{filepath.Join(p.real, from), tmp}, {tmp, filepath.Join(p.real, to)}} {
		if err := os.Rename(r[0], r[1]); err != nil {
			p.t.Fatal(err)
		}
	}
}

// The user renames the file in case only, and changes the lines around the word: only
// the file tells then that it is hidden there. On a disk that takes both for one name
// git goes on calling the file by the old one, and the sandbox has it by the new one.
func TestMovedWordInAFileRenamedInCase(t *testing.T) {
	const head = "services:\n  db:\n    environment:\n      MYSQL_PASSWORD: "
	const list = "\nroles:\n- admin # role\nlist:\n"
	for _, later := range []bool{false, true} { // in the session, and between two
		p := newProjected(t, map[string]string{"Compose.yml": head + "admin" + list, "z.txt": "z\n"}, func(p *projected) {
			p.host("config", "core.ignorecase", "true")
		})
		mk := p.seen("admin", p.read(p.proj, "Compose.yml"))
		p.write(p.proj, "Compose.yml", p.read(p.proj, "Compose.yml")+"- a\n- "+mk+"\n- b\n")
		p.git("commit", "-am", "moved")
		p.hostRename("Compose.yml", "compose.yml")
		p.write(p.real, "compose.yml", head+"admin"+list+"- 1\n- 2\n- admin\n- 3\n")
		for i := range 3 {
			if later || i > 1 {
				p = p.relaunch()
			}
			p.git("status")
			if got, want := p.read(p.proj, "compose.yml"), head+mk+list+"- 1\n- 2\n- "+mk+"\n- 3\n"; got != want {
				t.Errorf("the sandbox has %q, want %q", got, want)
			}
			p.asInFiles("admin", []string{"# role"}, "diff", "HEAD")
		}
	}
}

// What the sandbox does to a file whose name was changed in case only is in the very
// next commit. Git asks for the file by its own name for it, and of a folder that a Mac
// shares with a container Linux remembers for a moment what a name led to.
func TestCommitOfAFileRenamedInCase(t *testing.T) {
	const old, now = "Readme.md", "README.md"
	for name, c := range map[string]struct {
		do   func(p *projected)
		want string // the file in the commit
	}{
		"by the user, then edited": {func(p *projected) {
			p.hostRename(old, now)
			p.git("status")
			p.write(p.proj, now, "edited\n")
		}, "edited\n"},
		"by the user, then deleted": {func(p *projected) {
			p.hostRename(old, now)
			p.git("status")
			p.remove(now)
		}, ""},
		"by the sandbox, and edited": {func(p *projected) {
			p.remove(old)
			p.write(p.proj, now, "edited\n")
		}, "edited\n"},
		"by the sandbox's git, then edited": {func(p *projected) {
			p.git("mv", old, now)
			p.write(p.proj, now, p.read(p.proj, now)+"edited\n")
		}, "one\nedited\n"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProjected(t, map[string]string{old: "one\n", "z.txt": "z\n"}, nil)
			p.git("status")
			c.do(p)
			p.git("add", "-A")
			p.git("commit", "-m", "two")
			got, files := "", strings.Fields(p.host("ls-tree", "-r", "--name-only", "HEAD"))
			for _, f := range files {
				if f != "z.txt" {
					got += p.host("show", "HEAD:"+f)
				}
			}
			if got != c.want {
				t.Errorf("the commit has %q, in %q, want %q", got, files, c.want)
			}
			if out := p.host("status", "--porcelain"); out != "" {
				t.Errorf("the user's status: %q", out)
			}
			for side, dir := range map[string]string{"sandbox": p.proj, "user": p.real} {
				if all, _ := filepath.Glob(filepath.Join(dir, "[Rr]*")); len(all) != min(len(c.want), 1) || len(all) > 0 && filepath.Base(all[0]) != now {
					t.Errorf("the %s has %q", side, all)
				}
			}
		})
	}
}

// otherCase has the branch other, on which README.md is in the place of Readme.md, and
// src in that of Src.
func (p *projected) otherCase() {
	p.t.Helper()
	blob := func(text string) string {
		p.write(p.real, ".git/text", text)
		return strings.TrimSpace(p.host("hash-object", "-w", ".git/text"))
	}
	p.host("switch", "-q", "-c", "other")
	p.host("rm", "-rq", "--cached", ".")
	for f, text := range map[string]string{"README.md": "two\n", "src/in/x.go": "x\n", "z.txt": "changed\n"} {
		p.host("update-index", "--add", "--cacheinfo", "100644,"+blob(text)+","+f)
	}
	p.host("commit", "-qm", "renamed")
	p.host("symbolic-ref", "HEAD", "refs/heads/main")
	p.host("reset", "-q")
	p.host("config", "core.checkStat", "minimal") // the numbers of files can go by their names
}

const (
	onMain  = "== /Readme.md\none\n\n== /Src/in/x.go\nx\n\n"
	onOther = "== /README.md\ntwo\n\n== /src/in/x.go\nx\n\n"
)

// asOnAMac puts in git's place one that does what git does in a folder that a Mac shares
// with a container: on the way to such a branch it deletes both, and can't write them.
func asOnAMac(t *testing.T) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(`#!/bin/sh
for to; do :; done
case " $* " in
*' switch '*) `+git+` "$@" || exit; set README.md src; [ $to = other ] || set Readme.md Src; rm -r $1 $2; code=0;;
*' merge '*) rm -r Readme.md Src; set README.md src; code=1;;
*) exec `+git+` "$@";;
esac
echo "error: unable to unlink old '$1': No such file or directory
error: unable to create file $2/in/x.go: No such file or directory" >&2
exit $code
`), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestSwitchToANameInOtherCase(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T){"as it is here": func(*testing.T) {}, "in a Mac's folder": asOnAMac} {
		t.Run(name, func(t *testing.T) {
			p := newProjected(t, map[string]string{"Readme.md": "one\n", "Src/in/x.go": "x\n", "z.txt": "z\n"}, (*projected).otherCase)
			prepare(t)
			for range 2 {
				for _, c := range [][2]string{{"other", onOther + "== /z.txt\nchanged\n\n"}, {"main", onMain + "== /z.txt\nz\n\n"}} {
					p.git("switch", "-q", c[0])
					if sandbox, user := tree(t, p.proj), tree(t, p.real); sandbox != c[1] || user != c[1] {
						t.Errorf("on %s the sandbox has\n%sthe user\n%swant\n%s", c[0], sandbox, user, c[1])
					}
					if out := p.git("status", "--porcelain").Stdout; out != "" {
						t.Errorf("on %s: %q", c[0], out)
					}
				}
			}
		})
	}
}

// A merge that brings such names ends there in a Mac's folder. What it has deleted is
// back then, and the sandbox is told what it can do.
func TestMergeOfANameInOtherCase(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T){"as it is here": func(*testing.T) {}, "in a Mac's folder": asOnAMac} {
		t.Run(name, func(t *testing.T) {
			p := newProjected(t, map[string]string{"Readme.md": "one\n", "Src/in/x.go": "x\n", "z.txt": "z\n"}, (*projected).otherCase)
			prepare(t)
			r := p.tries("merge", "other")
			sandbox, user := tree(t, p.proj), tree(t, p.real)
			ok := strings.HasPrefix(sandbox, onOther)
			if r.Code != 0 { // which of its two names a folder has then is git's
				ok = strings.HasPrefix(strings.ToLower(sandbox), strings.ToLower(onMain)) && strings.Contains(r.Stderr, "on the host")
			}
			if !ok || sandbox != user {
				t.Errorf("after %+v the sandbox has\n%sthe user\n%s", r, sandbox, user)
			}
		})
	}
}

// The sandbox renames the file, and the next thing is a command of git's that changes
// files. That git goes on calling it by the old name is no name that it has just given.
func TestGitAfterARenameInCase(t *testing.T) {
	p := newProjected(t, map[string]string{"Readme.md": "one\n", "z.txt": "z\n"}, nil)
	p.git("status")
	p.remove("Readme.md")
	p.write(p.proj, "README.md", "one\n")
	for _, args := range [][]string{{"switch", "-c", "other"}, {"commit", "-am", "renamed", "--allow-empty"}, {"reset", "--hard"}} {
		p.git(args...)
		for side, dir := range map[string]string{"sandbox": p.proj, "user": p.real} {
			if all, _ := filepath.Glob(filepath.Join(dir, "[Rr]*")); len(all) != 1 || filepath.Base(all[0]) != "README.md" {
				t.Errorf("after %q the %s has %q", args, side, all)
			}
		}
	}
}

func (p *projected) remove(f string) {
	p.t.Helper()
	if err := os.Remove(filepath.Join(p.proj, f)); err != nil {
		p.t.Fatal(err)
	}
}

// Programs of a Mac write ü as u with two dots behind it, and git there commits it as
// one letter (core.precomposeunicode). The proxy's git is Linux's and can't do that.
// Left open: it finds the file by the name in the repository, and by the one on the
// disk once more, so "git add -A" in the sandbox adds it a second time.
func TestGitWithAnAccentInBothForms(t *testing.T) {
	const composed, apart = "\u00fcber.txt", "u\u0308ber.txt"
	p := newProjected(t, map[string]string{composed: "one\n", "z.txt": "z\n"}, func(p *projected) {
		p.host("config", "core.precomposeunicode", "false") // as if this were the proxy's
		p.hostRename(composed, apart)
	})
	want, gap := composed, testkit.Wrong
	if _, err := os.Lstat(filepath.Join(p.real, composed)); err != nil { // two names here
		want, gap = apart, testkit.Works
	}
	p.git("add", "-A")
	got := p.git("ls-files", "-z").Stdout
	testkit.Check(t, gap, got == want+"\x00z.txt\x00", "the repository has %+q, want %+q", got, want)
}
