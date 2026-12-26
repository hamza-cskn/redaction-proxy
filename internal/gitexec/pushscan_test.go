package gitexec

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// held reports that a push waits for the user's approval of one value, and that
// the remote is as it was.
func (o *origin) held(args ...string) error {
	o.t.Helper()
	before, waiting := o.remoteGit("for-each-ref"), len(o.st.Pending())
	r := o.run(args...)
	switch {
	case r.Code != refused || !strings.Contains(r.Stderr, "approval"):
		return fmt.Errorf("not held: %+v", r)
	case len(o.st.Pending()) != waiting+1:
		return fmt.Errorf("%d values wait", len(o.st.Pending())-waiting)
	case o.remoteGit("for-each-ref") != before:
		return fmt.Errorf("the remote has it")
	}
	return nil
}

// Git prints no lines of a file that it takes for a binary one: by its bytes, or
// because a .gitattributes says so, which the sandbox writes. A secret in such a
// file waits for the user's approval like any other.
func TestPushReadsWhatIsCalledBinary(t *testing.T) {
	const image = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00"
	o := newOrigin(t, httpsRemote, nil)
	seed := uint64(8720)
	for name, c := range map[string]struct {
		attributes, before string
		in                 func(string) string
	}{
		"-diff":                    {attributes: "*.txt -diff\n"},
		"binary":                   {attributes: "* binary\n"},
		"a driver without a diff":  {attributes: "*.txt diff=none\n"},
		"zero bytes":               {before: "a\x00b\n"},
		"behind the bytes":         {before: image + "\n" + image},
		"in the line of the bytes": {before: image},
		"in UTF-16":                {in: inUTF16},
		"in UTF-16, the other way": {before: "\ufeff", in: func(s string) string { return wideText(binary.BigEndian, 2, s) }},
		"in UTF-32":                {in: func(s string) string { return wideText(binary.LittleEndian, 4, s) }},
	} {
		seed++
		o.git("reset", "--hard", "origin/main")
		o.write(o.proj, ".gitattributes", c.attributes)
		text := c.before + "API_TOKEN=" + testkit.GitHub(seed) + "\n"
		if c.in != nil {
			text = c.in(text)
		}
		o.write(o.proj, fmt.Sprintf("new%d.txt", seed), text)
		o.git("add", "-A")
		if r := o.run("commit", "-m", "a file"); r.Code != 0 {
			t.Fatalf("%s: %+v", name, r)
		}
		if err := o.held("push", "origin", "main"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A picture without one goes.
	o.git("reset", "--hard", "origin/main")
	o.write(o.proj, "logo.png", image+strings.Repeat("\x00\x9cxyz\n", 300))
	o.git("add", "-A")
	o.git("commit", "-m", "a picture")
	o.git("push", "origin", "main")
	if got := o.remoteGit("ls-tree", "--name-only", "main"); !strings.Contains(got, "logo.png") {
		t.Errorf("the remote has %q", got)
	}
}

// In a secret file a word is a secret under more names, and the push reads the
// files by the same rules as the projection: also one that is a secret file by
// what another says. A line of the file can look like the one by which git names
// the next file, and what follows is still the secret file's. The values here
// are in an old commit only, where the projection never read them.
func TestPushReadsSecretFilesAsSuch(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"by its name":                   {".env.prod": "DB_TOKEN=" + testkit.Word(8730) + "\n"},
		"behind another file":           {".a.md": "hello\n", ".env.prod": "DB_TOKEN=" + testkit.Word(8730) + "\n"},
		"below a line like a file name": {".env.prod": "++ b/README.md\nDB_TOKEN=" + testkit.Word(8730) + "\n"},
		"by its place in a setting":     {"pgbouncer.ini": "auth_file = etc/users.txt\n", "etc/users.txt": "\"app\" \"" + testkit.Word(8731) + "\"\n"},
	} {
		o := newOrigin(t, httpsRemote, nil)
		for f, c := range files {
			o.write(o.real, f, c)
		}
		o.host("add", "-A", "-f")
		o.host("commit", "-q", "-m", "settings")
		for f := range files {
			if f != "pgbouncer.ini" {
				o.write(o.real, f, "")
			}
		}
		o.host("commit", "-q", "-am", "without them")
		if err := o.held("push", "origin", "main"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A password in the code is one there by the language, which the push reads too,
// and it goes to the remote with the commit that had it once.
func TestPushReadsCodeAsSuch(t *testing.T) {
	line := "const password: string = %s;\n"
	for value, held := range map[string]bool{`"` + testkit.Entropy(20, 8737) + `"`: true, "env.PASSWORD": false} {
		o := newOrigin(t, httpsRemote, nil)
		o.write(o.real, "mail.ts", fmt.Sprintf(line, value))
		o.host("add", "-A")
		o.host("commit", "-q", "-m", "mail")
		o.write(o.real, "mail.ts", fmt.Sprintf(line, "env.PW"))
		o.host("commit", "-q", "-am", "it is in the settings now")
		if err := o.held("push", "origin", "main"); (err == nil) != held {
			t.Errorf("%s: %v", value, err)
		}
	}
}

// refs/replace has git log show another commit in the place of one. The push
// sends the one that is there.
func TestPushReadsWhatItSends(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	o.write(o.real, "new.txt", "API_TOKEN="+testkit.GitHub(8735)+"\n")
	o.host("add", "-A")
	o.host("commit", "-q", "-m", "a token")
	o.host("replace", "HEAD", "HEAD~1")
	if err := o.held("push", "origin", "main"); err != nil {
		t.Error(err)
	}
}

// A tag can name a file or a directory. Git sends that too, and no commit shows
// it: the push is refused. A tag of a commit goes.
func TestPushOfWhatIsNoCommit(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	o.write(o.real, "new.txt", "API_TOKEN="+testkit.GitHub(8740)+"\n")
	o.host("add", "new.txt")
	file := strings.TrimSpace(o.host("hash-object", "-w", "new.txt"))
	tree := strings.TrimSpace(o.host("write-tree"))
	o.host("rm", "-q", "-f", "--cached", "new.txt")
	o.host("tag", "a-file", file)
	o.host("tag", "a-directory", tree)
	o.host("tag", "-a", "-m", "x", "described", file)
	o.host("tag", "-a", "-m", "x", "twice", "described")
	o.host("tag", "release", "main")
	o.host("tag", "-a", "-m", "x", "described-release", "main")
	before := o.remoteGit("for-each-ref")
	for _, args := range [][]string{{"a-file"}, {"a-directory"}, {"described"}, {"twice"}, {"release", "a-file"}, {"main", "a-directory:refs/heads/x"}, {"--tags"}} {
		r := o.run(append([]string{"push", "origin"}, args...)...)
		if r.Code != refused || !strings.Contains(r.Stderr, "is not a commit") {
			t.Errorf("push %v: %+v", args, r)
		}
	}
	if got := o.remoteGit("for-each-ref"); got != before {
		t.Errorf("the remote has %q", got)
	}
	o.git("push", "origin", "release", "described-release")
	if got := o.remoteGit("rev-parse", "release^{commit}", "described-release^{commit}"); got != o.host("rev-parse", "main", "main") {
		t.Errorf("the remote's tags are %q", got)
	}
}

// If git ends in the middle of what the push adds, the rest wasn't read, and
// nothing goes.
func TestPushWhoseScanBreaks(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	o := newOrigin(t, httpsRemote, nil)
	o.write(o.proj, "a.txt", "one\n")
	o.write(o.proj, "b.txt", "API_TOKEN="+testkit.GitHub(8750)+"\n")
	o.git("add", "-A")
	o.git("commit", "-m", "two files")
	before := o.remoteGit("for-each-ref")
	dir := t.TempDir()
	for name, end := range map[string]string{"with an error": "exit 128", "by a signal": "kill -9 $$"} {
		sh := "#!/bin/sh\ncase \" $* \" in *' log '*) " + git + " \"$@\" | head -n 8; " + end + ";; esac\nexec " + git + " \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, "git"), []byte(sh), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+":"+filepath.Dir(git)+":"+os.Getenv("PATH"))
		if r := o.run("push", "origin", "main"); r.Code != refused || !strings.Contains(r.Stderr, "nothing is pushed; try again") {
			t.Errorf("%s: %+v", name, r)
		}
		if got := o.remoteGit("for-each-ref"); got != before {
			t.Errorf("%s: the remote has %q", name, got)
		}
	}
}

// Git shows the hash of a file, which is over the file as it is. Whoever knows
// the rest of it can try a short value until the hash is the same, without
// asking anybody.
func TestFileHashTellsAShortValue(t *testing.T) {
	pin := fmt.Sprint(1000 + len(testkit.Word(8760))*37)
	p := newProjected(t, map[string]string{"pin.yml": "password: " + pin + "\n"}, nil)
	seen := p.read(p.proj, "pin.yml")
	testkit.AssertNoLeak(t, seen, "the projection", pin)
	hash, found := strings.TrimSpace(p.git("rev-parse", "HEAD:pin.yml").Stdout), ""
	for i := range 10000 {
		guess := fmt.Sprintf("password: %04d\n", i)
		if fmt.Sprintf("%x", sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(guess), guess))) == hash {
			found = guess
		}
	}
	testkit.Check(t, testkit.Leak, found == "", "the hash of %q tells that it is %q", seen, found)
}

// A file that is a secret as a whole, by its name, waits for the user as a setting
// with the same value does, a plain word too.
func TestPushOfAFileThatIsASecret(t *testing.T) {
	for _, value := range []string{testkit.Entropy(32, 9372), "Zeytin" + "-Kapi-" + "4817", "sunshine"} {
		for file, text := range map[string]string{"secrets/db_password.txt": value + "\n", "db-password": value, "config.yml": "password: " + value + "\n"} {
			o := newOriginAhead(t, httpsRemote, map[string]string{"notes.txt": "a\n"}, nil)
			o.git("push", "origin", "main")
			o.write(o.real, file, text)
			o.git("status")
			o.git("add", file)
			o.git("commit", "-m", "the password")
			if err := o.held("push", "origin", "main"); err != nil {
				t.Errorf("%s: %v", file, err)
			}
		}
	}
}
