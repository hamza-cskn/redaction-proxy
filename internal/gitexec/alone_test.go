package gitexec

import (
	"crypto/sha1"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/testkit"
)

// readers is the detector's configuration of each projected: a test can put a reader
// in that fails.
var readers detect.Config

const failsOn = "no reader gets through this"

// failing puts a reader in that fails on each text with failsOn in it, with a finding
// that the store doesn't take or with a panic.
func failing(t *testing.T, panics bool) {
	readers.Also = func(text string) []detect.Finding {
		switch {
		case !strings.Contains(text, failsOn):
			return nil
		case panics:
			return []detect.Finding{{Value: text[len(text)+1:]}}
		}
		i := strings.Index(text, failsOn)
		return []detect.Finding{{Start: i, End: i + len(failsOn), Value: failsOn}}
	}
	t.Cleanup(func() { readers = detect.Config{} })
}

// If a reader fails on one file that git prints, or on what stands above it, that alone
// is left out. The whole output was refused, and nobody said why (the second review's
// finding 2).
func TestOutputWithAFileThatCannotBeSearched(t *testing.T) {
	why := map[bool]string{false: `store: invalid type ""`, true: `a reader failed at gitexec/alone_test\.go:[0-9]+: runtime error: slice bounds out of range \[[0-9]+:[0-9]+\]`}
	for _, panics := range []bool{false, true} {
		failing(t, panics)
		pw := testkit.Entropy(20, 9940)
		bad := "one\n" + failsOn + "\nPASSWORD=" + pw + "\n"
		p := newProjected(t, map[string]string{"old.yml": "password: " + pw + "\n", "z": "z\n"}, func(p *projected) {
			p.write(p.real, "bad.txt", bad)
			p.write(p.real, "good.txt", "say "+pw+"\n")
			p.host("rm", "-q", "old.yml") // so only the last part of a log tells what pw is
			p.host("add", "-A")
			p.host("commit", "-qm", "two files")
			p.write(p.real, "z", "z\nmore\n")
			p.host("commit", "-qam", failsOn+"\n\nthe body of it")
			p.write(p.real, "bad.txt", "all is well\n")
			p.write(p.real, "good.txt", "all is well\n")
			p.host("commit", "-qam", "both are fine")
		})
		rest := "redactproxy: the rest isn't shown, as it can't be searched for secrets: " + why[panics] + "\n"
		lines := "(?:.*\n)+redactproxy: these lines are not shown, the file is one that can't be searched for secrets: " + why[panics] + "\n"
		commit := "commit [0-9a-f]{40}\n"
		above := func(subject string) string { return commit + "Author: .*\nDate: .*\n\n    " + subject + "\n\n" }
		file := func(f, text string) string { return "diff --git a/" + f + " b/" + f + "\n" + text }
		mark := `__redacted_password_[0-9a-f]+__`
		blob := fmt.Sprintf("%x", sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(bad), bad)))
		for _, c := range []struct {
			args   string
			code   int
			stdout string // as a regexp
			stderr string
		}{
			{args: "log -p", stdout: above("both are fine") + file("bad.txt", lines) + file("good.txt", "(?:.*\n)+-say "+mark+"\n\\+all is well\n\n") +
				commit + rest + file("z", "(?:.*\n)+\\+more\n\n") +
				above("two files") + file("bad.txt", lines) + file("good.txt", "(?:.*\n)+\\+say "+mark+"\n") + file("old.yml", "(?:.*\n)+-password: "+mark+"\n\n") +
				above("init") + file("old.yml", "(?:.*\n)+\\+password: "+mark+"\n") + file("z", "(?:.*\n)+\\+z\n")},
			{args: "diff HEAD~2 HEAD", stdout: file("bad.txt", lines) + file("good.txt", "(?:.*\n)+-say "+mark+"\n\\+all is well\n") + file("z", "(?:.*\n)+\\+more\n")},
			// A format's own text, and what it prints of the repository.
			{args: "log -p --format=commit(%h)%n%B -2 HEAD~1", stdout: "commit\\([0-9a-f]+\\)\n" + rest + file("z", "(?:.*\n)+\\+more\n") +
				"commit\\([0-9a-f]+\\)\ntwo files\n\n+" + file("bad.txt", lines) + file("good.txt", "(?:.*\n)+\\+say "+mark+"\n") + file("old.yml", "(?:.*\n)+-password: "+mark+"\n")},
			{args: "log --format=%h", stdout: "(?:[0-9a-f]+\n){4}"},
			// It is all in one piece: git's own text can't be told from the repository's.
			{args: "log --format=%s", code: refused, stderr: "fatal: git has run, but its output isn't shown, as it can't be searched for secrets: " + why[panics] + "\n"},
			{args: "show HEAD~1:bad.txt", code: refused, stderr: "fatal: bad.txt is one that can't be searched for secrets: " + why[panics] + "\n"},
			{args: "blame HEAD~1 -- bad.txt", code: refused, stderr: "fatal: bad.txt is one that can't be searched for secrets: " + why[panics] + "\n"},
			{args: "show " + blob, code: refused, stderr: "fatal: " + blob + " is one that can't be searched for secrets: " + why[panics] + "\n"},
			{args: "show HEAD~1:bad.txt HEAD~1:z", stdout: lines[len("(?:.*\n)+"):] + "z\nmore\n"},
			{args: "show HEAD~1:z", stdout: "z\nmore\n"},
			// What git says beside its output is a stream of its own.
			{args: "checkout " + strings.ReplaceAll(failsOn, " ", "_"), code: 1, stderr: "error: pathspec .*\n"},
		} {
			args := strings.Split(c.args, " ")
			got := p.s.git(t, p.proj, args...)
			if got.Code != c.code || !regexp.MustCompile("^"+c.stdout+"$").MatchString(got.Stdout) || !regexp.MustCompile("^"+c.stderr+"$").MatchString(got.Stderr) {
				t.Errorf("panics %v: git %s: exit %d\n%s\n%s", panics, c.args, got.Code, got.Stdout, got.Stderr)
			}
			testkit.AssertNoLeak(t, got.Stdout+got.Stderr, "git "+c.args, pw, "the body of it")
		}
		got := p.s.git(t, p.proj, "checkout", failsOn)
		if want := "^redactproxy: what git says here isn't shown, as it can't be searched for secrets: " + why[panics] + "\n$"; got.Code != 1 || !regexp.MustCompile(want).MatchString(got.Stderr) {
			t.Errorf("panics %v: what git says beside its output: %+v", panics, got)
		}
	}
}

// The parts of a long output are read once more for what a later one taught. A reader
// can fail there on one that it got through before.
func TestLongOutputThatFailsWhenReadAgain(t *testing.T) {
	reads, failAt := 0, 0
	readers.Also = func(text string) []detect.Finding {
		if strings.Contains(text, "\n+a line\n+a line\n") {
			if reads++; reads == failAt {
				panic("read again")
			}
		}
		return nil
	}
	t.Cleanup(func() { readers = detect.Config{} })
	pw := testkit.Entropy(20, 9943)
	var out [2]string
	for i := range out {
		p := newProjected(t, map[string]string{"z": "z\n"}, func(p *projected) {
			p.host("commit", "-qm", "password: "+pw, "--allow-empty")
			p.write(p.real, "a.txt", strings.Repeat("a line\n", maxPiece/7))
			p.host("add", "-A")
			p.host("commit", "-qm", "long")
		})
		reads, failAt = 0, reads // the last one of the first round
		out[i] = p.s.git(t, p.proj, "log", "-p", "-2").Stdout
		testkit.AssertNoLeak(t, out[i], "the log", pw)
	}
	if failAt < 2 || reads < failAt || len(out[0]) < maxPiece || len(out[0]) != len(out[1]) {
		t.Errorf("read %d times, then %d; %d bytes, then %d", failAt, reads, len(out[0]), len(out[1]))
	}
}

// A push can't leave a file out: it says which one it is.
func TestPushOfAFileThatCannotBeSearched(t *testing.T) {
	failing(t, true)
	o := newOrigin(t, httpsRemote, nil)
	o.write(o.proj, "a.txt", "one\n")
	o.write(o.proj, "bad.txt", failsOn+"\n")
	o.write(o.proj, "z.txt", "API_TOKEN="+testkit.GitHub(8751)+"\n")
	o.git("add", "-A")
	o.git("commit", "-m", "three files")
	before := o.remoteGit("for-each-ref")
	r := o.run("push", "origin", "main")
	if want := `^fatal: bad\.txt can't be searched for secrets, so nothing is pushed: a reader failed at gitexec/alone_test\.go:[0-9]+: .*\. Take it out of the commits` + "\n$"; r.Code != refused || !regexp.MustCompile(want).MatchString(r.Stderr) {
		t.Errorf("%+v", r)
	}
	if got := o.remoteGit("for-each-ref"); got != before || len(o.st.Pending()) > 0 {
		t.Errorf("the remote has %q, %d wait", got, len(o.st.Pending()))
	}
}

// What a file's lines say is no place to take the output apart: behind it the file
// would be one that nobody knows.
func TestPartsOfAnOutput(t *testing.T) {
	hash := fmt.Sprintf("%x", sha1.Sum(nil))
	a, b := "diff --git a/.env b/.env\n@@ -1,2 +1,2 @@\n diff --git a/x b/x\n+commit "+hash+"\n", "diff --cc z\n@@@ -1 -1 +1 @@@\n- a\n"
	for name, c := range map[string]struct {
		o     output
		parts []string
	}{
		"a patch":              {parts: []string{a, b}},
		"commits":              {parts: []string{"commit " + hash + "\nAuthor: x\n\n    commit " + hash + "\n\n", a, "commit " + hash[:12] + " (HEAD)\n"}},
		"with something above": {parts: []string{"x\n\n", a}},
		"in a message":         {o: output{fence: "\x01"}, parts: []string{"\x01one\ncommit " + hash + "\n" + a + "\x01\n", b + "\x01two\n" + b + "\x01\x01" + b + "\x01"}},
		"a file":               {o: output{file: true}, parts: []string{a + b}},
		"a file by its hash":   {o: output{unnamed: true}, parts: []string{a + b}},
	} {
		got := c.o.parts(strings.Join(c.parts, ""))
		if len(got) == 0 && len(c.parts) == 1 {
			continue
		}
		if strings.Join(got, "|") != strings.Join(c.parts, "|") {
			t.Errorf("%s: %q", name, got)
		}
	}
}
