package gitexec

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// history adds n commits to the repository, each with a number of its own.
func (p *projected) history(n int) {
	p.t.Helper()
	var in strings.Builder
	for i := range n {
		fmt.Fprintf(&in, "commit refs/heads/main\ncommitter Host <host@example.com> %d +0000\ndata <<E\nchange %d\nE\n", 1700000000+i, i)
		if i == 0 {
			in.WriteString("from refs/heads/main^0\n")
		}
		fmt.Fprintf(&in, "M 100644 inline src/n.txt\ndata <<E\n%d\nE\n\n", i)
	}
	cmd := exec.Command("git", "fast-import", "--quiet")
	cmd.Dir, cmd.Stdin = p.real, strings.NewReader(in.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		p.t.Fatalf("fast-import: %v\n%s", err, out)
	}
	p.host("reset", "-q", "--hard")
}

// pdm-project/pdm asks for all its commits to count them (pdm-backend 2.5.0, scm.py). They
// were taken for a key over many lines, and from then on the number of each commit was a
// secret: "Invalid version: '0.1.dev1+g__redac'".
func TestNumbersOfCommitsAreShown(t *testing.T) {
	p := newProjected(t, map[string]string{"src/n.txt": "0\n"}, func(p *projected) {
		p.history(450)
		p.host("tag", "-a", "v2.5.0", "HEAD~7", "-m", "a release")
	})
	for _, line := range []string{
		"rev-list HEAD",
		"rev-parse --verify --quiet HEAD",
		"rev-parse HEAD HEAD^{tree} HEAD:src/n.txt v2.5.0",
		"log --format=%H%x09%T%x09%P",
		"log -3",
		`log -2 --format={"commit":"%H","token":"%H"}`,
		"log -1 --format=password:%H",
		"describe --long --tags --abbrev=40",
		"show-ref",
	} {
		args := strings.Fields(line)
		if r := p.s.git(t, p.proj, args...); r.Stdout != p.host(args...) || r.Code != 0 {
			t.Errorf("git %s: %d, %.300q\nwant %.300q", line, r.Code, r.Stdout+r.Stderr, p.host(args...))
		}
	}
	// Nor is one known from then on: a file can have it.
	number := p.host("rev-parse", "HEAD~3")
	p.write(p.real, "version.txt", number)
	p.git("status")
	if got := p.read(p.proj, "version.txt"); got != number {
		t.Errorf("a file with the number of a commit: %q", got)
	}
}

// A secret can look like the number of a commit, and there is no commit for it.
func TestSecretThatLooksLikeANumber(t *testing.T) {
	secret := fmt.Sprintf("%x", testkit.Entropy(20, 9501))
	p := newProjected(t, map[string]string{".env": "API_KEY=" + secret + "\n", "src/n.txt": "0\n"}, func(p *projected) {
		p.write(p.real, "src/a.txt", "the key is "+secret+"\n")
		p.host("add", "-A")
		p.host("commit", "-q", "-m", "with "+secret, "-m", secret)
		p.host("tag", "-a", "v1", "-m", "tagged "+secret)
		p.history(300)
	})
	for _, line := range []string{
		"log", "log -p", "log --format=%H%x09%B", "log --format=" + strings.Repeat("%H%n", 5) + "%B", "rev-list --all", "tag -n9", "show v1", "show v1:src/a.txt", "show v1:.env",
	} {
		r := p.git(strings.Fields(line)...)
		testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "git "+line, secret)
	}
}
