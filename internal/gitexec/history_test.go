package gitexec

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"redactproxy/internal/testkit"
)

// Secrets that only history holds: no scrub has seen them.
func TestRunRedactsHistory(t *testing.T) {
	s, root, _ := repo(t)
	host := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=Host", "-c", "user.email=host@example.com"}, args...)...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	password := "Pr0d-" + testkit.Entropy(14, 7100)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(key, "")
	keyPEM := string(pem.EncodeToMemory(blk))
	keyLine := strings.Split(keyPEM, "\n")[2]
	remoteToken := testkit.GitHub(7101)

	os.WriteFile(filepath.Join(root, "settings.env"), []byte("DEBUG=true\nDB_PASSWORD="+password+"\n"), 0o644)
	os.WriteFile(filepath.Join(root, "deploy.key"), []byte(keyPEM), 0o600)
	host("add", ".")
	host("commit", "-q", "-m", "secrets in")
	os.WriteFile(filepath.Join(root, "settings.env"), []byte("DEBUG=true\nDB_PASSWORD=changeme\n"), 0o644)
	os.Remove(filepath.Join(root, "deploy.key"))
	host("add", "-A")
	host("commit", "-q", "-m", "secrets out")
	host("remote", "add", "origin", "https://ci:"+remoteToken+"@github.com/acme/app.git")

	for _, args := range [][]string{
		{"show", "HEAD~1:settings.env"}, {"show", "HEAD~1:deploy.key"}, {"log", "-p"}, {"show", "HEAD"}, {"show", "HEAD~1"},
		{"diff", "HEAD~2", "HEAD~1"}, {"diff", "HEAD~1", "HEAD"}, {"diff", "-U0", "HEAD~1", "HEAD"}, {"log", "-p", "--graph"},
		{"remote", "-v"}, {"remote", "get-url", "origin"}, {"config", "--get", "remote.origin.url"}, {"config", "--list"},
	} {
		r := s.git(t, root, args...)
		if r.Code != 0 {
			t.Errorf("git %v: %+v", args, r)
			continue
		}
		for name, v := range map[string]string{"password": password, "key line": keyLine, "remote token": remoteToken} {
			if strings.Contains(r.Stdout+r.Stderr, v) {
				t.Errorf("git %v leaks the %s", args, name)
			}
		}
	}
}

// Emails are personal data wherever git prints them: file content, commit
// messages and the author line, in log and show as in diff.
func TestRunRedactsEmails(t *testing.T) {
	s, root, _ := repo(t)
	const inFile, inMessage, author = "john.q.private@protonmail.com", "sarah.contractor@mailfence.com", "pat.author@fastmail.com"
	os.WriteFile(filepath.Join(root, "contacts.txt"), []byte("owner: "+inFile+"\n"), 0o644)
	for _, args := range [][]string{{"add", "."}, {"commit", "-q", "-m", "ask " + inMessage + " first"}} {
		cmd := exec.Command("git", append([]string{"-c", "user.name=Host", "-c", "user.email=" + author}, args...)...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	for _, args := range [][]string{{"log", "-p"}, {"show", "HEAD"}, {"show", "HEAD:contacts.txt"}, {"show", "--no-patch", "--format=%s", "HEAD"},
		{"diff", "HEAD~1", "HEAD"}, {"blame", "-e", "contacts.txt"}, {"log", "--format=%ae %ce"}} {
		r := s.git(t, root, args...)
		if r.Code != 0 {
			t.Fatalf("git %v: %+v", args, r)
		}
		for _, email := range []string{inFile, inMessage, author} {
			if strings.Contains(r.Stdout, email) {
				t.Errorf("git %v shows %s", args, email)
			}
		}
	}
}

// A key that a statement sets has no kind (ENV GPG_KEY E3FF…), and what git says
// of it is shown all the same. The user took the line out: the history has it.
func TestGitShowsAKeyOfNoKind(t *testing.T) {
	image := fmt.Sprintf("FROM debian\nENV GPG_KEY %X\n", sha1.Sum([]byte("a key")))
	p := newProjected(t, map[string]string{"Dockerfile": image}, func(p *projected) {
		p.write(p.real, "Dockerfile", "FROM debian\n")
		p.host("commit", "-aqm", "no key")
	})
	line := strings.Split(image, "\n")[1]
	for _, args := range [][]string{{"log", "-p", "-1"}, {"diff", "HEAD~1", "HEAD"}, {"show", "HEAD~1:Dockerfile"}, {"blame", "HEAD~1", "--", "Dockerfile"}} {
		if res := p.s.git(t, p.proj, args...); res.Code != 0 || !strings.Contains(res.Stdout, line) {
			t.Errorf("git %s: exit %d, %q %q", strings.Join(args, " "), res.Code, res.Stdout, res.Stderr)
		}
	}
}
