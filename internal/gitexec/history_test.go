package gitexec

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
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
