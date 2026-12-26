package egress

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// gitWorld runs the real git client against a real git server
// (git http-backend) with the proxy in between, as in the container: git
// connects to a forwarder that plays iptables and sends the connection to
// the gateway.
type gitWorld struct {
	*world
	remote string // the bare repository on the server
	url    string // the repository's URL as the agent uses it
	env    []string
	fwd    string // host:port git connects to
}

func newGitWorld(t *testing.T) *gitWorld { return newGitWorldWith(t, nil) }

func newGitWorldWith(t *testing.T, tweak func(*Config)) *gitWorld {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	execPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git exec path unknown")
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git-http-backend not installed")
	}
	w := newWorld(t, allowAll, tweak)
	g := &gitWorld{world: w}
	root := t.TempDir()
	g.remote = filepath.Join(root, "repo.git")
	home := t.TempDir()
	caFile := filepath.Join(home, "proxy-ca.pem")
	os.WriteFile(caFile, w.caPEM, 0o644)
	g.env = append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_SSL_CAINFO="+caFile, "GIT_AUTHOR_NAME=agent", "GIT_AUTHOR_EMAIL=agent@example.org",
		"GIT_COMMITTER_NAME=agent", "GIT_COMMITTER_EMAIL=agent@example.org")
	g.git(t, root, "init", "-q", "--bare", "-b", "main", g.remote)
	g.git(t, g.remote, "config", "http.receivepack", "true")
	up := w.serve(true, (&cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}).ServeHTTP)

	// The forwarder: git connects here, as if to git.test; the connection
	// goes to the gateway with git.test's synthetic address as destination.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				gc, err := w.dial(context.Background(), "tcp", "git.test:"+strconv.Itoa(up.port))
				if err != nil {
					return
				}
				defer gc.Close()
				go io.Copy(gc, c)
				io.Copy(c, gc)
			}()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	g.fwd = "git.test:" + strconv.Itoa(port)
	g.url = "https://" + g.fwd + "/repo.git"
	// Past the proxy of the computer's own network, if it has one: it knows no git.test.
	g.env = append(g.env, "GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=http.curloptResolve",
		"GIT_CONFIG_VALUE_0="+g.fwd+":127.0.0.1", "GIT_CONFIG_KEY_1=http.proxy", "GIT_CONFIG_VALUE_1=")
	return g
}

func (g *gitWorld) git(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := g.tryGit(dir, args...); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func (g *gitWorld) tryGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = g.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (g *gitWorld) remoteHead(t *testing.T) string {
	out, _ := g.tryGit(g.remote, "rev-parse", "--verify", "-q", "refs/heads/main")
	return strings.TrimSpace(out)
}

// commit writes files and commits them in a clone, returning its HEAD.
func (g *gitWorld) commit(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, content := range files {
		os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644)
	}
	g.git(t, dir, "add", ".")
	g.git(t, dir, "commit", "-qm", "change")
	out, _ := g.tryGit(dir, "rev-parse", "HEAD")
	return strings.TrimSpace(out)
}

func bigFile(extra string) string {
	var b strings.Builder
	for i := range 3000 {
		b.WriteString("config line " + strconv.Itoa(i) + " of a file large enough for deltas\n")
		if i == 1500 {
			b.WriteString(extra)
		}
	}
	return b.String()
}

// Pushes containing markers are blocked: a push can't be de-redacted, and a
// marker pushed is a leak waiting to happen (§3.3, D-36). Real values the
// sandbox shouldn't hold are blocked too. Clean pushes and clones work.
func TestGitThroughTheProxy(t *testing.T) {
	g := newGitWorld(t)
	work := t.TempDir()
	g.git(t, work, "init", "-q", "-b", "main")
	g.git(t, work, "remote", "add", "origin", g.url)
	first := g.commit(t, work, map[string]string{"big.txt": bigFile(""), "README": "hello\n"})
	g.git(t, work, "push", "-q", "origin", "main")
	if g.remoteHead(t) != first {
		t.Fatalf("clean push: remote at %q, want %q", g.remoteHead(t), first)
	}

	tokMk, _ := g.store.Register(testkit.GitHub(60), marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	scrubbed := testkit.GitHub(61)
	g.store.Register(scrubbed, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	for name, files := range map[string]map[string]string{
		"marker in a new file":   {"deploy.sh": "export GITHUB_TOKEN=" + tokMk + "\n"},
		"marker inside a delta":  {"big.txt": bigFile("token: " + tokMk + "\n")},
		"scrubbed value in file": {"notes.txt": "the token is " + scrubbed + "\n"},
		"cut value in a file":    {"ca.crt": "__redacted_cut__\n"},
	} {
		g.git(t, work, "reset", "-q", "--hard", first)
		g.commit(t, work, files)
		if out, err := g.tryGit(work, "push", "-q", "origin", "main"); err == nil {
			t.Fatalf("%s: push succeeded\n%s", name, out)
		}
		if g.remoteHead(t) != first {
			t.Fatalf("%s: the remote moved", name)
		}
	}
	if !strings.Contains(g.logs.String(), "push blocked") {
		t.Fatalf("blocked pushes not logged: %s", g.logs)
	}
	testkit.AssertNoLeak(t, g.logs.String(), "logs", scrubbed)

	// A clean change after all that still goes through, and the repository
	// clones back through the proxy.
	g.git(t, work, "reset", "-q", "--hard", first)
	second := g.commit(t, work, map[string]string{"README": "hello again\n"})
	g.git(t, work, "push", "-q", "origin", "main")
	if g.remoteHead(t) != second {
		t.Fatal("clean push after blocked ones failed")
	}
	clone := filepath.Join(t.TempDir(), "clone")
	g.git(t, t.TempDir(), "clone", "-q", g.url, clone)
	if b, _ := os.ReadFile(filepath.Join(clone, "README")); !bytes.Equal(b, []byte("hello again\n")) {
		t.Fatalf("clone: README %q", b)
	}
	_ = http.StatusOK
}
