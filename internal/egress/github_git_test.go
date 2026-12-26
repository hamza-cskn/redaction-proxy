package egress

import (
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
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

// githubGit is GitHub with the public repository o/r, and git as a program in
// the sandbox runs it.
type githubGit struct {
	*internet
	remote string // the repository's directory
	env    []string
}

func newGitHubGit(t *testing.T) *githubGit {
	t.Helper()
	execPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git not installed")
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git-http-backend not installed")
	}
	root := t.TempDir()
	answer := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	g := &githubGit{remote: filepath.Join(root, "o", "r.git")}
	g.internet = newInternet(t, openGitHub, nil, func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/old/"): // o had another name
			http.Redirect(rw, r, "https://"+github+"/o/"+strings.TrimPrefix(r.URL.RequestURI(), "/old/"), http.StatusMovedPermanently)
		case strings.HasPrefix(r.URL.Path, "/o/private.git/"):
			rw.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
			http.Error(rw, "Repository not found.", http.StatusUnauthorized)
		default:
			answer.ServeHTTP(rw, r)
		}
	})
	// To the sandbox's git the way to github.com leads through the gateway.
	way := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		to, err := g.dial(r.Context(), "tcp", r.Host)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadGateway)
			return
		}
		defer to.Close()
		c, _, err := http.NewResponseController(rw).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(to, c)
		io.Copy(c, to)
	}))
	t.Cleanup(way.Close)
	home := t.TempDir()
	caFile := filepath.Join(home, "ca.pem")
	if err := os.WriteFile(caFile, g.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	g.env = append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_SSL_CAINFO="+caFile, "NO_PROXY=", "no_proxy=",
		"GIT_CONFIG_COUNT=3", "GIT_CONFIG_KEY_0=http.proxy", "GIT_CONFIG_VALUE_0="+way.URL,
		"GIT_CONFIG_KEY_1=gc.auto", "GIT_CONFIG_VALUE_1=0", "GIT_CONFIG_KEY_2=maintenance.auto", "GIT_CONFIG_VALUE_2=false", // nothing in the background
		"GIT_AUTHOR_NAME=o", "GIT_AUTHOR_EMAIL=o@example.org", "GIT_COMMITTER_NAME=o", "GIT_COMMITTER_EMAIL=o@example.org")
	g.git(t, root, "init", "-q", "--bare", "-b", "main", g.remote)
	for _, k := range []string{"http.receivepack", "uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"} { // the push isn't stopped there
		g.git(t, g.remote, "config", k, "true")
	}
	return g
}

func (g *githubGit) try(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = dir, g.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (g *githubGit) git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := g.try(dir, args...)
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return out
}

// git clones and fetches a public repository, as bundler has it do for a gem
// that a Gemfile takes from GitHub, and pip for jpic/django-betterforms. What
// arrives is what is there: a value of the user's in it is as public as the
// rest.
func TestGitHubClone(t *testing.T) {
	const url = "https://github.com/o/r.git"
	g := newGitHubGit(t)
	leaked := testkit.GitHub(921)
	if _, err := g.store.Register(leaked, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
		t.Fatal(err)
	}
	work, dir := t.TempDir(), t.TempDir()
	commit := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(work, "file"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		g.git(t, work, "add", "file")
		g.git(t, work, "commit", "-q", "-m", "a commit with "+leaked)
		g.git(t, work, "push", "-q", g.remote, "main")
	}
	g.git(t, work, "init", "-q", "-b", "main")
	// It shows as it is in what git sends where git can't compress: in a file of
	// noise, and in a branch's name.
	noise := make([]byte, 8<<10)
	rand.NewChaCha8([32]byte{1}).Read(noise)
	blob := string(noise[:4<<10]) + leaked + string(noise[4<<10:])
	if err := os.WriteFile(filepath.Join(work, "blob"), []byte(blob), 0o644); err != nil {
		t.Fatal(err)
	}
	g.git(t, work, "add", "blob")
	commit("token=" + leaked + "\n")
	g.git(t, work, "push", "-q", g.remote, "main:refs/heads/fix/"+leaked)
	// With so many branches, each its own commit, git compresses what it wants.
	for i := range 40 {
		name := "branch-" + strconv.Itoa(i)
		g.git(t, work, "commit", "-q", "--allow-empty", "-m", name)
		g.git(t, work, "push", "-q", g.remote, "HEAD:refs/heads/"+name)
	}
	g.git(t, work, "reset", "-q", "--hard", g.git(t, g.remote, "rev-parse", "main")[:40])

	clone := filepath.Join(dir, "clone")
	g.git(t, dir, "clone", "-q", url, clone)
	holds := func(d, want string) {
		t.Helper()
		if b, err := os.ReadFile(filepath.Join(d, "file")); err != nil || string(b) != want {
			t.Errorf("%s holds %q, %v", d, b, err)
		}
	}
	holds(clone, "token="+leaked+"\n")
	if b, err := os.ReadFile(filepath.Join(clone, "blob")); err != nil || string(b) != blob {
		t.Errorf("the file of noise: %d bytes, %v", len(b), err)
	}
	if got := g.git(t, clone, "branch", "-r"); strings.Count(got, "origin/branch-") != 40 || !strings.Contains(got, "origin/fix/"+leaked) {
		t.Errorf("the branches: %s", got)
	}
	g.git(t, clone, "fsck", "--strict")

	commit("second\n")
	g.git(t, clone, "fetch", "-q")
	g.git(t, clone, "merge", "-q", "--ff-only", "origin/main")
	holds(clone, "second\n")

	for name, args := range map[string][]string{
		"bundler":        {"--bare", "--no-hardlinks", "--quiet", "--no-tags", "--depth", "1", "--single-branch", "--", url},
		"pip":            {"--filter=blob:none", "--quiet", url},
		"without .git":   {"--quiet", "--depth", "1", "https://github.com/o/r"},
		"by an old name": {"--quiet", "https://github.com/old/r.git"},
		// git keeps the login until it is asked for one, and here nobody asks.
		"with a login in the address": {"--quiet", "https://o:" + testkit.GitHub(922) + "@github.com/o/r.git"},
	} {
		d := filepath.Join(dir, name)
		g.git(t, dir, append(append([]string{"clone"}, args...), d)...)
		if name == "pip" { // which fetches the files then
			holds(d, "second\n")
		}
	}
	g.up.mu.Lock()
	defer g.up.mu.Unlock()
	for _, r := range g.up.reqs {
		if len(r.Header["Authorization"]) != 0 {
			t.Errorf("%s: a login arrives", r.URL)
		}
	}
}

// git gets nothing there but that: no push, and nothing with a login, one that
// GitHub asks for included.
func TestGitHubCloneOnly(t *testing.T) {
	const url = "https://github.com/o/r.git"
	g := newGitHubGit(t)
	work := t.TempDir()
	g.git(t, work, "init", "-q", "-b", "main")
	g.git(t, work, "commit", "-q", "--allow-empty", "-m", "first")
	g.git(t, work, "push", "-q", g.remote, "main")
	first := g.git(t, g.remote, "rev-parse", "main")
	g.git(t, work, "commit", "-q", "--allow-empty", "-m", "what the sandbox can read")
	login := "http.extraHeader=Authorization: Basic eDp5"
	for name, c := range map[string]struct {
		args  []string
		asked int
	}{
		"a push":                           {[]string{"push", url, "main"}, 0},
		"a push to a new branch":           {[]string{"push", url, "main:refs/heads/x"}, 0},
		"a push with a login":              {[]string{"-c", login, "push", url, "main"}, 0},
		"a clone with a login":             {[]string{"-c", login, "ls-remote", url}, 0},
		"a cookie":                         {[]string{"-c", "http.extraHeader=Cookie: user_session=1", "ls-remote", url}, 0},
		"a gist":                           {[]string{"ls-remote", "https://gist.github.com/1.git"}, 0},
		"a private one, with its login":    {[]string{"-c", "credential.helper=!f() { echo username=o; echo password=p; }; f", "ls-remote", "https://github.com/o/private.git"}, 1},
		"a private one, without its login": {[]string{"ls-remote", "https://github.com/o/private.git"}, 1},
	} {
		g.asked()
		out, err := g.try(work, c.args...)
		if err == nil {
			t.Errorf("%s: %s", name, out)
		}
		if got := g.asked(); len(got) != c.asked {
			t.Errorf("%s: asked %q\n%s", name, got, out)
		}
	}
	if got := g.git(t, g.remote, "for-each-ref", "--format=%(objectname)"); got != first {
		t.Errorf("the repository has %q now, it had %q", got, first)
	}
}
