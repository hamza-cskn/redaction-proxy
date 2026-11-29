package app

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/fsproj"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/testkit"
)

// The git endpoint through the whole proxy: the shim in the projection, git
// on the real repository, the projection in step around each command.
func TestGitThroughApp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real, proj, state := filepath.Join(dir, "real"), filepath.Join(dir, "proj"), filepath.Join(dir, "state")
	for _, d := range []string{real, proj, state} {
		os.MkdirAll(d, 0o755)
	}
	host := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", real, "-c", "user.name=Host", "-c", "user.email=host@example.com"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	token := testkit.GitHub(7301)
	os.WriteFile(filepath.Join(real, "app.env"), []byte("MODE=a\nGITHUB_TOKEN="+token+"\n"), 0o644)
	host("init", "-q", "-b", "main")
	host("add", "-A")
	host("commit", "-q", "-m", "init")

	var git net.Listener
	startAppWith(t, func(c *Config, ls *Listeners) {
		if git, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		ls.Git = git
		c.Files = &fsproj.Config{Real: real, Proj: proj, State: state, Git: func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, "git", append([]string{"-C", real}, args...)...).Output()
		}}
		c.Git = &gitexec.Config{WorkTree: real, Sandbox: proj, UserName: "Agent Smith", UserEmail: "smith@example.com"}
	})
	t.Setenv(gitexec.URLEnv, "http://"+git.Addr().String())
	t.Setenv(gitexec.WorkTreeEnv, proj)
	t.Chdir(proj)
	shim := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := gitexec.Shim(args, &out, &errOut); code != 0 {
			t.Fatalf("git %v: %d %q %q", args, code, out.String(), errOut.String())
		}
		return out.String()
	}
	// The listener is open before the proxy serves: the first command
	// waits until the workspace is projected.
	if out := shim("log", "-p"); !strings.Contains(out, "+GITHUB_TOKEN=__redacted_") {
		t.Fatalf("log -p: %q", out)
	} else {
		testkit.AssertNoLeak(t, out, "git log -p", token)
	}
	seen, err := os.ReadFile(filepath.Join(proj, "app.env"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(proj, "app.env"), bytes.Replace(seen, []byte("MODE=a"), []byte("MODE=b"), 1), 0o644)
	shim("commit", "-am", "mode b")
	if got := host("show", "HEAD:app.env"); got != "MODE=b\nGITHUB_TOKEN="+token+"\n" {
		t.Fatalf("the commit holds %q", got)
	}
	if got := shim("rev-parse", "--show-toplevel"); got != proj+"\n" {
		t.Fatalf("the top: %q", got)
	}
}
