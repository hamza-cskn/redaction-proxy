package app

import (
	"bytes"
	"context"
	"fmt"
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

// The sandbox has a .git without a commit where git answers for the workspace: it is there
// before the sandbox starts, and a program that finds it goes on to ask. Where every
// command is refused, "go build" would stop at the refusal; and a folder that is no
// repository has none to stand for.
func TestGitDirThroughApp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	config := func(name, value string) func(host func(...string) string) {
		return func(host func(...string) string) { host("config", name, value) }
	}
	for name, c := range map[string]struct {
		prepare func(host func(...string) string)
		plain   bool // the folder is no repository
		want    bool
	}{
		"a repository":   {want: true},
		"no repository":  {plain: true},
		"with hooks":     {prepare: config("core.hooksPath", ".husky/_"), want: true},
		"with a filter":  {prepare: config("filter.lfs.process", "git-lfs filter-process")},
		"with a setting": {prepare: config("include.path", "../.gitconfig")}, // in a file of the workspace's
		"with a submodule": {prepare: func(host func(...string) string) {
			host("update-index", "--add", "--cacheinfo", "160000,"+strings.TrimSpace(host("rev-parse", "HEAD"))+",vendor/lib")
			host("commit", "-q", "-m", "a submodule")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			real, proj, state := filepath.Join(dir, "real"), filepath.Join(dir, "proj"), filepath.Join(dir, "state")
			for _, d := range []string{real, proj, state} {
				os.MkdirAll(d, 0o755)
			}
			os.WriteFile(filepath.Join(real, "main.go"), []byte("package main\n"), 0o644)
			host := func(args ...string) string {
				t.Helper()
				out, err := exec.Command("git", append([]string{"-C", real, "-c", "user.name=Host", "-c", "user.email=host@example.com"}, args...)...).CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
				return string(out)
			}
			if !c.plain {
				host("init", "-q", "-b", "main")
				host("add", "-A")
				host("commit", "-q", "-m", "init")
				if c.prepare != nil {
					c.prepare(host)
				}
			}
			ready := make(chan struct{})
			startAppWith(t, func(cfg *Config, ls *Listeners) {
				cfg.Ready = func() { close(ready) }
				cfg.Files = &fsproj.Config{Real: real, Proj: proj, State: state}
				if c.plain {
					return
				}
				if ls.Git, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
					t.Fatal(err)
				}
				cfg.Files.Git = func(ctx context.Context, args ...string) ([]byte, error) {
					return exec.CommandContext(ctx, "git", append([]string{"-C", real}, args...)...).Output()
				}
				cfg.Git = &gitexec.Config{WorkTree: real, Sandbox: proj, UserName: "Agent Smith", UserEmail: "smith@example.com"}
			})
			<-ready
			in, _ := os.ReadDir(filepath.Join(proj, ".git"))
			if got := fmt.Sprint(in); got != "[]" != c.want || c.want && got != "[- HEAD d objects/ d refs/]" {
				t.Errorf("the sandbox's .git: %s", got)
			}
			if _, err := os.Stat(filepath.Join(proj, "main.go")); err != nil {
				t.Error("the workspace isn't there at the start")
			}
			if entries, _ := os.ReadDir(filepath.Join(real, ".git")); c.plain && len(entries) > 0 {
				t.Error("the user's folder has a .git now")
			}
		})
	}
}
