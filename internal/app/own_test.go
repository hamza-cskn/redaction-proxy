package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/fsproj"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/testkit"
)

// Git reads the real directory, and its history has what was committed
// once. The store key in there shows its marker. While one of the proxy's own
// directories lies in the workspace no git runs at all, and one the
// repository ignores is not added by force; once it is moved out, git is back.
func TestGitShowsNothingOfTheProxysOwn(t *testing.T) {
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
	put := func(f, text string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(filepath.Join(real, f)), 0o755)
		if err := os.WriteFile(filepath.Join(real, f), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	host := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", real, "-c", "user.name=Host", "-c", "user.email=host@example.com"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	key, password := bytes.Repeat([]byte{3}, 32), hex.EncodeToString([]byte(testkit.Entropy(24, 7201))) // startAppWith's key
	put("notes.txt", "the backup\n"+hex.EncodeToString(key)+"\n")
	put(".gitignore", "kept/\n")
	host("init", "-q", "-b", "main")
	host("add", "-A")
	host("commit", "-q", "-m", "init")
	put("notes.txt", "none\n")
	host("commit", "-q", "-am", "no backup here")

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
	shim := func(args ...string) (string, bool) {
		var out, errOut bytes.Buffer
		code := gitexec.Shim(args, &out, &errOut)
		return out.String() + errOut.String(), code == 0
	}
	log, ok := shim("log", "-p")
	testkit.AssertNoLeak(t, log, "git log -p", hex.EncodeToString(key))
	if !ok || strings.Count(log, "__redacted_") != 2 {
		t.Fatalf("log -p: %v\n%s", ok, log)
	}
	// Ignored, so nothing lists it: not by force either.
	put("kept/container-id", "rp-0123456789ab\n")
	put("kept/ui-password", password+"\n")
	if out, ok := shim("add", "-f", "kept/ui-password"); ok {
		t.Errorf("add -f took it: %s", out)
	}
	os.RemoveAll(filepath.Join(real, "kept"))
	put("rp/container-id", "rp-0123456789ab\n")
	put("rp/ui-password", password+"\n")
	for _, args := range [][]string{{"status"}, {"add", "-A"}, {"diff", "HEAD"}, {"log", "-1"}} {
		if out, ok := shim(args...); ok || !strings.Contains(out, "rp is redactproxy's own") {
			t.Errorf("git %v with a state directory in the workspace: %v\n%s", args, ok, out)
		}
	}
	os.RemoveAll(filepath.Join(real, "rp"))
	if out, ok := shim("status", "--short"); !ok || strings.Contains(out, "rp") {
		t.Errorf("git once it is gone: %v\n%s", ok, out)
	}
}

// The password of the TUI's face is not the console's token: who has it, from
// a state directory or from the sandbox, reads the session and nothing more.
// It decides no request, lets no host in and shows no value.
func TestUIPasswordOpensNoConsole(t *testing.T) {
	const password, token = "tui-pw", "console-token"
	secret := testkit.Entropy(24, 7202)
	var addr string
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		cfg.ConsoleToken, cfg.Declared = token, []string{secret}
		cfg.UI = &UIConfig{Sandbox: &url.URL{Scheme: "http", Host: "127.0.0.1:1"}, SandboxPassword: "sandbox-pw", Password: password, HostWorkspace: "/home/u/proj"}
		var err error
		if ls.Host, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		addr = ls.Host.Addr().String()
	})
	r.ask(t, "no-key", "hello") // it serves
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "approvals"}, {http.MethodGet, "events"}, {http.MethodGet, "alarms"}, {http.MethodGet, "status"}, {http.MethodGet, "value?n=1"},
		{http.MethodPost, "decide?verdict=approve&n=1"}, {http.MethodPost, "allow?entry=evil.example"}, {http.MethodPost, "exempt?n=1"}, {http.MethodPost, "resume"},
	} {
		for name, auth := range map[string]func(*http.Request){
			"none":            func(*http.Request) {},
			"Basic":           func(r *http.Request) { r.SetBasicAuth("opencode", password) },
			"Bearer":          func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+password) },
			"the sandbox's":   func(r *http.Request) { r.Header.Set("Authorization", "Bearer sandbox-pw") },
			"an empty Bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") },
		} {
			req, _ := http.NewRequest(c.method, "http://"+addr+"/__redactproxy/"+c.path, nil)
			auth(req)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized || strings.Contains(string(b), secret) {
				t.Errorf("%s %s with %s: %d %s", c.method, c.path, name, resp.StatusCode, b)
			}
		}
	}
	// The console's own token does.
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/__redactproxy/approvals", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("the console's token: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}
}
