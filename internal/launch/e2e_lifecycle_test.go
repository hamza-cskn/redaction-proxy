package launch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// Lifecycle cases of the Docker end-to-end test: a second launch on the
// state of the first, leftovers of an older image, workspaces that are no
// plain repository, and what a session leaves on the host. Each test
// asserts the behaviour a user needs, so a failing one is a finding. They
// run with REDACTPROXY_E2E=1 and -run TestLifecycle; make e2e leaves them
// out.

// lifecycle is one sandbox, set up like TestEndToEnd's.
type lifecycle struct {
	*e2e
	cfg     Config
	keys    *memKeychain
	ws      string
	token   string // in the untracked .env
	tracked string // in the tracked config/secrets.yaml ("" without a repository)
	aws     string // in the mounted credential file
}

// Workspace kinds.
const (
	wsRepo     = "repo"     // .git is a directory
	wsPlain    = "plain"    // no repository
	wsWorktree = "worktree" // .git is a file: a linked worktree
)

// newLifecycle builds the images and the workspace and registers the
// cleanup; it doesn't launch. agentBase "" is the small e2e image.
func newLifecycle(t *testing.T, kind, agentBase string) *lifecycle {
	t.Helper()
	if os.Getenv("REDACTPROXY_E2E") == "" {
		t.Skip("set REDACTPROXY_E2E=1 to run the Docker end-to-end tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	t.Cleanup(cancel)
	_, here, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(here), "..", "..")
	e := &e2e{t: t, ctx: ctx, dir: t.TempDir()}
	l := &lifecycle{e2e: e, token: testkit.GitHub(5151), aws: testkit.Entropy(40, 5454)}

	const proxyImage = "redactproxy-proxy:e2e"
	e.must("docker", "build", "-q", "-t", proxyImage, root)
	e.must("docker", "build", "-q", "-t", e2eAgentBase, "-f", filepath.Join(root, "deploy", "e2e-agent.Dockerfile"), filepath.Join(root, "deploy"))
	if agentBase == "" {
		agentBase = e2eAgentBase
	}

	l.ws = filepath.Join(e.dir, "workspace")
	git := func(dir string, args ...string) { e.must("git", append([]string{"-C", dir}, args...)...) }
	seed := func(dir string) { // a repository with a tracked secret file
		l.tracked = testkit.GitHub(5252)
		os.MkdirAll(filepath.Join(dir, "config"), 0o755)
		os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "config", "secrets.yaml"), []byte("token: "+l.tracked+"\n"), 0o644)
		git(dir, "init", "-q", "-b", "main")
		git(dir, "config", "user.name", "E2E Host")
		git(dir, "config", "user.email", "host@example.com")
		git(dir, "add", "README.md", "config")
		git(dir, "commit", "-q", "-m", "init")
	}
	switch kind {
	case wsRepo:
		os.MkdirAll(l.ws, 0o755)
		seed(l.ws)
	case wsPlain:
		os.MkdirAll(l.ws, 0o755)
		os.WriteFile(filepath.Join(l.ws, "README.md"), []byte("hello\n"), 0o644)
	case wsWorktree:
		main := filepath.Join(e.dir, "main")
		os.MkdirAll(main, 0o755)
		seed(main)
		git(main, "worktree", "add", "-q", "-b", "linked", l.ws)
	default:
		t.Fatalf("workspace kind %q", kind)
	}
	os.WriteFile(filepath.Join(l.ws, ".env"), []byte("GITHUB_TOKEN="+l.token+"\n"), 0o644)

	_, sshKey, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(sshKey, "")
	sshKeyFile := filepath.Join(e.dir, "id_e2e")
	os.WriteFile(sshKeyFile, pem.EncodeToMemory(blk), 0o600)
	policy := filepath.Join(e.dir, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":["echo.test"]}`), 0o644)
	envFile := filepath.Join(e.dir, "agent.env")
	os.WriteFile(envFile, []byte("E2E=1\n"), 0o600)
	upstreamCA := testCA(t, e.dir)
	creds := filepath.Join(e.dir, "aws-credentials")
	os.WriteFile(creds, []byte("[default]\naws_secret_access_key = "+l.aws+"\n"), 0o600)
	alias := func(a string) map[string]any {
		return map[string]any{"default": map[string]any{"aliases": []string{a}}}
	}
	extra, _ := json.Marshal(map[string]any{"services": map[string]any{
		"anthropic": map[string]any{"image": "python:3.13-slim", "command": []string{"python3", "-u", "-c", fakeAnthropic}, "networks": alias("anthropic.test")},
		"echo": map[string]any{"image": "python:3.13-slim", "command": []string{"python3", "-u", "-c", echoServer}, "networks": alias("echo.test"),
			"volumes": []string{filepath.Dir(upstreamCA) + ":/certs:ro"}},
	}})
	extraFile := filepath.Join(e.dir, "e2e.json")
	os.WriteFile(extraFile, extra, 0o644)

	l.cfg = Config{Workspace: l.ws, PolicyFile: policy, StateDir: filepath.Join(e.dir, "state"), ProxyImage: proxyImage,
		AgentBase: agentBase, EnvFile: envFile, SSHKeys: []string{sshKeyFile}, Upstream: "http://anthropic.test:9999",
		UpstreamCA: upstreamCA, AllowedURL: "https://echo.test/", Extra: []string{extraFile},
		Mounts: map[string]string{"/home/agent/.aws/credentials": creds}}
	l.keys = &memKeychain{items: map[string]string{APIKeyAccount: "e2e-real-api-key"}}
	e.project = projectName(l.ws)
	e.files = []string{filepath.Join(l.cfg.StateDir, "compose.json"), extraFile}
	t.Cleanup(l.cleanup)
	return l
}

const e2eAgentBase = "redactproxy-e2e-agent-base"

// cleanup removes what the launch created, by exact name, and hands files
// a container left as root back to the test's user so the temporary
// directory can go.
func (l *lifecycle) cleanup() {
	t := l.t
	if t.Failed() {
		t.Logf("proxy log:\n%s", l.logs("proxy"))
	}
	if os.Getenv("REDACTPROXY_E2E_KEEP") != "" {
		t.Logf("kept: docker compose -p %s -f %s -f %s", l.project, l.files[0], l.files[1])
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := os.Stat(l.files[0]); err == nil {
		l.composeCtx(ctx, "down", "-v", "--remove-orphans", "-t", "1")
	}
	// Without the compose file, or with leftovers: by name.
	if ids, _ := l.runCtx(ctx, nil, "docker", "ps", "-aq", "--filter", "label=com.docker.compose.project="+l.project); strings.TrimSpace(ids) != "" {
		l.runCtx(ctx, nil, "docker", append([]string{"rm", "-f"}, strings.Fields(ids)...)...)
	}
	l.runCtx(ctx, nil, "docker", "volume", "rm", l.project+"_ssh-agent")
	l.runCtx(ctx, nil, "docker", "network", "rm", l.project+"_default")
	l.runCtx(ctx, nil, "docker", "network", "rm", l.project+"_sandbox")
	if id, err := os.ReadFile(filepath.Join(l.cfg.StateDir, "container-id")); err == nil {
		l.runCtx(ctx, nil, "docker", "image", "rm", "redactproxy-agent:"+strings.TrimSpace(string(id)))
	}
	if len(foreign(l.dir)) > 0 {
		l.runCtx(ctx, nil, "docker", "run", "--rm", "--user", "0", "-v", l.dir+":/d", e2eAgentBase,
			"chown", "-R", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "/d")
	}
}

// launch runs the launcher for real, with the lifecycle's keychain.
func (l *lifecycle) launch() (*Running, string, error) {
	var progress bytes.Buffer
	running, err := Launch(l.ctx, l.cfg, Deps{Keychain: l.keys, Run: Exec, Log: &progress})
	return running, progress.String(), err
}

func (l *lifecycle) mustLaunch() *Running {
	l.t.Helper()
	running, progress, err := l.launch()
	if err != nil {
		l.t.Fatalf("launch: %v\n%s\n%s", err, progress, l.autopsy())
	}
	for _, r := range running.Results {
		if !r.OK {
			l.t.Errorf("self-test %s failed: %s", r.Check, r.Detail)
		}
	}
	return running
}

// autopsy says why a launch failed. The launcher has removed the
// containers by then, and their logs with them, so the generated compose
// file is brought up once more, without waiting, and left for the cleanup.
func (l *lifecycle) autopsy() string {
	if _, err := os.Stat(l.files[0]); err != nil {
		return "no compose file was written"
	}
	l.env = []string{StoreKeyEnv + "=" + l.keys.items[StoreKeyAccount], APIKeyEnv + "=" + l.keys.items[APIKeyAccount]}
	up, _ := l.compose("up", "-d")
	time.Sleep(5 * time.Second)
	ps, _ := l.compose("ps", "-a", "--format", "{{.Service}}: {{.State}} {{.Status}}")
	return fmt.Sprintf("the same compose file, brought up again:\n%s\ncontainers:\n%s\nproxy log:\n%s\nagent log:\n%s", up, ps, l.logs("proxy"), l.logs("agent"))
}

// foreign lists what under root is not the test user's: what a container
// wrote as root, or as the image's user.
func foreign(root string) []string {
	var out []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			out = append(out, fmt.Sprintf("%s: %v", p, err))
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			out = append(out, fmt.Sprintf("%s: %v", p, err))
			return nil
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != os.Getuid() {
			out = append(out, fmt.Sprintf("%s (uid %d, %v)", p, st.Uid, fi.Mode()))
		}
		return nil
	})
	return out
}

// snapshot is every entry under the roots: mode, and content for files and
// links. Times are left out; a launch reads.
func snapshot(roots ...string) map[string]string {
	snap := map[string]string{}
	for _, root := range roots {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				snap[p] = "error: " + err.Error()
				return nil
			}
			fi, _ := os.Lstat(p)
			v := fi.Mode().String()
			switch {
			case fi.Mode().IsRegular():
				b, _ := os.ReadFile(p)
				sum := sha256.Sum256(b)
				v += " " + hex.EncodeToString(sum[:8])
			case fi.Mode()&os.ModeSymlink != 0:
				to, _ := os.Readlink(p)
				v += " -> " + to
			}
			snap[p] = v
			return nil
		})
	}
	return snap
}

// changes lists what differs between two snapshots.
func changes(before, after map[string]string) []string {
	var out []string
	for p, v := range after {
		if old, ok := before[p]; !ok {
			out = append(out, "new: "+p+" "+v)
		} else if old != v {
			out = append(out, "changed: "+p+" "+old+" → "+v)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			out = append(out, "gone: "+p)
		}
	}
	sort.Strings(out)
	return out
}

// sh runs a shell command in the agent container and returns its output
// with the outcome spelled out, for the report.
func (l *lifecycle) sh(cmd string) (string, error) {
	out, err := l.agent("sh", "-c", cmd)
	l.t.Logf("agent$ %s\n%s[%v]", cmd, out, errText(err))
	return out, err
}

func errText(err error) string {
	if err == nil {
		return "exit 0"
	}
	return err.Error()
}

// ask sends the fake model a message from the agent and returns the marker
// Anthropic saw in place of secret. tag tells the requests apart.
func (l *lifecycle) ask(tag, secret string) marker.Match {
	l.t.Helper()
	body, _ := json.Marshal(map[string]any{"model": "claude-e2e", "max_tokens": 16,
		"messages": []map[string]string{{"role": "user", "content": tag + " " + secret + " end"}}})
	out, err := l.agent("sh", "-c", `curl -sS --max-time 20 "$ANTHROPIC_BASE_URL/v1/messages" -H 'content-type: application/json' -H 'anthropic-version: 2023-06-01' -H 'x-api-key: dummy' -d "$1"`, "sh", string(body))
	if err != nil || !strings.Contains(out, "hello from the fake model") {
		l.t.Fatalf("llm request: %v\n%s", err, out)
	}
	up := l.logs("anthropic")
	if strings.Contains(up, secret) {
		l.t.Fatalf("Anthropic got the secret:\n%s", up)
	}
	_, rest, ok := strings.Cut(up, tag+" ")
	ms := marker.FindAll(rest)
	if !ok || len(ms) == 0 || !strings.HasPrefix(rest, marker.Format(ms[0].Type, ms[0].ID)+" end") {
		l.t.Fatalf("no marker after %q in what Anthropic got:\n%s", tag, up)
	}
	return ms[0]
}

// envMarker is the marker the scrubbed .env holds.
func (l *lifecycle) envMarker() marker.Match {
	l.t.Helper()
	b, err := os.ReadFile(filepath.Join(l.cfg.StateDir, "overlay", ".env"))
	ms := marker.FindAll(string(b))
	if err != nil || len(ms) != 1 || strings.Contains(string(b), l.token) {
		l.t.Fatalf("scrubbed .env: %q (%v)", b, err)
	}
	return ms[0]
}

// userDown stops the sandbox the way the launcher tells the user to: by
// project name alone, from a directory with no compose file.
func (l *lifecycle) userDown() {
	l.t.Helper()
	cmd := exec.CommandContext(l.ctx, "docker", "compose", "-p", l.project, "down")
	cmd.Dir = l.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		l.t.Fatalf("docker compose -p %s down: %v\n%s", l.project, err, out)
	}
}

// Case 1: a second launch on the workspace and state of the first.
func TestLifecycleRelaunch(t *testing.T) {
	l := newLifecycle(t, wsRepo, "")
	l.mustLaunch()
	env1 := l.envMarker()
	secret := testkit.GitHub(5353)
	llm1 := l.ask("session-one", secret)
	if out, err := l.sh("echo one >> README.md && git add README.md && git commit -q -m 'session one' && git log -1 --format=%s"); err != nil || strings.TrimSpace(out) != "session one" {
		t.Fatalf("commit in session 1: %q (%v)", out, err)
	}
	if f := foreign(l.cfg.StateDir); len(f) > 0 {
		t.Errorf("session 1 running: state files not owned by uid %d:\n%s", os.Getuid(), strings.Join(f, "\n"))
	}

	l.userDown()
	if out, _ := l.run(nil, "docker", "ps", "-aq", "--filter", "label=com.docker.compose.project="+l.project); strings.TrimSpace(out) != "" {
		t.Fatalf("containers left after down: %s", out)
	}
	if f := foreign(l.cfg.StateDir); len(f) > 0 {
		t.Errorf("after down: state files not owned by uid %d:\n%s", os.Getuid(), strings.Join(f, "\n"))
	}
	// What a normal stop leaves in the ssh-agent volume: the next launch,
	// perhaps of another image version, starts on it.
	t.Logf("ssh-agent volume after down:\n%s", l.must("docker", "run", "--rm", "--user", "0", "-v", l.project+"_ssh-agent:/v", e2eAgentBase,
		"sh", "-c", `stat -c '%n uid=%u mode=%a' /v /v/* 2>/dev/null; true`))
	if f := foreign(l.ws); len(f) > 0 {
		t.Errorf("after down: workspace files not owned by uid %d:\n%s", os.Getuid(), strings.Join(f, "\n"))
	}

	l.mustLaunch()
	if f := foreign(l.cfg.StateDir); len(f) > 0 {
		t.Errorf("session 2 running: state files not owned by uid %d:\n%s", os.Getuid(), strings.Join(f, "\n"))
	}
	if env2 := l.envMarker(); env2.ID != env1.ID || env2.Type != env1.Type {
		t.Errorf(".env marker: %v in session 1, %v in session 2", env1, env2)
	}
	// A marker from session 1's conversation still stands for its secret:
	// the store came through, before this session has seen the secret.
	out, err := l.agent("curl", "-sS", "--max-time", "20", "https://echo.test/api", "-H", "Authorization: Bearer "+marker.Format(llm1.Type, llm1.ID))
	if err != nil || strings.Contains(out, secret) {
		t.Errorf("request with session 1's marker: %q (%v)", out, err)
	}
	if seen := l.logs("echo"); !strings.Contains(seen, "Bearer "+secret) {
		t.Errorf("session 1's marker wasn't de-redacted in session 2; echo.test got:\n%s", seen)
	}
	if llm2 := l.ask("session-two", secret); llm2.ID != llm1.ID || llm2.Type != llm1.Type {
		t.Errorf("the same secret: %v in session 1, %v in session 2", llm1, llm2)
	}
	if out, err := l.sh("git log -2 --format=%s && git status --porcelain --untracked-files=no"); err != nil || strings.TrimSpace(out) != "session one\ninit" {
		t.Errorf("session 2 sees the history as %q (%v)", out, err)
	}
	if out, err := l.agent("ssh-add", "-L"); err != nil || !strings.Contains(out, "id_e2e") {
		t.Errorf("ssh-add -L in session 2: %v\n%s", err, out)
	}
	testkit.AssertNoLeak(t, l.logs("proxy"), "proxy log", l.token, l.tracked, secret, "e2e-real-api-key")
}

// Case 2: the ssh-agent volume of an older image, whose proxy ran as root:
// the volume's directory is root's, 0755, and may still hold root's socket.
func TestLifecycleRootOwnedSSHVolume(t *testing.T) {
	for _, tc := range []struct{ name, fill string }{
		{"empty", "true"},
		{"stale socket", `python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("/v/agent.sock")'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLifecycle(t, wsRepo, "")
			volume := l.project + "_ssh-agent"
			l.must("docker", "volume", "create", "--label", "com.docker.compose.project="+l.project,
				"--label", "com.docker.compose.volume=ssh-agent", volume)
			look := func() string {
				return strings.TrimSpace(l.must("docker", "run", "--rm", "--user", "0", "-v", volume+":/v", e2eAgentBase,
					"sh", "-c", `stat -c '%n uid=%u mode=%a' /v /v/* 2>/dev/null; true`))
			}
			l.must("docker", "run", "--rm", "--user", "0", "-v", volume+":/v", e2eAgentBase, "sh", "-c", "chown 0:0 /v && chmod 0755 /v && "+tc.fill)
			before := look()
			t.Logf("volume before the launch:\n%s", before)
			if !strings.HasPrefix(before, "/v uid=0 mode=755") {
				t.Fatalf("the volume isn't root's: %s", before)
			}
			_, progress, err := l.launch()
			if tc.name == "stale socket" {
				// Not repaired: the proxy's user can't remove root's socket.
				// The launch fails and says what to do.
				if err == nil || !strings.Contains(err.Error(), "docker volume rm") {
					t.Fatalf("launch on a volume with root's old socket: %v\n%s", err, progress)
				}
				return
			}
			if err != nil {
				t.Fatalf("launch on a root-owned ssh-agent volume: %v\n%s\nvolume after the launch:\n%s\n%s", err, progress, look(), l.autopsy())
			}
			t.Logf("volume after the launch:\n%s", look())
			if out, err := l.agent("ssh-add", "-L"); err != nil || !strings.Contains(out, "id_e2e") {
				t.Fatalf("ssh-add -L: %v\n%s", err, out)
			}
		})
	}
}

// Case 3: a workspace that is no repository.
func TestLifecycleNoRepository(t *testing.T) {
	l := newLifecycle(t, wsPlain, "")
	before := snapshot(l.ws)
	l.mustLaunch()
	noGit := func(when string) {
		t.Helper()
		if _, err := os.Lstat(filepath.Join(l.ws, ".git")); err == nil {
			t.Errorf("%s: the host workspace has a .git now", when)
		}
		if c := changes(before, snapshot(l.ws)); len(c) > 0 {
			t.Errorf("%s: the host workspace changed:\n%s", when, strings.Join(c, "\n"))
		}
	}
	noGit("after the launch")
	if out, err := l.sh(`echo "[${REDACTPROXY_GIT_URL-unset}] [${REDACTPROXY_GIT_WORKTREE-unset}]"`); err != nil || strings.TrimSpace(out) != "[unset] [unset]" {
		t.Errorf("the agent has the git shim's settings: %q (%v)", out, err)
	}
	if out, err := l.sh("ls -A /workspace"); err != nil || strings.Contains(out, ".git") {
		t.Errorf("the agent's workspace: %q (%v)", out, err)
	}
	// The agent's own git answers, here as git does outside a repository.
	if out, err := l.sh("git status"); err == nil || !strings.Contains(out, "not a git repository") {
		t.Errorf("git status in a workspace without a repository: %q (%v)", out, err)
	}
	if out, err := l.sh("git --version"); err != nil || !strings.HasPrefix(out, "git version ") {
		t.Errorf("git --version: %q (%v)", out, err)
	}
	if out, err := l.sh("cd /tmp && git init -q scratch && cd scratch && git -c user.name=a -c user.email=a@example.com commit -q --allow-empty -m one && git log --format=%s"); err != nil || strings.TrimSpace(out) != "one" {
		t.Errorf("git outside the workspace: %q (%v)", out, err)
	}
	if out, err := l.agent("cat", "/workspace/.env"); err != nil || strings.Contains(out, l.token) || !marker.Pattern.MatchString(out) {
		t.Errorf("agent sees .env as %q (%v)", out, err)
	}
	noGit("after the agent's git commands")
	l.userDown()
	noGit("after down")
	if f := foreign(l.dir); len(f) > 0 {
		t.Errorf("not owned by uid %d:\n%s", os.Getuid(), strings.Join(f, "\n"))
	}
}

// Case 4: a workspace whose .git is a file, a linked worktree. The launch
// must work and leave the host alone; docs/git.md says the agent's own git
// runs there and shows scrubbed tracked files as modified.
func TestLifecycleLinkedWorktree(t *testing.T) {
	l := newLifecycle(t, wsWorktree, "")
	mainRepo := filepath.Join(l.dir, "main")
	before := snapshot(l.ws, mainRepo)
	statusBefore := l.must("git", "-C", l.ws, "status", "--porcelain")
	l.mustLaunch()
	unchanged := func(when string) {
		t.Helper()
		if c := changes(before, snapshot(l.ws, mainRepo)); len(c) > 0 {
			t.Errorf("%s: the host changed:\n%s", when, strings.Join(c, "\n"))
		}
	}
	unchanged("after the launch")

	l.sh(`echo "[${REDACTPROXY_GIT_URL-unset}]"; ls -la /workspace; cat /workspace/.git`)
	t.Run("secrets are scrubbed", func(t *testing.T) {
		for _, f := range []string{".env", "config/secrets.yaml"} {
			out, err := l.sh("cat /workspace/" + f)
			if err != nil || strings.Contains(out, l.token) || strings.Contains(out, l.tracked) || !marker.Pattern.MatchString(out) {
				t.Errorf("agent sees %s as %q (%v)", f, out, err)
			}
		}
	})
	// docs/git.md: no git here. The .git file names a host path the
	// container doesn't have.
	t.Run("the agent has no git", func(t *testing.T) {
		if out, err := l.sh("git status --porcelain"); err == nil || !strings.Contains(out, "not a git repository") {
			t.Fatalf("git status in the linked worktree: %q (%v)", out, err)
		}
	})
	t.Run("history holds no secrets for the agent", func(t *testing.T) {
		// Whatever git the agent has here, it must not hand out the
		// tracked secret from history.
		for _, cmd := range []string{"git show HEAD:config/secrets.yaml", "git log -p", "git diff"} {
			if out, _ := l.sh(cmd); strings.Contains(out, l.tracked) {
				t.Errorf("%s shows the tracked secret", cmd)
			}
		}
	})
	l.sh("echo two >> README.md; git add README.md; git commit -q -m 'from the agent'; git log -1 --format=%s")
	os.WriteFile(filepath.Join(l.ws, "README.md"), []byte("hello\n"), 0o644) // the agent's edit, taken back
	unchanged("after the agent's git commands")
	l.userDown()
	unchanged("after down")
	if got := l.must("git", "-C", l.ws, "status", "--porcelain"); got != statusBefore {
		t.Errorf("host git status: %q before, %q after", statusBefore, got)
	}
	if f := foreign(l.dir); len(f) > 0 {
		t.Errorf("not owned by uid %d:\n%s", os.Getuid(), strings.Join(f, "\n"))
	}
}

// Case 5: what a session with allowed and refused git commands leaves on
// the host.
func TestLifecycleHostIntact(t *testing.T) {
	l := newLifecycle(t, wsRepo, "")
	l.mustLaunch()
	for _, cmd := range []string{
		"git status --short",
		"echo more >> README.md && echo note > notes.txt && git add README.md notes.txt && git commit -q -m 'from the agent'",
		"git branch topic && git tag v1 && git log --oneline && git diff HEAD~1 --stat",
		"echo again >> README.md && git add README.md && git reset -q && git restore --staged . ; git status --short",
	} {
		if out, err := l.sh(cmd); err != nil {
			t.Errorf("%s: %q (%v)", cmd, out, err)
		}
	}
	for _, cmd := range []string{
		"git checkout HEAD -- config/secrets.yaml", "git restore config/secrets.yaml", "git stash", "git reset --hard", "git clean -fdx",
		"git rm -f config/secrets.yaml", "git mv README.md R.md", "git push", "git fetch", "git init", "git --git-dir=/tmp/x status",
		"git gc", "git worktree add /tmp/w", "git checkout main~1", "git submodule add https://echo.test/x",
		"rm -rf /workspace/.git", "mkdir /workspace/.git/x", "touch /workspace/.git/HEAD", "echo x > /workspace/config/secrets.yaml", "rm /workspace/.env",
	} {
		if out, err := l.sh(cmd); err == nil {
			t.Errorf("%s succeeded: %q", cmd, out)
		}
	}
	check := func(when string) {
		t.Helper()
		if fi, err := os.Lstat(filepath.Join(l.ws, ".git")); err != nil || !fi.IsDir() {
			t.Fatalf("%s: the host's .git: %v", when, err)
		}
		if _, err := os.Stat(filepath.Join(l.ws, ".git", "HEAD")); err != nil {
			t.Errorf("%s: the host's .git has no HEAD: %v", when, err)
		}
		if out, err := l.run(nil, "git", "-C", l.ws, "fsck", "--strict"); err != nil {
			t.Errorf("%s: git fsck: %v\n%s", when, err, out)
		}
		if b, _ := os.ReadFile(filepath.Join(l.ws, "config", "secrets.yaml")); string(b) != "token: "+l.tracked+"\n" {
			t.Errorf("%s: the tracked secret file holds %q", when, b)
		}
		if b, _ := os.ReadFile(filepath.Join(l.ws, ".env")); string(b) != "GITHUB_TOKEN="+l.token+"\n" {
			t.Errorf("%s: .env holds %q", when, b)
		}
		var top []string
		entries, _ := os.ReadDir(l.ws)
		for _, d := range entries {
			top = append(top, d.Name())
		}
		if got := strings.Join(top, " "); got != ".env .git README.md config notes.txt" {
			t.Errorf("%s: the workspace holds %q", when, got)
		}
		if entries, _ := os.ReadDir(filepath.Join(l.ws, "config")); len(entries) != 1 {
			t.Errorf("%s: config/ holds %d entries", when, len(entries))
		}
		if f := foreign(l.ws); len(f) > 0 {
			t.Errorf("%s: workspace entries not owned by uid %d:\n%s", when, os.Getuid(), strings.Join(f, "\n"))
		}
		if f := foreign(l.cfg.StateDir); len(f) > 0 {
			t.Errorf("%s: state entries not owned by uid %d:\n%s", when, os.Getuid(), strings.Join(f, "\n"))
		}
		// The agent's commit, branch and tag, and its one unstaged edit.
		if got := l.must("git", "-C", l.ws, "log", "--format=%an|%s"); got != "E2E Host|from the agent\nE2E Host|init\n" {
			t.Errorf("%s: host history %q", when, got)
		}
		if got := l.must("git", "-C", l.ws, "status", "--porcelain"); got != " M README.md\n?? .env\n" {
			t.Errorf("%s: host git status %q", when, got)
		}
		if got := l.must("git", "-C", l.ws, "for-each-ref", "--format=%(refname)"); got != "refs/heads/main\nrefs/heads/topic\nrefs/tags/v1\n" {
			t.Errorf("%s: host refs %q", when, got)
		}
		if out, _ := l.run(nil, "git", "-C", l.ws, "stash", "list"); out != "" {
			t.Errorf("%s: a stash exists: %q", when, out)
		}
	}
	check("while running")
	l.userDown()
	check("after down")
}

// Case 6: an agent image whose user is not the launcher's. The scrubbed
// copies are the launcher's, 0600.
func TestLifecycleAgentOtherUID(t *testing.T) {
	if os.Getenv("REDACTPROXY_E2E") == "" {
		t.Skip("set REDACTPROXY_E2E=1 to run the Docker end-to-end tests")
	}
	if os.Getuid() == 1001 {
		t.Skip("the test's user is uid 1001 itself")
	}
	const base = "redactproxy-e2e-agent-base-uid1001"
	build := exec.Command("docker", "build", "-q", "-t", base, "-")
	build.Stdin = strings.NewReader("FROM " + e2eAgentBase + "\nUSER root\nRUN adduser -D -u 1001 other\nUSER other\n")
	t.Cleanup(func() { exec.Command("docker", "image", "rm", base).Run() }) // after the lifecycle's cleanup
	l := newLifecycle(t, wsRepo, base)                                      // builds the e2e base first
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", base, err, out)
	}
	_, progress, err := l.launch()
	if err != nil {
		t.Errorf("launch with an agent of uid 1001: %v\n%s\n%s", err, progress, l.autopsy())
	}
	t.Log(progress)
	if out, err := l.sh("id -u"); err != nil || strings.TrimSpace(out) != "1001" {
		t.Fatalf("the agent's user: %q (%v)", out, err)
	}
	if out, err := l.sh("ls -la /workspace /workspace/config"); err != nil {
		t.Errorf("listing the workspace: %q (%v)", out, err)
	}
	if out, err := l.sh("cat /workspace/README.md"); err != nil || out != "hello\n" {
		t.Errorf("a plain workspace file: %q (%v)", out, err)
	}
	for _, f := range []string{"/workspace/.env", "/workspace/config/secrets.yaml", "/home/agent/.aws/credentials"} {
		out, err := l.sh("cat " + f)
		if err != nil || !marker.Pattern.MatchString(out) {
			t.Errorf("the agent can't read its scrubbed copy of %s: %q (%v)", f, out, err)
		}
		testkit.AssertNoLeak(t, out, f, l.token, l.tracked, l.aws)
	}
	// Known and open: the workspace is the host user's, so another user
	// can't write it (the bind mount keeps the host's ownership).
	if out, err := l.sh("echo new > /workspace/made-by-agent.txt"); err != nil {
		t.Logf("the agent can't write to the workspace: %q (%v)", out, err)
	}
	if out, err := l.sh("git status --short && git log --format=%s"); err != nil {
		t.Errorf("git: %q (%v)", out, err)
	}
	if out, err := l.sh("ssh-add -L"); err != nil || !strings.Contains(out, "id_e2e") {
		t.Errorf("ssh-add -L: %q (%v)", out, err)
	}
}
