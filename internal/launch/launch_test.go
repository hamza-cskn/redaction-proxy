package launch

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/selftest"
	"redactproxy/internal/testkit"
)

type memKeychain struct {
	items map[string]string
	sets  int
}

func (k *memKeychain) Get(account string) (string, error) {
	v, ok := k.items[account]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (k *memKeychain) Set(account, value string) error {
	k.items[account] = value
	k.sets++
	return nil
}

// fakeDocker answers the launcher's docker commands.
type fakeDocker struct {
	calls      []string
	upEnv      []string
	running    bool
	results    []selftest.Result // what the self-test prints
	failExit   bool              // the self-test exits non-zero
	failRoutes bool              // the route helper fails
	proxyLog   string            // "" → a log showing the canary's redaction
	ca         string            // the CA the agent image was built with
	dockerfile string            // the agent layer
	command    string            // the agent image's CommandLabel
}

func (f *fakeDocker) run(_ context.Context, _ io.Reader, env []string, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	switch {
	case strings.HasSuffix(cmd, " ps -q"):
		if f.running {
			return []byte("3f2a\n"), nil
		}
		return nil, nil
	case strings.HasPrefix(cmd, "docker image inspect") && strings.Contains(cmd, CommandLabel):
		if f.command == "" {
			return []byte("<no value>\n"), nil
		}
		return []byte(f.command + "\n"), nil
	case strings.HasPrefix(cmd, "docker image inspect"):
		return []byte("node\n"), nil
	case strings.HasPrefix(cmd, "docker build"):
		b, _ := os.ReadFile(filepath.Join(args[len(args)-1], "redactproxy-ca.crt"))
		f.ca = string(b)
		b, _ = os.ReadFile(filepath.Join(args[len(args)-1], "Dockerfile"))
		f.dockerfile = string(b)
		return nil, nil
	case strings.Contains(cmd, " up -d "):
		f.upEnv = env
		return nil, nil
	case strings.Contains(cmd, " run --rm --no-deps -T routes"):
		if f.failRoutes {
			return []byte("firewall: ip route del: Operation not permitted"), errors.New("exit status 1")
		}
		return nil, nil
	case strings.Contains(cmd, " exec -T agent redactproxy-selftest selftest"):
		var b bytes.Buffer
		for _, r := range f.results {
			json.NewEncoder(&b).Encode(r)
		}
		if f.failExit {
			return b.Bytes(), errors.New("exit status 1")
		}
		return b.Bytes(), nil
	case strings.Contains(cmd, " logs --no-color proxy"):
		if f.proxyLog != "" {
			return []byte(f.proxyLog), nil
		}
		return []byte(`proxy-1  | {"level":"INFO","msg":"firewall rules in force"}
proxy-1  | {"level":"INFO","msg":"llm request","path":"/v1/messages/count_tokens","redacted":1,"types":{"token":1}}
`), nil
	}
	return nil, nil
}

func passing() []selftest.Result {
	return []selftest.Result{
		{Check: "dns-synthetic", OK: true, Required: true},
		{Check: "llm-endpoint", OK: true, Required: true, Detail: "canary=ghp_" + testkit.Entropy(36, 7)},
		{Check: "tls-curl", OK: true},
	}
}

type launchWorld struct {
	cfg    Config
	keys   *memKeychain
	docker *fakeDocker
	token  string
	out    bytes.Buffer
}

func newLaunchWorld(t *testing.T) *launchWorld {
	t.Helper()
	dir := t.TempDir()
	ws := filepath.Join(dir, "my app")
	os.MkdirAll(ws, 0o755)
	w := &launchWorld{token: testkit.GitHub(11), keys: &memKeychain{items: map[string]string{APIKeyAccount: "sk-ant-api03-real"}},
		docker: &fakeDocker{results: passing()}}
	os.WriteFile(filepath.Join(ws, ".env"), []byte("GITHUB_TOKEN="+w.token+"\n"), 0o644)
	policy := filepath.Join(dir, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":["github.com"],"passthrough":["pinned.example.com"]}`), 0o644)
	envFile := filepath.Join(dir, "agent.env")
	os.WriteFile(envFile, []byte("NPM_TOKEN=npm_"+testkit.Entropy(36, 12)+"\nLANG=C.UTF-8\n"), 0o600)
	w.cfg = Config{Workspace: ws, PolicyFile: policy, StateDir: filepath.Join(dir, "state"), AgentBase: "node:22",
		ProxyImage: "redactproxy-proxy:dev", EnvFile: envFile, AllowedURL: "https://github.com/"}
	return w
}

func (w *launchWorld) launch() (*Running, error) {
	return Launch(context.Background(), w.cfg, Deps{Keychain: w.keys, Run: w.docker.run, Log: &w.out})
}

func (w *launchWorld) called(sub string) bool {
	for _, c := range w.docker.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func TestLaunch(t *testing.T) {
	w := newLaunchWorld(t)
	r, err := w.launch()
	if err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	// A store key was created in the keychain; the keys reach compose only
	// through its environment.
	key := w.keys.items[StoreKeyAccount]
	if b, err := hex.DecodeString(key); err != nil || len(b) != 32 || w.keys.sets != 1 {
		t.Fatalf("store key %q (%d sets)", key, w.keys.sets)
	}
	env := strings.Join(w.docker.upEnv, "\n")
	if !strings.Contains(env, StoreKeyEnv+"="+key) || !strings.Contains(env, APIKeyEnv+"=sk-ant-api03-real") {
		t.Fatalf("compose environment %q", w.docker.upEnv)
	}
	compose, err := os.ReadFile(r.ComposeFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(r.ComposeFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("compose file mode %v", fi.Mode())
	}
	testkit.AssertNoLeak(t, string(compose)+w.out.String(), "compose file and output", key, "sk-ant-api03-real", w.token)
	// The project, container ID and images.
	var c map[string]any
	json.Unmarshal([]byte(strings.ReplaceAll(string(compose), "$$", "$")), &c)
	id := get(c, "services", "proxy", "labels", "redactproxy.container-id").(string)
	if !strings.HasPrefix(r.Project, "rp-my-app-") || c["name"] != r.Project || !strings.HasPrefix(id, "rp-") ||
		get(c, "services", "agent", "image") != "redactproxy-agent:"+id {
		t.Fatalf("project %q, compose %v", r.Project, c["services"])
	}
	// The workspace's .env and the agent's environment are scrubbed.
	overlay := mountsOf(get(c, "services", "agent"))["/workspace/.env"]
	src := strings.TrimSuffix(strings.TrimPrefix(overlay, "bind:"), ":ro")
	b, _ := os.ReadFile(src)
	if !marker.Pattern.MatchString(string(b)) || strings.Contains(string(b), w.token) {
		t.Fatalf("overlay .env: %q (%s)", b, overlay)
	}
	agentEnv := get(c, "services", "agent", "environment").(map[string]any)
	if !marker.Pattern.MatchString(agentEnv["NPM_TOKEN"].(string)) || agentEnv["LANG"] != "C.UTF-8" {
		t.Fatalf("agent env %v", agentEnv)
	}
	if !w.called("selftest -allowed-url https://github.com/") || len(r.Results) != 3 {
		t.Fatalf("self-test not run: %q", w.docker.calls)
	}
	if w.called(" down ") {
		t.Fatal("stopped after a passing self-test")
	}
	if !strings.Contains(w.docker.dockerfile, `url."https://github.com/".insteadOf "git@github.com:"`) {
		t.Fatalf("git over SSH not sent to HTTPS for the allowlisted host:\n%s", w.docker.dockerfile)
	}
	if !strings.Contains(w.out.String(), "not inspected (passed through): pinned.example.com") {
		t.Fatalf("passthrough hosts not shown:\n%s", w.out.String())
	}
	if !strings.Contains(w.out.String(), "exec agent") {
		t.Fatalf("output doesn't say how to use the sandbox:\n%s", w.out.String())
	}
}

// The ready message runs the command the agent image names, whatever the
// agent.
func TestLaunchReadyCommand(t *testing.T) {
	for _, tc := range []struct{ label, want string }{
		{"opencode", "exec agent opencode\n"},
		{"claude", "exec agent claude\n"},
		{"", "exec agent <the agent's command>\n"},
	} {
		w := newLaunchWorld(t)
		w.docker.command = tc.label
		if _, err := w.launch(); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(w.out.String(), tc.want) {
			t.Errorf("label %q: the launcher ends with:\n%s", tc.label, w.out.String())
		}
		if !w.called("docker image inspect --format {{index .Config.Labels \"redactproxy.agent.command\"}} redactproxy-agent:") {
			t.Errorf("label %q: the label was not read from the agent image: %q", tc.label, w.docker.calls)
		}
	}
}

// A second launch reuses the key, the container ID and the CA, so markers
// from earlier sessions keep working (§4.1).
func TestLaunchAgainReuses(t *testing.T) {
	w := newLaunchWorld(t)
	r1, err := w.launch()
	if err != nil {
		t.Fatal(err)
	}
	ca1 := w.docker.ca
	c1, _ := os.ReadFile(r1.ComposeFile)
	r2, err := w.launch()
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := os.ReadFile(r2.ComposeFile)
	if w.keys.sets != 1 || r1.Project != r2.Project || w.docker.ca != ca1 || ca1 == "" {
		t.Fatalf("not reused: %d key sets, projects %q %q", w.keys.sets, r1.Project, r2.Project)
	}
	idOf := func(b []byte) string {
		var c map[string]any
		json.Unmarshal(b, &c)
		return get(c, "services", "proxy", "labels", "redactproxy.container-id").(string)
	}
	if idOf(c1) != idOf(c2) {
		t.Fatal("container ID changed")
	}
}

func TestLaunchRefusesWhenRunning(t *testing.T) {
	w := newLaunchWorld(t)
	w.docker.running = true
	if _, err := w.launch(); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("err %v", err)
	}
	if w.called(" up ") || w.called("docker build") {
		t.Fatal("started a second copy")
	}
	if _, err := os.Stat(filepath.Join(w.cfg.StateDir, "store.bin")); err == nil {
		t.Fatal("the store was written while another proxy owns it")
	}
}

// The agent's routes are set once the containers are up and before anything
// runs in the agent; if that fails, the sandbox stops (fail closed).
func TestLaunchRoutes(t *testing.T) {
	w := newLaunchWorld(t)
	if _, err := w.launch(); err != nil {
		t.Fatal(err)
	}
	index := func(sub string) int {
		return slices.IndexFunc(w.docker.calls, func(c string) bool { return strings.Contains(c, sub) })
	}
	up, routes, selftest := index(" up -d "), index(" run --rm --no-deps -T routes"), index(" exec -T agent ")
	if up < 0 || routes < up || selftest < routes {
		t.Fatalf("order: up %d, routes %d, self-test %d: %q", up, routes, selftest, w.docker.calls)
	}
	if b, err := os.ReadFile(filepath.Join(w.cfg.StateDir, "resolv.conf")); err != nil || string(b) != ResolvConf {
		t.Fatalf("the agent's resolv.conf: %q %v", b, err)
	}

	w = newLaunchWorld(t)
	w.docker.failRoutes = true
	_, err := w.launch()
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") || !w.called(" down ") || w.called(" exec -T agent ") {
		t.Fatalf("err %v, calls %q", err, w.docker.calls)
	}
}

// A failed self-test stops the sandbox (fail closed) and names the check.
func TestLaunchSelftestFails(t *testing.T) {
	w := newLaunchWorld(t)
	w.docker.results = append(passing(), selftest.Result{Check: "dns-direct-udp", Required: true, Detail: "real address 93.184.215.14"})
	w.docker.failExit = true
	_, err := w.launch()
	if err == nil || !strings.Contains(err.Error(), "dns-direct-udp") || !w.called(" down ") {
		t.Fatalf("err %v, calls %q", err, w.docker.calls)
	}
}

func TestLaunchCanaryChecks(t *testing.T) {
	canary := "ghp_" + testkit.Entropy(36, 7)
	for name, log := range map[string]string{
		"not redacted":  `proxy-1  | {"level":"INFO","msg":"llm request","path":"/v1/messages/count_tokens","redacted":0}`,
		"no request":    `proxy-1  | {"level":"INFO","msg":"firewall rules in force"}`,
		"canary in log": "proxy-1  | {\"msg\":\"llm request\",\"path\":\"/v1/messages/count_tokens\",\"redacted\":1}\nproxy-1  | " + canary,
	} {
		w := newLaunchWorld(t)
		w.docker.proxyLog = log
		_, err := w.launch()
		if err == nil || !w.called(" down ") {
			t.Errorf("%s: err %v", name, err)
		}
		if name == "canary in log" && (err == nil || !strings.Contains(err.Error(), "canary appears")) {
			t.Errorf("canary in the log: %v", err)
		}
	}
	w := newLaunchWorld(t)
	w.docker.results = []selftest.Result{{Check: "dns-synthetic", OK: true, Required: true}}
	if _, err := w.launch(); err == nil || !strings.Contains(err.Error(), "no canary") {
		t.Errorf("no canary in the self-test's results: %v", err)
	}
	w = newLaunchWorld(t)
	w.docker.results, w.docker.failExit = nil, true // e.g. the exec itself failed
	if _, err := w.launch(); err == nil || !strings.Contains(err.Error(), "didn't run") || !w.called(" down ") {
		t.Errorf("self-test that didn't run: %v", err)
	}
}

// Scrubbed copies from an earlier launch don't linger once the secret file
// is gone from the workspace.
func TestLaunchFreshOverlay(t *testing.T) {
	w := newLaunchWorld(t)
	extra := filepath.Join(w.cfg.Workspace, "secrets.yaml")
	os.WriteFile(extra, []byte("password: "+testkit.Entropy(16, 13)+"\n"), 0o644)
	if _, err := w.launch(); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(w.cfg.StateDir, "overlay", "secrets.yaml")
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("first launch: %v", err)
	}
	os.Remove(extra)
	if _, err := w.launch(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("a scrubbed copy from the earlier launch is still there")
	}
}

// Without a credential nothing starts; the error is one the command can
// answer with the login.
func TestLaunchNeedsCredentials(t *testing.T) {
	w := newLaunchWorld(t)
	delete(w.keys.items, APIKeyAccount)
	_, err := w.launch()
	if !errors.Is(err, ErrNoCredentials) || len(w.docker.calls) != 0 {
		t.Fatalf("err %v, calls %q", err, w.docker.calls)
	}
}

// A subscription's token in the keychain goes to the proxy in the API
// key's place, through Compose's environment only. It comes first when the
// keychain holds both.
func TestLaunchSubscription(t *testing.T) {
	token := testkit.Entropy(48, 21) // nothing in common with the agent's dummy
	for name, both := range map[string]bool{"token only": false, "token and key": true} {
		w := newLaunchWorld(t)
		w.keys.items[OAuthAccount] = token
		if !both {
			delete(w.keys.items, APIKeyAccount)
		}
		r, err := w.launch()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		env := strings.Join(w.docker.upEnv, "\n")
		if !strings.Contains(env, OAuthEnv+"="+token) || strings.Contains(env, APIKeyEnv) {
			t.Fatalf("%s: compose environment names %q", name, strings.Fields(strings.ReplaceAll(strings.ReplaceAll(env, token, "<token>"), "=", " ")))
		}
		compose, _ := os.ReadFile(r.ComposeFile)
		if !strings.Contains(string(compose), "-oauth-token-file=/run/secrets/oauth_token") || strings.Contains(string(compose), "api-key-file") {
			t.Fatalf("%s: compose file has the wrong credential", name)
		}
		testkit.AssertNoLeak(t, string(compose)+w.out.String(), "compose file and output", token, "sk-ant-api03-real")
	}
}

func TestLaunchRejects(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"relative workspace": func(c *Config) { c.Workspace = "app" },
		"missing workspace":  func(c *Config) { c.Workspace = "/nonexistent/redactproxy" },
		"missing policy":     func(c *Config) { c.PolicyFile = filepath.Join(c.StateDir, "absent.json") },
		"bad policy":         func(c *Config) { os.WriteFile(c.PolicyFile, []byte(`{"allow":["*"]}`), 0o644) },
		"no agent base":      func(c *Config) { c.AgentBase = "" },
	} {
		w := newLaunchWorld(t)
		change(&w.cfg)
		if _, err := w.launch(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	w := newLaunchWorld(t)
	w.keys.items[StoreKeyAccount] = "not hex"
	if _, err := w.launch(); err == nil {
		t.Error("a malformed store key accepted")
	}
}

func TestMacKeychain(t *testing.T) {
	var calls []string
	var stdin string
	run := func(_ context.Context, in io.Reader, _ []string, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if in != nil {
			b, _ := io.ReadAll(in)
			stdin = string(b)
		}
		switch {
		case strings.Contains(strings.Join(args, " "), "-a absent"):
			return []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."), errors.New("exit status 44")
		case args[0] == "find-generic-password":
			return []byte("abc123\n"), nil
		}
		return nil, nil
	}
	k := MacKeychain{Run: run}
	if v, err := k.Get("store-key"); err != nil || v != "abc123" {
		t.Fatalf("get: %q %v", v, err)
	}
	if _, err := k.Get("absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent item: %v", err)
	}
	if err := k.Set("store-key", "deadbeef"); err != nil {
		t.Fatal(err)
	}
	if calls[0] != "security find-generic-password -s redactproxy -a store-key -w" || calls[2] != "security -i" {
		t.Fatalf("calls %q", calls)
	}
	// The value goes through stdin, never the command line.
	if strings.Contains(strings.Join(calls, " "), "deadbeef") || stdin != "add-generic-password -U -s redactproxy -a store-key -w deadbeef\n" {
		t.Fatalf("set: calls %q stdin %q", calls, stdin)
	}
	if err := k.Set("store-key", "two words"); err == nil {
		t.Fatal("a value the interactive mode would split was accepted")
	}
}

// Credential files from the host reach the agent as scrubbed copies.
func TestLaunchCredentialFiles(t *testing.T) {
	w := newLaunchWorld(t)
	secret := testkit.Entropy(40, 21)
	creds := filepath.Join(t.TempDir(), "credentials")
	os.WriteFile(creds, []byte("[default]\naws_access_key_id = AKIA"+strings.ToUpper(testkit.Entropy(16, 22))+"\naws_secret_access_key = "+secret+"\n"), 0o600)
	w.cfg.Mounts = map[string]string{"/home/node/.aws/credentials": creds}
	r, err := w.launch()
	if err != nil {
		t.Fatal(err)
	}
	compose, _ := os.ReadFile(r.ComposeFile)
	var c map[string]any
	json.Unmarshal(compose, &c)
	m := mountsOf(get(c, "services", "agent"))["/home/node/.aws/credentials"]
	src := strings.TrimSuffix(strings.TrimPrefix(m, "bind:"), ":ro")
	b, err := os.ReadFile(src)
	if err != nil || strings.Contains(string(b), secret) || !marker.Pattern.MatchString(string(b)) || !strings.HasPrefix(src, w.cfg.StateDir) {
		t.Fatalf("mounted copy %q from %q: %v", b, src, err)
	}
	if orig, _ := os.ReadFile(creds); !strings.Contains(string(orig), secret) {
		t.Fatal("the host file was changed")
	}
	w.cfg.Mounts = map[string]string{"/home/node/.netrc": filepath.Join(t.TempDir(), "absent")}
	if _, err := w.launch(); err == nil {
		t.Fatal("a missing credential file accepted")
	}
}
