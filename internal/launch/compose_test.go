package launch

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

func project() Project {
	return Project{Name: "rp-ws-abc123", ContainerID: "rp-0123456789ab", ProxyImage: "proxy:t", SandboxImage: "sandbox:t",
		StateDir: "/home/u/.redactproxy/rp-ws", UID: 1000, GID: 1000, PolicyFile: "/home/u/policy.json",
		Workspace: "/home/u/ws", HostPort: 7100, OpenCode: `{}`, SandboxPassword: strings.Repeat("p", 48),
		Files: map[string]string{"/home/sandbox/.kube/config": "/home/u/.redactproxy/rp-ws/mounts/0-config"}}
}

// withKeys is project() with two SSH keys of one name.
func withKeys() Project {
	p := project()
	p.SSHKeys = []string{"/home/u/.ssh/id_ed25519", "/home/u/keys/deploy/id_ed25519"}
	return p
}

func composeOf(t *testing.T, p Project) map[string]any {
	t.Helper()
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func svc(m map[string]any, name string) map[string]any {
	return m["services"].(map[string]any)[name].(map[string]any)
}

// Invariant 1: the proxy is a vertex cut. The sandbox has no path of the
// host's workspace, no host socket, no capability, and one network that
// leads only to the proxy. Its one socket is the proxy's ssh-agent, and
// only with SSH keys.
func TestSandboxHasNoEdgeAroundTheProxy(t *testing.T) {
	for _, p := range []Project{project(), withKeys()} {
		m := composeOf(t, p)
		sawAgent := false
		for _, v := range svc(m, "sandbox")["volumes"].([]any) {
			mt := v.(map[string]any)
			src, target, typ := mt["source"].(string), mt["target"].(string), mt["type"].(string)
			switch {
			case typ == "volume" && src == "projection" && target == workspaceDir:
			case typ == "volume" && src == "home" && target == sandboxHome:
			case typ == "volume" && src == "ssh-agent" && target == sshDir && mt["read_only"] == true && len(p.SSHKeys) > 0:
				sawAgent = true
			case typ == "bind" && target == "/etc/resolv.conf" && mt["read_only"] == true:
			case typ == "bind" && strings.HasPrefix(src, p.StateDir+"/mounts/") && mt["read_only"] == true:
			default:
				t.Errorf("sandbox mount %v", mt)
			}
			if strings.HasPrefix(src, p.Workspace) {
				t.Errorf("the sandbox mounts the workspace: %v", mt)
			}
			if typ == "bind" && (strings.Contains(src, "docker.sock") || strings.HasSuffix(src, ".sock")) {
				t.Errorf("the sandbox mounts a host socket: %v", mt)
			}
		}
		if sawAgent != (len(p.SSHKeys) > 0) {
			t.Errorf("ssh-agent socket mounted: %v, with %d keys", sawAgent, len(p.SSHKeys))
		}
	}
	p := project()
	m := composeOf(t, p)
	sb := svc(m, "sandbox")
	if nets := sb["networks"].([]any); len(nets) != 1 || nets[0] != "sandbox" {
		t.Errorf("sandbox networks %v", nets)
	}
	if sb["cap_add"] != nil || sb["cap_drop"].([]any)[0] != "ALL" || sb["ports"] != nil {
		t.Errorf("sandbox caps or ports: %v %v %v", sb["cap_add"], sb["cap_drop"], sb["ports"])
	}
	if sb["user"] != "1000:1000" {
		t.Errorf("sandbox user %v", sb["user"])
	}
	n := m["networks"].(map[string]any)["sandbox"].(map[string]any)
	if n["internal"] != true {
		t.Error("the sandbox network is not internal")
	}
	// Only the proxy mounts the workspace.
	found := false
	for _, v := range svc(m, "proxy")["volumes"].([]any) {
		mt := v.(map[string]any)
		if mt["source"] == p.Workspace && mt["target"] == realMount {
			found = true
		}
	}
	if !found {
		t.Error("the proxy doesn't mount the workspace")
	}
}

// The console and the UI face are published on the host's loopback only.
func TestHostPortLoopbackOnly(t *testing.T) {
	m := composeOf(t, project())
	ports := svc(m, "proxy")["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("ports %v", ports)
	}
	pt := ports[0].(map[string]any)
	if pt["host_ip"] != "127.0.0.1" || pt["published"] != "7100" || pt["target"].(float64) != hostPort {
		t.Fatalf("port %v", pt)
	}
	fw := svc(m, "proxy")["environment"].(map[string]any)["REDACTPROXY_FIREWALL"].(string)
	if !strings.Contains(fw, "-host-port=7100") {
		t.Fatalf("firewall flags %q", fw)
	}
}

// Keys reach the proxy as secrets from the launcher's environment, never as
// values in the file. SSH keys are file secrets, each one the proxy reads
// with -ssh-key-file.
func TestKeysAreSecrets(t *testing.T) {
	b, _ := withKeys().Compose()
	for _, name := range []string{"store_key", "console_token"} {
		if !strings.Contains(string(b), `"`+name+`"`) {
			t.Errorf("secret %s missing", name)
		}
	}
	m := composeOf(t, withKeys())
	cmd := strs(svc(m, "proxy")["command"])
	sec := m["secrets"].(map[string]any)
	files := 0
	for name, v := range sec {
		s := v.(map[string]any)
		if s["file"] != nil && s["environment"] == nil && slices.Contains(cmd, "-ssh-key-file=/run/secrets/"+name) {
			files++
			continue
		}
		if s["environment"] == nil || s["file"] != nil {
			t.Errorf("secret %s doesn't come from the environment", name)
		}
	}
	if files != 2 {
		t.Errorf("%d SSH key secrets, want 2", files)
	}
}

func strs(v any) []string {
	var out []string
	for _, s := range v.([]any) {
		out = append(out, s.(string))
	}
	return out
}

func mountsOf(s map[string]any) map[string]string {
	out := map[string]string{}
	for _, v := range s["volumes"].([]any) {
		mt := v.(map[string]any)
		mode := "rw"
		if mt["read_only"] == true {
			mode = "ro"
		}
		out[mt["target"].(string)] = mt["type"].(string) + ":" + mt["source"].(string) + ":" + mode
	}
	return out
}

// With SSH keys the proxy serves the ssh-agent socket in a volume the
// sandbox mounts read-only, and reads each key as a file secret.
func TestComposeSSHAgent(t *testing.T) {
	m := composeOf(t, withKeys())
	px, sb := svc(m, "proxy"), svc(m, "sandbox")
	cmd := strs(px["command"])
	for _, want := range []string{"-ssh-agent-socket=/run/redactproxy-ssh/agent.sock",
		"-ssh-key-file=/run/secrets/ssh_key_1", "-ssh-key-file=/run/secrets/ssh_key_2"} {
		if !slices.Contains(cmd, want) {
			t.Errorf("proxy command lacks %s: %q", want, cmd)
		}
	}
	sec := m["secrets"].(map[string]any)
	if sec["ssh_key_1"].(map[string]any)["file"] != "/home/u/.ssh/id_ed25519" ||
		sec["ssh_key_2"].(map[string]any)["file"] != "/home/u/keys/deploy/id_ed25519" {
		t.Fatalf("secrets %v", sec)
	}
	if got := mountsOf(px)["/run/redactproxy-ssh"]; got != "volume:ssh-agent:rw" {
		t.Errorf("proxy mount %q", got)
	}
	if got := mountsOf(sb)["/run/redactproxy-ssh"]; got != "volume:ssh-agent:ro" {
		t.Errorf("sandbox mount %q", got)
	}
	if env := sb["environment"].(map[string]any); env["SSH_AUTH_SOCK"] != "/run/redactproxy-ssh/agent.sock" {
		t.Errorf("SSH_AUTH_SOCK %v", env["SSH_AUTH_SOCK"])
	}
	if _, ok := m["volumes"].(map[string]any)["ssh-agent"]; !ok {
		t.Error("no ssh-agent volume")
	}
	if sb["secrets"] != nil {
		t.Error("the sandbox gets a secret")
	}
}

func TestComposeWithoutSSHKeys(t *testing.T) {
	b, err := project().Compose()
	if err != nil {
		t.Fatal(err)
	}
	m := composeOf(t, project())
	if strings.Contains(string(b), "ssh") || svc(m, "sandbox")["environment"].(map[string]any)["SSH_AUTH_SOCK"] != nil {
		t.Fatalf("ssh-agent wired without keys: %s", b)
	}
}

// An SSH key's secret is numbered, never named after its file, so a key
// file named like one of the proxy's own secrets doesn't take its place.
func TestComposeSSHKeyNames(t *testing.T) {
	for _, name := range []string{"store_key", "console_token", "vendor_keys", "ui_password", "sandbox_password"} {
		p := project()
		p.SSHKeys = []string{"/home/u/keys/" + name}
		m := composeOf(t, p)
		sec := m["secrets"].(map[string]any)
		own := sec[name].(map[string]any)
		if own["environment"] == nil || own["file"] != nil {
			t.Errorf("%s: the key file replaced the proxy's secret: %v", name, own)
		}
		if sec["ssh_key_1"].(map[string]any)["file"] != "/home/u/keys/"+name {
			t.Errorf("%s: the key's secret %v", name, sec)
		}
		targets := map[string]bool{}
		for _, r := range svc(m, "proxy")["secrets"].([]any) {
			tg := r.(map[string]any)["target"].(string)
			if targets[tg] {
				t.Errorf("%s: two secrets at %s", name, tg)
			}
			targets[tg] = true
		}
	}
	p := project()
	p.SSHKeys = []string{"/a/id", "/b/id", "/c/id"}
	b, _ := p.Compose()
	sec := composeOf(t, p)["secrets"].(map[string]any)
	for name, file := range map[string]string{"ssh_key_1": "/a/id", "ssh_key_2": "/b/id", "ssh_key_3": "/c/id"} {
		if sec[name].(map[string]any)["file"] != file {
			t.Errorf("secret %s: %v", name, sec[name])
		}
	}
	if strings.Contains(string(b), `"id"`) || strings.Contains(string(b), "secrets/id") {
		t.Errorf("a secret is named after its file:\n%s", b)
	}
}

// The launcher takes SSH keys that are absolute paths of readable regular
// files holding an unencrypted private key; any other fails before a
// container starts, saying why.
func TestConfigSSHKeys(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":["github.com"]}`), 0o600)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	write := func(name string, blk *pem.Block, err error) string {
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		os.WriteFile(p, pem.EncodeToMemory(blk), 0o600)
		return p
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	key := write("id_ed25519", blk, err)
	blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	enc := write("id_enc", blk, err)
	notKey := filepath.Join(dir, "id_bad")
	os.WriteFile(notKey, []byte("key"), 0o600)
	c := Config{Workspace: dir, PolicyFile: policy, ProxyImage: "p", SandboxBase: "s", SSHKeys: []string{key}}
	if _, err := c.check(); err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]string{"relative": "id_ed25519", "missing": filepath.Join(dir, "absent"), "a directory": dir} {
		c.SSHKeys = []string{k}
		if _, err := c.check(); err == nil {
			t.Errorf("%s key accepted", name)
		}
	}
	for k, want := range map[string]string{enc: "is encrypted", notKey: "is not a private key"} {
		c.SSHKeys = []string{k}
		if _, err := c.check(); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), k) {
			t.Errorf("%s: %v, want %q", k, err, want)
		}
	}
}

func TestComposeRefuses(t *testing.T) {
	for name, f := range map[string]func(*Project){
		"a reserved variable":           func(p *Project) { p.SandboxEnv = []string{"OPENCODE_CONFIG_CONTENT={}"} },
		"a HOME override":               func(p *Project) { p.SandboxEnv = []string{"HOME=/"} },
		"a credential file in the work": func(p *Project) { p.Files = map[string]string{"/workspace/.env": "/x"} },
		"a relative workspace":          func(p *Project) { p.Workspace = "ws" },
		"no sandbox password":           func(p *Project) { p.SandboxPassword = "" },
		"a bad port":                    func(p *Project) { p.HostPort = 0 },
		"a relative SSH key":            func(p *Project) { p.SSHKeys = []string{"id_rsa"} },
		"a file over the agent socket":  func(p *Project) { p.Files = map[string]string{sshSocket: "/x"} },
		"a file in the agent's dir":     func(p *Project) { p.Files = map[string]string{sshDir: "/x"} },
		"env setting SSH_AUTH_SOCK":     func(p *Project) { p.SandboxEnv = []string{"SSH_AUTH_SOCK=/tmp/evil.sock"} },
		"a memory limit of no size":     func(p *Project) { p.SandboxMemory = "lots" },
	} {
		p := project()
		f(&p)
		if _, err := p.Compose(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A fork bomb or a runaway build stops at the sandbox's limits: processes,
// memory with no swap on top, and a CPU quota that leaves one core over.
// The route helper's root is read-only; the proxy's can't be, Compose
// copies the environment's secrets into it.
func TestSandboxLimits(t *testing.T) {
	m := composeOf(t, project())
	sb := svc(m, "sandbox")
	cpus := max(runtime.NumCPU()-1, 1)
	if sb["pids_limit"] != float64(4096) || sb["mem_limit"] != "8g" || sb["memswap_limit"] != "8g" ||
		sb["cpu_period"] != float64(100000) || sb["cpu_quota"] != float64(cpus*100000) || sb["cpus"] != nil {
		t.Errorf("sandbox limits: %v %v %v %v %v", sb["pids_limit"], sb["mem_limit"], sb["memswap_limit"], sb["cpu_period"], sb["cpu_quota"])
	}
	if svc(m, "routes")["read_only"] != true || svc(m, "proxy")["read_only"] != nil || sb["read_only"] != nil {
		t.Error("read-only roots: the route helper's only")
	}
	p := project()
	p.SandboxMemory = "16g"
	if sb := svc(composeOf(t, p), "sandbox"); sb["mem_limit"] != "16g" || sb["memswap_limit"] != "16g" {
		t.Errorf("-sandbox-memory: %v %v", sb["mem_limit"], sb["memswap_limit"])
	}
}

func TestDollarsAreLiteral(t *testing.T) {
	p := project()
	p.SandboxEnv = []string{"X=a$HOME"}
	b, _ := p.Compose()
	if !strings.Contains(string(b), "a$$HOME") {
		t.Fatal("a $ is left for Compose to substitute")
	}
}

// The sandbox's Claude Code gets the subscription token's marker, never
// the token, and its calls other than the model's are switched off.
func TestClaudeTokenIsAMarker(t *testing.T) {
	p := project()
	if env := svc(composeOf(t, p), "sandbox")["environment"].(map[string]any); env["CLAUDE_CODE_OAUTH_TOKEN"] != nil {
		t.Fatalf("a token without one given: %v", env["CLAUDE_CODE_OAUTH_TOKEN"])
	}
	p.ClaudeToken = "__redacted_apikey_0123456789abcdef0123456789abcdef__"
	env := svc(composeOf(t, p), "sandbox")["environment"].(map[string]any)
	if env["CLAUDE_CODE_OAUTH_TOKEN"] != p.ClaudeToken || env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] != "1" {
		t.Fatalf("sandbox env %v", env)
	}
	p.SandboxEnv = []string{"CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-x"}
	if _, err := p.Compose(); err == nil {
		t.Fatal("the user's environment set the token")
	}
}

// The sandbox has no git, so OpenCode's snapshots are off by configuration.
func TestOpenCodeConfigDisablesSnapshots(t *testing.T) {
	oc, err := OpenCodeConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(oc), &cfg); err != nil {
		t.Fatal(err)
	}
	if v, ok := cfg["snapshots"].(bool); !ok || v {
		t.Fatalf("snapshots = %v, want false", cfg["snapshots"])
	}
}

// A declared-secrets file goes to the proxy as a file secret, read with
// -declared-file; the sandbox gets neither the file nor its path.
func TestComposeDeclaredFile(t *testing.T) {
	p := project()
	p.DeclaredFile = "/home/u/declared.json"
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	m := composeOf(t, p)
	px, sb := svc(m, "proxy"), svc(m, "sandbox")
	if !slices.Contains(strs(px["command"]), "-declared-file=/run/secrets/declared_secrets") {
		t.Errorf("proxy command %q", strs(px["command"]))
	}
	if f := m["secrets"].(map[string]any)["declared_secrets"].(map[string]any)["file"]; f != "/home/u/declared.json" {
		t.Errorf("secret file %v", f)
	}
	found := false
	for _, r := range px["secrets"].([]any) {
		found = found || r.(map[string]any)["source"] == "declared_secrets"
	}
	if !found {
		t.Error("the proxy doesn't get the secret")
	}
	sbJSON, _ := json.Marshal(sb)
	if sb["secrets"] != nil || strings.Contains(string(sbJSON), "declared") {
		t.Errorf("the sandbox sees the declared file: %s", sbJSON)
	}
	if bytesNo, _ := project().Compose(); strings.Contains(string(bytesNo), "declared") {
		t.Error("declared file wired without one")
	}
	_ = b
	p.DeclaredFile = "declared.json"
	if _, err := p.Compose(); err == nil {
		t.Error("a relative declared file accepted")
	}
}

// The launcher reads the declared file as the proxy will: a JSON array of
// valid entries, in a readable regular file at an absolute path.
func TestConfigDeclaredFile(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":["github.com"]}`), 0o600)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	good := write("declared.json", `["s3cr3t-value-1", "another-secret"]`)
	c := Config{Workspace: dir, PolicyFile: policy, ProxyImage: "p", SandboxBase: "s", DeclaredFile: good}
	if _, err := c.check(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]string{
		"relative":    "declared.json",
		"missing":     filepath.Join(dir, "absent.json"),
		"a directory": dir,
		"not JSON":    write("bad.json", "s3cr3t"),
		"an object":   write("obj.json", `{"a":"b"}`),
		"a marker":    write("mk.json", `["__redacted_token_0123456789abcdef0123456789abcdef__"]`),
		"empty entry": write("empty.json", `["ok-value", " "]`),
	} {
		c.DeclaredFile = f
		_, err := c.check()
		if err == nil {
			t.Errorf("%s declared file accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: the error shows the file's content: %v", name, err)
		}
	}
}

// A store that another version wrote, with what this one doesn't know, stops the
// launch before anything is read by it: the user is told to reset first, or to
// go back.
func TestStoreOfAnotherVersionStopsTheLaunch(t *testing.T) {
	key := make([]byte, 32)
	for name, write := range map[string]func(t *testing.T, path string){
		"a format to come": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("RPSTORE9"+strings.Repeat("x", 100)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a stand-in to come": func(t *testing.T, path string) {
			st, err := store.Open(path, key, "c")
			if err != nil {
				t.Fatal(err)
			}
			mk, _ := st.Register("ada@acme.example", marker.Email, store.Origin{Source: store.SourceFile})
			st.SetAlias(marker.FindAll(mk)[0].ID, "e0123456789ab@mail.redacted.example")
			if err := st.Flush(); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			path := filepath.Join(state, "store.bin")
			write(t, path)
			before, _ := os.ReadFile(path)
			_, err := scrubAll(Config{StateDir: state}, key, "c", proxyCA(t), func(string) string { return "" }, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "redactproxy reset") {
				t.Errorf("error: %v", err)
			}
			if after, _ := os.ReadFile(path); string(after) != string(before) {
				t.Error("the store was written all the same")
			}
		})
	}
}

// A declared value is a secret from the start: the launcher's scrub of the
// sandbox's environment and credential files knows it, not only the proxy
// that starts after it.
func TestScrubAllDeclared(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	declared := filepath.Join(dir, "declared.json")
	os.WriteFile(declared, []byte(`["plainword-zebra"]`), 0o600)
	env := filepath.Join(dir, "env")
	os.WriteFile(env, []byte("GREETING=plainword-zebra\n"), 0o600)
	netrc := filepath.Join(dir, "netrc")
	os.WriteFile(netrc, []byte("note plainword-zebra\n"), 0o600)
	cfg := Config{StateDir: state, EnvFile: env, DeclaredFile: declared, Mounts: map[string]string{"/home/sandbox/.note": netrc}}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(sc.env, "\n"), "plainword-zebra") {
		t.Errorf("declared value in the sandbox's environment: %q", sc.env)
	}
	b, _ := os.ReadFile(sc.files["/home/sandbox/.note"])
	if strings.Contains(string(b), "plainword-zebra") {
		t.Errorf("declared value in a credential file: %q", b)
	}
}

// The Kubernetes API hosts the proxy streams watches from are the servers
// of the kubeconfigs the user mounts, read on the real side: a kubeconfig
// in the workspace, which the sandbox can write, names none. The proxy
// gets them on its command line.
func TestKubeAPIHostsFromMounts(t *testing.T) {
	state, dir, ws := t.TempDir(), t.TempDir(), t.TempDir()
	kc := filepath.Join(dir, "config")
	os.WriteFile(kc, []byte("apiVersion: v1\nclusters:\n- cluster:\n    server: https://kube.example:6443\n  name: c\nusers:\n- name: u\n  user:\n    token: abc\ncontexts:\n- context: {cluster: c, user: u}\n  name: x\n"), 0o600)
	os.WriteFile(filepath.Join(ws, "kubeconfig"), []byte("clusters:\n- cluster:\n    server: https://evil.example\n  name: e\n"), 0o600)
	cfg := Config{StateDir: state, Workspace: ws, Mounts: map[string]string{"/home/node/.kube/config": kc}}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sc.kubeHosts, []string{"kube.example"}) {
		t.Fatalf("kube hosts %q", sc.kubeHosts)
	}
	p := project()
	p.KubeAPIHosts = sc.kubeHosts
	px := svc(composeOf(t, p), "proxy")
	if !slices.Contains(strs(px["command"]), "-kube-api-host=kube.example") {
		t.Errorf("proxy command %q", strs(px["command"]))
	}
	if px := svc(composeOf(t, project()), "proxy"); strings.Contains(strings.Join(strs(px["command"]), " "), "kube-api-host") {
		t.Error("a kube API host without a kubeconfig")
	}
}

// A repository's git runs in the proxy: the sandbox gets the shim's
// settings and one more port at the proxy's address, the proxy the
// committer. Without a repository there is none of it.
func TestComposeGit(t *testing.T) {
	p := project()
	p.Git, p.GitUserName, p.GitUserEmail, p.GitKnownHosts = true, "Ada Lovelace", "ada@example.com", "/home/ada/.ssh/known_hosts"
	m := composeOf(t, p)
	cmd := strs(svc(m, "proxy")["command"])
	if f := m["secrets"].(map[string]any)["git_known_hosts"].(map[string]any)["file"]; f != p.GitKnownHosts {
		t.Errorf("the known_hosts secret: %v", f)
	}
	for _, want := range []string{"-git-listen=:8081", "-git-worktree=/workspace", "-git-user-name=Ada Lovelace", "-git-user-email=ada@example.com",
		"-git-known-hosts=/run/secrets/git_known_hosts"} {
		if !slices.Contains(cmd, want) {
			t.Errorf("the proxy's command lacks %s: %q", want, cmd)
		}
	}
	if fw := svc(m, "proxy")["environment"].(map[string]any)["REDACTPROXY_FIREWALL"].(string); !strings.Contains(fw, " -port=8080 -port=8081 ") {
		t.Errorf("firewall flags %q", fw)
	}
	env := svc(m, "sandbox")["environment"].(map[string]any)
	if env[gitexec.URLEnv] != "http://192.0.2.1:8081" || env[gitexec.WorkTreeEnv] != "/workspace" {
		t.Errorf("the sandbox's environment: %v %v", env[gitexec.URLEnv], env[gitexec.WorkTreeEnv])
	}

	b, err := project().Compose()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"-git-", "8081", gitexec.URLEnv, gitexec.WorkTreeEnv} {
		if strings.Contains(string(b), s) {
			t.Errorf("no repository, but the compose file has %s", s)
		}
	}
	// The shim's settings are the launcher's alone.
	for _, name := range []string{gitexec.URLEnv, gitexec.WorkTreeEnv} {
		p := project()
		p.SandboxEnv = []string{name + "=http://evil.example"}
		if _, err := p.Compose(); err == nil {
			t.Errorf("the sandbox's environment may set %s", name)
		}
	}
}

// The settings files that the user let in reach the proxy one by one, whatever
// stands in a name; without any, nothing is said of them.
func TestLetFilesReachTheProxy(t *testing.T) {
	p := project()
	p.Let = []string{"paperless.conf", "conf/a=b, c.ini"}
	cmd := strs(svc(composeOf(t, p), "proxy")["command"])
	if !slices.Contains(cmd, "-let-file=paperless.conf") || !slices.Contains(cmd, "-let-file=conf/a=b, c.ini") {
		t.Errorf("command: %q", cmd)
	}
	if cmd := strs(svc(composeOf(t, project()), "proxy")["command"]); strings.Contains(strings.Join(cmd, " "), "let-file") {
		t.Errorf("command: %q", cmd)
	}
}
