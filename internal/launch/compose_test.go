package launch

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func project() Project {
	return Project{
		Name:        "rp-demo",
		ContainerID: "c-1234",
		ProxyImage:  "redactproxy-proxy:dev",
		AgentImage:  "redactproxy-agent:c-1234",
		StateDir:    "/Users/me/.redactproxy/rp-demo",
		UID:         501,
		GID:         20,
		PolicyFile:  "/Users/me/.redactproxy/rp-demo/policy.json",
		Workspace:   "/Users/me/src/app",
		Overlay: map[string]string{
			".env":              "/Users/me/.redactproxy/rp-demo/overlay/.env",
			"services/api/.env": "/Users/me/.redactproxy/rp-demo/overlay/services/api/.env",
		},
		AgentEnv: []string{"GITHUB_TOKEN=__redacted_token_0123456789abcdef0123456789abcdef__", "PRICE=$5", "LANG=C.UTF-8"},
		SSHKeys:  []string{"/Users/me/.ssh/id_ed25519", "/Users/me/keys/deploy/id_ed25519"},
	}
}

// decoded parses the compose file as Compose will, after interpolation:
// "$$" is a literal "$".
func decoded(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(b), "$$", "$")), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func get(v any, path ...string) any {
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func strs(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

func TestComposeProxy(t *testing.T) {
	b, err := project().Compose()
	if err != nil {
		t.Fatal(err)
	}
	m := decoded(t, b)
	if m["name"] != "rp-demo" {
		t.Fatalf("project name %v", m["name"])
	}
	p := get(m, "services", "proxy")
	if get(p, "image") != "redactproxy-proxy:dev" || !slices.Equal(strs(get(p, "cap_drop")), []string{"ALL"}) ||
		!slices.Equal(strs(get(p, "cap_add")), []string{"NET_ADMIN", "SETUID", "SETGID"}) {
		t.Fatalf("proxy privileges: %v", p)
	}
	// The entrypoint leaves root for the state directory's owner, who can
	// also write the ready file.
	if get(p, "environment", "REDACTPROXY_UID") != "501" || get(p, "environment", "REDACTPROXY_GID") != "20" ||
		!slices.Equal(strs(get(p, "tmpfs")), []string{"/run/redactproxy:uid=501,gid=20,mode=0755"}) {
		t.Fatalf("proxy user: %v", p)
	}
	// Two networks: the agent's, which leads nowhere else, and one that
	// leads out. The entrypoint installs the rules; the proxy never
	// forwards, with or without them.
	if !slices.Equal(strs(get(p, "networks")), []string{"sandbox", "default"}) || get(p, "network_mode") != nil ||
		get(m, "networks", "sandbox", "driver") != "macvlan" || get(m, "networks", "sandbox", "internal") != true ||
		get(p, "sysctls", "net.ipv4.ip_forward") != "0" ||
		get(p, "environment", "REDACTPROXY_FIREWALL") != "-service=192.0.2.1 -port=8080 -dns-port=5353 -gateway-port=15001" {
		t.Fatalf("proxy network: %v\n%v", p, m["networks"])
	}
	cmd := strs(get(p, "command"))
	for _, want := range []string{"-listen=:8080", "-dns-listen=:5353", "-gateway-listen=:15001",
		"-ready-file=/run/redactproxy/ready", "-policy-file=/etc/redactproxy/policy.json",
		"-store=/var/lib/redactproxy/store.bin", "-ca-file=/var/lib/redactproxy/ca.bin",
		"-store-key-file=/run/secrets/store_key", "-api-key-file=/run/secrets/api_key", "-container-id=c-1234",
		"-upstream=https://api.anthropic.com", "-ssh-agent-socket=/run/redactproxy-ssh/agent.sock",
		"-ssh-key-file=/run/secrets/id_ed25519", "-ssh-key-file=/run/secrets/id_ed25519-2"} {
		if !slices.Contains(cmd, want) {
			t.Errorf("proxy command lacks %s: %q", want, cmd)
		}
	}
	// The keys come from the launcher's environment, never from a file on
	// the host (§4.1).
	if get(m, "secrets", "store_key", "environment") != "REDACTPROXY_STORE_KEY" ||
		get(m, "secrets", "api_key", "environment") != "REDACTPROXY_API_KEY" ||
		get(m, "secrets", "id_ed25519-2", "file") != "/Users/me/keys/deploy/id_ed25519" {
		t.Fatalf("secrets: %v", m["secrets"])
	}
	hc := strs(get(p, "healthcheck", "test"))
	if !slices.Equal(hc, []string{"CMD", "/usr/local/bin/redactproxy", "health", "/run/redactproxy/ready"}) {
		t.Fatalf("health check %q", hc)
	}
	if get(p, "labels", "redactproxy.container-id") != "c-1234" {
		t.Fatal("container ID label missing")
	}
	mounts := mountsOf(p)
	if mounts["/var/lib/redactproxy"] != "bind:/Users/me/.redactproxy/rp-demo:rw" ||
		mounts["/etc/redactproxy/policy.json"] != "bind:/Users/me/.redactproxy/rp-demo/policy.json:ro" ||
		mounts["/run/redactproxy-ssh"] != "volume:ssh-agent:rw" {
		t.Fatalf("proxy mounts %v", mounts)
	}
}

func mountsOf(svc any) map[string]string {
	out := map[string]string{}
	for _, v := range get(svc, "volumes").([]any) {
		mode := "rw"
		if get(v, "read_only") == true {
			mode = "ro"
		}
		out[get(v, "target").(string)] = get(v, "type").(string) + ":" + get(v, "source").(string) + ":" + mode
	}
	return out
}

func TestComposeAgent(t *testing.T) {
	b, err := project().Compose()
	if err != nil {
		t.Fatal(err)
	}
	a := get(decoded(t, b), "services", "agent")
	// The agent is on the sandbox network only, and has no privileges.
	if !slices.Equal(strs(get(a, "networks")), []string{"sandbox"}) || get(a, "network_mode") != nil ||
		!slices.Equal(strs(get(a, "cap_drop")), []string{"ALL"}) ||
		get(a, "cap_add") != nil || get(a, "privileged") != nil ||
		!slices.Contains(strs(get(a, "security_opt")), "no-new-privileges:true") {
		t.Fatalf("agent privileges: %v", a)
	}
	if get(a, "depends_on", "proxy", "condition") != "service_healthy" {
		t.Fatal("the agent may start before the firewall is in force")
	}
	if get(a, "labels", "redactproxy.container-id") != "c-1234" || get(a, "image") != "redactproxy-agent:c-1234" {
		t.Fatalf("agent image or label: %v", a)
	}
	env := get(a, "environment").(map[string]any)
	for k, v := range map[string]string{
		"ANTHROPIC_BASE_URL": "http://192.0.2.1:8080", "SSH_AUTH_SOCK": "/run/redactproxy-ssh/agent.sock",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"GITHUB_TOKEN": "__redacted_token_0123456789abcdef0123456789abcdef__", "PRICE": "$5", "LANG": "C.UTF-8",
	} {
		if env[k] != v {
			t.Errorf("agent env %s=%v, want %q", k, env[k], v)
		}
	}
	if key, _ := env["ANTHROPIC_API_KEY"].(string); key == "" || strings.Contains(string(b), "REDACTPROXY_STORE_KEY=") {
		t.Fatal("the agent needs a dummy API key, and never the store key")
	}
	mounts := mountsOf(a)
	want := map[string]string{
		"/workspace":                   "bind:/Users/me/src/app:rw",
		"/workspace/.env":              "bind:/Users/me/.redactproxy/rp-demo/overlay/.env:ro",
		"/workspace/services/api/.env": "bind:/Users/me/.redactproxy/rp-demo/overlay/services/api/.env:ro",
		"/run/redactproxy-ssh":         "volume:ssh-agent:ro",
		// Its resolver is the sinkhole, at the reserved address.
		"/etc/resolv.conf": "bind:/Users/me/.redactproxy/rp-demo/resolv.conf:ro",
	}
	if ResolvConf != "nameserver 192.0.2.1\n" {
		t.Fatalf("resolv.conf %q", ResolvConf)
	}
	if len(mounts) != len(want) {
		t.Fatalf("agent mounts %v", mounts)
	}
	for k, v := range want {
		if mounts[k] != v {
			t.Errorf("agent mount %s = %q, want %q", k, mounts[k], v)
		}
	}
	if get(a, "secrets") != nil {
		t.Fatal("the agent gets a secret")
	}
}

// The route helper runs once in the agent's network namespace, with the
// one capability the agent lacks. "up" doesn't start it: the launcher runs
// it and sees it finish.
func TestComposeRoutes(t *testing.T) {
	b, err := project().Compose()
	if err != nil {
		t.Fatal(err)
	}
	r := get(decoded(t, b), "services", "routes")
	if get(r, "image") != "redactproxy-proxy:dev" || !slices.Equal(strs(get(r, "command")), []string{"routes"}) ||
		get(r, "network_mode") != "service:agent" || !slices.Equal(strs(get(r, "profiles")), []string{"routes"}) ||
		!slices.Equal(strs(get(r, "cap_drop")), []string{"ALL"}) || !slices.Equal(strs(get(r, "cap_add")), []string{"NET_ADMIN"}) ||
		!slices.Contains(strs(get(r, "security_opt")), "no-new-privileges:true") {
		t.Fatalf("route helper: %v", r)
	}
	for _, k := range []string{"volumes", "secrets", "environment", "networks"} {
		if get(r, k) != nil {
			t.Errorf("the route helper has %s", k)
		}
	}
}

// With a subscription the proxy holds its token in the API key's place,
// and the agent a dummy of the same kind, so Claude Code stays a
// subscription client.
func TestComposeSubscription(t *testing.T) {
	pr := project()
	pr.Subscription = true
	b, err := pr.Compose()
	if err != nil {
		t.Fatal(err)
	}
	m := decoded(t, b)
	p, a := get(m, "services", "proxy"), get(m, "services", "agent")
	cmd := strs(get(p, "command"))
	if !slices.Contains(cmd, "-oauth-token-file=/run/secrets/oauth_token") || strings.Contains(strings.Join(cmd, " "), "api-key") ||
		get(m, "secrets", "oauth_token", "environment") != "REDACTPROXY_OAUTH_TOKEN" || get(m, "secrets", "api_key") != nil {
		t.Fatalf("proxy credentials: %q %v", cmd, m["secrets"])
	}
	token, _ := get(a, "environment", "CLAUDE_CODE_OAUTH_TOKEN").(string)
	if !strings.HasPrefix(token, "sk-ant-oat01-") || get(a, "environment", "ANTHROPIC_API_KEY") != nil || get(a, "secrets") != nil {
		t.Fatalf("agent credentials: %v", get(a, "environment"))
	}
	// Without one, no trace of it; and the agent's environment may set neither.
	b, _ = project().Compose()
	if strings.Contains(string(b), "OAUTH") || strings.Contains(string(b), "oauth") {
		t.Fatal("subscription settings without a subscription")
	}
	pr.AgentEnv = []string{"CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-other"}
	if _, err := pr.Compose(); err == nil {
		t.Fatal("the agent's environment overrides the dummy token")
	}
}

// "$" is literal everywhere: Compose would otherwise substitute variables
// into env values, paths and commands.
func TestComposeEscapesDollar(t *testing.T) {
	p := project()
	p.Workspace = "/Users/me/$HOME/app"
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(strings.ReplaceAll(s, "$$", ""), "$") {
		t.Fatalf("unescaped $ in %s", s)
	}
	if !strings.Contains(s, "/Users/me/$$HOME/app") || !strings.Contains(s, `"PRICE": "$$5"`) {
		t.Fatalf("not escaped: %s", s)
	}
}

// A repository: its git runs in the proxy, on the real workspace, and the
// agent's .git is an empty directory.
func TestComposeGit(t *testing.T) {
	pr := project()
	pr.Git, pr.GitUserName, pr.GitUserEmail = true, "Me Myself", "me@example.com"
	b, err := pr.Compose()
	if err != nil {
		t.Fatal(err)
	}
	m := decoded(t, b)
	p, a := get(m, "services", "proxy"), get(m, "services", "agent")
	cmd := strs(get(p, "command"))
	for _, want := range []string{"-git-listen=:8081", "-git-worktree=/workspace", "-git-user-name=Me Myself", "-git-user-email=me@example.com"} {
		if !slices.Contains(cmd, want) {
			t.Errorf("proxy command lacks %s: %q", want, cmd)
		}
	}
	if mountsOf(p)["/workspace"] != "bind:/Users/me/src/app:rw" {
		t.Fatalf("proxy mounts %v", mountsOf(p))
	}
	if !slices.Equal(strs(get(a, "tmpfs")), []string{"/workspace/.git:ro,size=4k,mode=0555"}) ||
		get(a, "environment", "REDACTPROXY_GIT_URL") != "http://192.0.2.1:8081" || get(a, "environment", "REDACTPROXY_GIT_WORKTREE") != "/workspace" {
		t.Fatalf("agent: %v", a)
	}
	if get(p, "environment", "REDACTPROXY_FIREWALL") != "-service=192.0.2.1 -port=8080 -port=8081 -dns-port=5353 -gateway-port=15001" {
		t.Fatalf("the git endpoint is not reachable at the reserved address: %v", get(p, "environment"))
	}
	// Without a repository, none of it.
	b, _ = project().Compose()
	m = decoded(t, b)
	if get(m, "services", "agent", "tmpfs") != nil || get(m, "services", "agent", "environment", "REDACTPROXY_GIT_URL") != nil ||
		mountsOf(get(m, "services", "proxy"))["/workspace"] != "" {
		t.Fatal("git settings without a repository")
	}
}

func TestComposeWithoutSSHKeys(t *testing.T) {
	p := project()
	p.SSHKeys = nil
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	m := decoded(t, b)
	if strings.Contains(string(b), "ssh") || get(m, "services", "agent", "environment", "SSH_AUTH_SOCK") != nil {
		t.Fatalf("ssh-agent wired without keys: %s", b)
	}
}

func TestComposeOptions(t *testing.T) {
	p := project()
	p.Upstream, p.UpstreamCA = "http://fake-anthropic:9999", "/Users/me/ca/internal.pem"
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	px := get(decoded(t, b), "services", "proxy")
	cmd := strs(get(px, "command"))
	if !slices.Contains(cmd, "-upstream=http://fake-anthropic:9999") || !slices.Contains(cmd, "-upstream-ca-file=/etc/redactproxy/upstream-ca.pem") ||
		mountsOf(px)["/etc/redactproxy/upstream-ca.pem"] != "bind:/Users/me/ca/internal.pem:ro" {
		t.Fatalf("upstream options: %q", cmd)
	}
}

func TestComposeRejects(t *testing.T) {
	for name, change := range map[string]func(*Project){
		"no container ID":      func(p *Project) { p.ContainerID = "" },
		"bad container ID":     func(p *Project) { p.ContainerID = "a b" },
		"no proxy image":       func(p *Project) { p.ProxyImage = "" },
		"relative workspace":   func(p *Project) { p.Workspace = "src/app" },
		"relative state dir":   func(p *Project) { p.StateDir = "state" },
		"no policy":            func(p *Project) { p.PolicyFile = "" },
		"overlay escapes":      func(p *Project) { p.Overlay = map[string]string{"../x": "/o/x"} },
		"overlay absolute":     func(p *Project) { p.Overlay = map[string]string{"/etc/passwd": "/o/x"} },
		"overlay source rel":   func(p *Project) { p.Overlay = map[string]string{".env": "o/.env"} },
		"env overrides proxy":  func(p *Project) { p.AgentEnv = []string{"ANTHROPIC_BASE_URL=http://evil"} },
		"env without =":        func(p *Project) { p.AgentEnv = []string{"JUST_A_NAME"} },
		"env bad name":         func(p *Project) { p.AgentEnv = []string{"A B=1"} },
		"relative ssh key":     func(p *Project) { p.SSHKeys = []string{"id_rsa"} },
		"relative upstream CA": func(p *Project) { p.UpstreamCA = "ca.pem" },
	} {
		p := project()
		change(&p)
		if _, err := p.Compose(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Credential files mounted into the agent are scrubbed copies, read-only
// (§9, D-78).
func TestComposeCredentialFiles(t *testing.T) {
	p := project()
	p.Files = map[string]string{"/home/node/.aws/credentials": "/Users/me/.redactproxy/rp-demo/mounts/1-credentials"}
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	if got := mountsOf(get(decoded(t, b), "services", "agent"))["/home/node/.aws/credentials"]; got != "bind:/Users/me/.redactproxy/rp-demo/mounts/1-credentials:ro" {
		t.Fatalf("credential mount %q", got)
	}
	for _, bad := range []map[string]string{
		{"home/node/.aws/credentials": "/x"},
		{"/home/../etc/passwd": "/x"},
		{"/home/node/.netrc": "relative"},
		{"/run/redactproxy-ssh/agent.sock": "/x"},
		{"/workspace/.env": "/x"},
	} {
		p.Files = bad
		if _, err := p.Compose(); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
