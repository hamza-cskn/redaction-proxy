package launch

import (
	"encoding/json"
	"strings"
	"testing"
)

func project() Project {
	return Project{Name: "rp-ws-abc123", ContainerID: "rp-0123456789ab", ProxyImage: "proxy:t", SandboxImage: "sandbox:t",
		StateDir: "/home/u/.redactproxy/rp-ws", UID: 1000, GID: 1000, PolicyFile: "/home/u/policy.json",
		Workspace: "/home/u/ws", HostPort: 7100, OpenCode: `{}`, SandboxPassword: strings.Repeat("p", 48),
		Files: map[string]string{"/home/sandbox/.kube/config": "/home/u/.redactproxy/rp-ws/mounts/0-config"}}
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
// host's workspace, no socket, no capability, and one network that leads
// only to the proxy.
func TestSandboxHasNoEdgeAroundTheProxy(t *testing.T) {
	p := project()
	m := composeOf(t, p)
	sb := svc(m, "sandbox")
	for _, v := range sb["volumes"].([]any) {
		mt := v.(map[string]any)
		src, target, typ := mt["source"].(string), mt["target"].(string), mt["type"].(string)
		switch {
		case typ == "volume":
		case typ == "bind" && target == "/etc/resolv.conf" && mt["read_only"] == true:
		case typ == "bind" && strings.HasPrefix(src, p.StateDir+"/mounts/") && mt["read_only"] == true:
		default:
			t.Errorf("sandbox mount %v", mt)
		}
		if strings.HasPrefix(src, p.Workspace) {
			t.Errorf("the sandbox mounts the workspace: %v", mt)
		}
		if strings.Contains(src, "docker.sock") || strings.Contains(src, "ssh") {
			t.Errorf("the sandbox mounts a socket: %v", mt)
		}
	}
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
// values in the file.
func TestKeysAreSecrets(t *testing.T) {
	b, _ := project().Compose()
	for _, name := range []string{"store_key", "console_token"} {
		if !strings.Contains(string(b), `"`+name+`"`) {
			t.Errorf("secret %s missing", name)
		}
	}
	m := composeOf(t, project())
	sec := m["secrets"].(map[string]any)
	for name, v := range sec {
		if v.(map[string]any)["environment"] == nil {
			t.Errorf("secret %s doesn't come from the environment", name)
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
	} {
		p := project()
		f(&p)
		if _, err := p.Compose(); err == nil {
			t.Errorf("%s: accepted", name)
		}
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
