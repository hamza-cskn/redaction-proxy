package launch

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// auditServiceKeys are the Compose keys a generated service may carry.
// Anything else (privileged, ports, pid, devices, user, extra_hosts, dns,
// volumes_from, ...) is a new way in or out and must be looked at.
var auditServiceKeys = []string{"image", "command", "profiles", "networks", "network_mode", "sysctls", "depends_on", "cap_drop",
	"cap_add", "security_opt", "environment", "volumes", "tmpfs", "secrets", "healthcheck", "labels", "working_dir", "init"}

func auditKeys(v any) []string {
	m, _ := v.(map[string]any)
	return slices.Sorted(maps.Keys(m))
}

func auditStrs(v any) []string {
	if v == nil {
		return nil
	}
	return strs(v)
}

// The security-relevant shape of the Compose file, for every combination
// of options the launcher uses. These hold whatever the options are.
func TestBehaviorAuditComposeInvariants(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(p *Project)
	}{
		{"an API key, SSH keys", func(p *Project) {}},
		{"a repository", func(p *Project) { p.Git, p.GitUserName, p.GitUserEmail = true, "Ada", "ada@example.com" }},
		{"a subscription", func(p *Project) { p.Subscription = true }},
		{"no SSH keys, no overlay, no environment", func(p *Project) { p.SSHKeys, p.Overlay, p.AgentEnv = nil, nil, nil }},
		{"a private CA and credential files", func(p *Project) {
			p.UpstreamCA = "/Users/me/ca.pem"
			p.Files = map[string]string{"/home/node/.aws/credentials": "/Users/me/.redactproxy/rp-demo/mounts/0-credentials"}
		}},
		{"everything", func(p *Project) {
			p.Git, p.Subscription, p.UpstreamCA, p.Upstream = true, true, "/Users/me/ca.pem", "https://llm.example.com"
			p.Files = map[string]string{"/home/node/.netrc": "/Users/me/.redactproxy/rp-demo/mounts/0-.netrc"}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := project()
			c.change(&p)
			b, err := p.Compose()
			if err != nil {
				t.Fatal(err)
			}
			m := decoded(t, b)
			for _, k := range auditKeys(m) {
				if !slices.Contains([]string{"name", "services", "networks", "secrets", "volumes"}, k) {
					t.Errorf("top-level key %q", k)
				}
			}
			if got := auditKeys(m["services"]); !slices.Equal(got, []string{"agent", "proxy", "routes"}) {
				t.Fatalf("services %v", got)
			}
			for name, svc := range m["services"].(map[string]any) {
				for _, k := range auditKeys(svc) {
					if !slices.Contains(auditServiceKeys, k) {
						t.Errorf("%s has the key %q", name, k)
					}
				}
				if !slices.Equal(auditStrs(get(svc, "cap_drop")), []string{"ALL"}) || !slices.Equal(auditStrs(get(svc, "security_opt")), []string{"no-new-privileges:true"}) {
					t.Errorf("%s: cap_drop %v, security_opt %v", name, get(svc, "cap_drop"), get(svc, "security_opt"))
				}
			}
			// The agent's network: internal, and the only one declared.
			if got := auditKeys(m["networks"]); !slices.Equal(got, []string{"sandbox"}) || get(m, "networks", "sandbox", "internal") != true ||
				get(m, "networks", "sandbox", "driver") != "macvlan" || len(auditKeys(get(m, "networks", "sandbox"))) != 2 {
				t.Errorf("networks %v", m["networks"])
			}

			agent := get(m, "services", "agent")
			if !slices.Equal(auditStrs(get(agent, "networks")), []string{"sandbox"}) {
				t.Errorf("agent networks %v", get(agent, "networks"))
			}
			for _, k := range []string{"cap_add", "secrets", "sysctls", "network_mode", "profiles", "healthcheck"} {
				if get(agent, k) != nil {
					t.Errorf("the agent has %s: %v", k, get(agent, k))
				}
			}
			if get(agent, "depends_on", "proxy", "condition") != "service_healthy" {
				t.Error("the agent may start before the proxy's firewall is in force")
			}
			env := get(agent, "environment").(map[string]any)
			for k, v := range env {
				if k == StoreKeyEnv || k == APIKeyEnv || k == OAuthEnv || k == "REDACTPROXY_UID" || k == "REDACTPROXY_FIREWALL" {
					t.Errorf("the agent's environment has %s", k)
				}
				if s := v.(string); strings.Contains(s, "/run/secrets") {
					t.Errorf("the agent's %s points at a secret: %q", k, s)
				}
			}
			credName, dummy := "ANTHROPIC_API_KEY", dummyAPIKey
			if p.Subscription {
				credName, dummy = "CLAUDE_CODE_OAUTH_TOKEN", dummyOAuthToken
			}
			if env[credName] != dummy || env["ANTHROPIC_BASE_URL"] != "http://192.0.2.1:8080" {
				t.Errorf("the agent's credential %v, endpoint %v", env[credName], env["ANTHROPIC_BASE_URL"])
			}
			hidden := append([]string{p.StateDir, p.PolicyFile, p.UpstreamCA, "/var/run/docker.sock", "/"}, p.SSHKeys...)
			for target, mnt := range mountsOf(agent) {
				parts := strings.Split(mnt, ":") // type:source:mode
				if slices.Contains(hidden, parts[1]) {
					t.Errorf("the agent gets %s at %s", parts[1], target)
				}
				if target != workspaceDir && parts[2] != "ro" {
					t.Errorf("the agent can write %s (%s)", target, mnt)
				}
				if parts[0] == "volume" && parts[1] != "ssh-agent" {
					t.Errorf("the agent has the volume %s", parts[1])
				}
				if parts[0] == "bind" && target != workspaceDir && target != "/etc/resolv.conf" && !strings.HasPrefix(parts[1], p.StateDir+"/") {
					t.Errorf("%s is not a scrubbed copy from the state directory: %s", target, parts[1])
				}
			}
			if mountsOf(agent)["/etc/resolv.conf"] != "bind:"+p.StateDir+"/resolv.conf:ro" {
				t.Errorf("the agent's resolver: %v", mountsOf(agent)["/etc/resolv.conf"])
			}
			tmpfs := auditStrs(get(agent, "tmpfs"))
			if p.Git != slices.Equal(tmpfs, []string{"/workspace/.git:ro,size=4k,mode=0555"}) || (!p.Git && tmpfs != nil) {
				t.Errorf("git=%v, the agent's tmpfs %v", p.Git, tmpfs)
			}

			proxy := get(m, "services", "proxy")
			if !slices.Equal(auditStrs(get(proxy, "cap_add")), []string{"NET_ADMIN", "SETUID", "SETGID"}) ||
				!slices.Equal(auditStrs(get(proxy, "networks")), []string{"sandbox", "default"}) ||
				get(proxy, "sysctls", "net.ipv4.ip_forward") != "0" || get(proxy, "network_mode") != nil {
				t.Errorf("proxy: %v", proxy)
			}
			penv := get(proxy, "environment").(map[string]any)
			if got := auditKeys(penv); !slices.Equal(got, []string{"REDACTPROXY_FIREWALL", "REDACTPROXY_GID", "REDACTPROXY_UID"}) {
				t.Errorf("the proxy's environment %v", got)
			}
			// The firewall covers each endpoint the agent is told about.
			fw := penv["REDACTPROXY_FIREWALL"].(string)
			wantFW := "-service=192.0.2.1 -port=8080 -dns-port=5353 -gateway-port=15001"
			if p.Git {
				wantFW = "-service=192.0.2.1 -port=8080 -port=8081 -dns-port=5353 -gateway-port=15001"
			}
			if fw != wantFW {
				t.Errorf("firewall flags %q", fw)
			}
			cmd := auditStrs(get(proxy, "command"))
			for _, a := range cmd {
				k, v, _ := strings.Cut(a, "=")
				if (k == "-store-key-file" || k == "-api-key-file" || k == "-oauth-token-file" || k == "-ssh-key-file") && !strings.HasPrefix(v, "/run/secrets/") {
					t.Errorf("%s is not a secret", a)
				}
			}
			if !slices.Contains(cmd, "-gateway-listen=:15001") || !slices.Contains(cmd, "-dns-listen=:5353") || !slices.Contains(cmd, "-policy-file="+policyMount) {
				t.Errorf("the proxy runs without the gateway, the sinkhole or the policy: %q", cmd)
			}
			if slices.ContainsFunc(cmd, func(a string) bool { return strings.HasPrefix(a, "-debug") }) {
				t.Errorf("a debug flag: %q", cmd)
			}
			pm := mountsOf(proxy)
			if pm[policyMount] != "bind:"+p.PolicyFile+":ro" || pm[stateMount] != "bind:"+p.StateDir+":rw" {
				t.Errorf("proxy mounts %v", pm)
			}
			if _, has := pm[workspaceDir]; has != p.Git {
				t.Errorf("git=%v, the proxy has the workspace=%v", p.Git, has)
			}
			if p.UpstreamCA != "" && pm[upCAMount] != "bind:"+p.UpstreamCA+":ro" {
				t.Errorf("upstream CA mount %v", pm[upCAMount])
			}
			// The keys are secrets from the launcher's environment.
			credSecret, credEnv := "api_key", APIKeyEnv
			if p.Subscription {
				credSecret, credEnv = "oauth_token", OAuthEnv
			}
			secrets := m["secrets"].(map[string]any)
			if len(secrets) != 2+len(p.SSHKeys) {
				t.Errorf("secrets %v", auditKeys(secrets))
			}
			for name, want := range map[string]string{"store_key": StoreKeyEnv, credSecret: credEnv} {
				if get(secrets, name, "environment") != want || get(secrets, name, "file") != nil {
					t.Errorf("secret %s: %v", name, secrets[name])
				}
			}

			routes := get(m, "services", "routes")
			if got := auditKeys(routes); !slices.Equal(got, []string{"cap_add", "cap_drop", "command", "image", "labels", "network_mode", "profiles", "security_opt"}) {
				t.Errorf("the route helper has %v", got)
			}
			if !slices.Equal(auditStrs(get(routes, "cap_add")), []string{"NET_ADMIN"}) || get(routes, "network_mode") != "service:agent" ||
				!slices.Equal(auditStrs(get(routes, "profiles")), []string{"routes"}) || get(routes, "image") != p.ProxyImage {
				t.Errorf("route helper: %v", routes)
			}
		})
	}
}

// Inputs that would turn the file against its purpose. Each is refused, or
// the file keeps its shape.
func TestBehaviorAuditComposeHostileInputs(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(p *Project)
		// ok reports whether the outcome is safe: err is Compose's error, m
		// the decoded file when there was none.
		ok  func(err error, m map[string]any) bool
		gap testkit.Gap
	}{
		// An SSH key becomes a secret named after its file. A key file
		// named like the proxy's own secrets must not take their place.
		{"an SSH key file named store_key", func(p *Project) { p.SSHKeys = []string{"/Users/me/keys/store_key"} },
			func(err error, m map[string]any) bool {
				return err != nil || get(m, "secrets", "store_key", "environment") == StoreKeyEnv
			}, testkit.Wrong},
		// Here the proxy would be given the SSH private key as its API key.
		// Nothing leaves: a key file has several lines, which no HTTP
		// header carries; the proxy just can't work.
		{"an SSH key file named api_key", func(p *Project) { p.SSHKeys = []string{"/Users/me/keys/api_key"} },
			func(err error, m map[string]any) bool {
				return err != nil || (get(m, "secrets", "api_key", "environment") == APIKeyEnv && get(m, "secrets", "api_key", "file") == nil)
			}, testkit.Wrong},
		{"an SSH key file named oauth_token, with a subscription", func(p *Project) { p.Subscription, p.SSHKeys = true, []string{"/k/oauth_token"} },
			func(err error, m map[string]any) bool {
				return err != nil || (get(m, "secrets", "oauth_token", "environment") == OAuthEnv && get(m, "secrets", "oauth_token", "file") == nil)
			}, testkit.Wrong},
		{"three SSH keys with one name", func(p *Project) { p.SSHKeys = []string{"/a/id", "/b/id", "/c/id"} },
			func(err error, m map[string]any) bool {
				return err == nil && get(m, "secrets", "id", "file") == "/a/id" && get(m, "secrets", "id-2", "file") == "/b/id" && get(m, "secrets", "id-3", "file") == "/c/id"
			}, testkit.Works},
		{"an overlay entry for the workspace itself", func(p *Project) { p.Overlay = map[string]string{".": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Wrong},
		{"an overlay entry with a dot-dot inside", func(p *Project) { p.Overlay = map[string]string{"a/../../etc/passwd": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"an overlay entry ending in a slash", func(p *Project) { p.Overlay = map[string]string{"dir/": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"a credential file over the resolver's configuration", func(p *Project) { p.Files = map[string]string{"/etc/resolv.conf": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Wrong},
		{"a credential file at the root", func(p *Project) { p.Files = map[string]string{"/": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Wrong},
		{"a credential file in the workspace", func(p *Project) { p.Files = map[string]string{"/workspace/.env": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"a credential file over the ssh-agent socket", func(p *Project) { p.Files = map[string]string{sshSocket: "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"a credential file with a relative target", func(p *Project) { p.Files = map[string]string{"home/.netrc": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"a credential file reaching the workspace through dot-dot", func(p *Project) { p.Files = map[string]string{"/tmp/../workspace/x": "/o/x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"the environment sets the dummy key", func(p *Project) { p.AgentEnv = []string{"ANTHROPIC_API_KEY=sk-ant-other"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"the environment sets the subscription token", func(p *Project) { p.AgentEnv = []string{"CLAUDE_CODE_OAUTH_TOKEN=x"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"the environment sets the ssh-agent socket", func(p *Project) { p.AgentEnv = []string{"SSH_AUTH_SOCK=/tmp/evil.sock"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"the environment turns telemetry back on", func(p *Project) { p.AgentEnv = []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=0"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"the environment sets the git endpoint", func(p *Project) { p.AgentEnv = []string{"REDACTPROXY_GIT_URL=http://evil.example"} },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"an environment value full of Compose syntax", func(p *Project) { p.AgentEnv = []string{"X=${REDACTPROXY_STORE_KEY} $REDACTPROXY_API_KEY $$"} },
			func(err error, m map[string]any) bool {
				return err == nil && get(m, "services", "agent", "environment", "X") == "${REDACTPROXY_STORE_KEY} $REDACTPROXY_API_KEY $$"
			}, testkit.Works},
		{"a git user name full of Compose syntax", func(p *Project) { p.Git, p.GitUserName = true, "${REDACTPROXY_STORE_KEY}" },
			func(err error, m map[string]any) bool {
				return err == nil && slices.Contains(auditStrs(get(m, "services", "proxy", "command")), "-git-user-name=${REDACTPROXY_STORE_KEY}")
			}, testkit.Works},
		{"a project name with a path in it", func(p *Project) { p.Name = "../x" },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"a container ID with a dollar", func(p *Project) { p.ContainerID = "rp-$HOME" },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"a negative user ID", func(p *Project) { p.UID = -1 },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
		{"no agent image", func(p *Project) { p.AgentImage = "" },
			func(err error, m map[string]any) bool { return err != nil }, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := project()
			c.change(&p)
			b, err := p.Compose()
			var m map[string]any
			if err == nil {
				// Before Compose's interpolation no single "$" is left.
				if strings.Contains(strings.ReplaceAll(string(b), "$$", ""), "$") {
					t.Fatal("an unescaped $ reaches Compose")
				}
				m = decoded(t, b)
			}
			testkit.Check(t, c.gap, c.ok(err, m), "err %v, secrets %v", err, get(m, "secrets"))
		})
	}
}
