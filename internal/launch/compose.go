// Package launch starts a sandbox (design §3): a proxy container and an
// agent container whose only network leads to the proxy (docs/network.md).
// Compose is given a generated file; the keys reach the proxy through the
// launcher's environment, never through a file on the host.
package launch

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/gitexec"
)

// Project describes one sandbox.
type Project struct {
	Name        string // the Compose project
	ContainerID string // launcher-assigned (D-57, D-76)
	ProxyImage  string
	AgentImage  string            // with the proxy CA installed (§12)
	StateDir    string            // host directory for the store and the CA
	UID, GID    int               // the state directory's owner: the proxy runs as this user
	PolicyFile  string            // host path of the gateway policy (JSON)
	Workspace   string            // host path, mounted at /workspace
	Overlay     map[string]string // workspace-relative path → scrubbed copy on the host (§9)
	Files       map[string]string // agent path → scrubbed copy of a credential file (§9, D-78)
	AgentEnv    []string          // the agent's scrubbed environment, NAME=value
	SSHKeys     []string          // host paths of keys for the ssh-agent socket (§3.3)
	Upstream    string            // Anthropic API base URL; default https://api.anthropic.com
	UpstreamCA  string            // optional host path: private CAs of allowlisted hosts
	// Subscription: the proxy holds a Claude subscription's token, not an
	// API key.
	Subscription bool
	// Git: the workspace is a repository. The agent gets no .git; its git
	// commands run in the proxy (gitexec), as GitUser.
	Git                       bool
	GitUserName, GitUserEmail string
}

// Fixed in-container layout.
const (
	// ServiceAddr is where the agent finds the proxy's own endpoints. Every
	// packet of the agent's reaches the proxy, so the address only has to
	// be one no real host has: it is from a range reserved for
	// documentation (192.0.2.0/24, RFC 5737).
	ServiceAddr = "192.0.2.1"
	// ResolvConf is the agent's /etc/resolv.conf: the sinkhole.
	ResolvConf   = "nameserver " + ServiceAddr + "\n"
	resolvFile   = "resolv.conf" // in the state directory
	llmPort      = 8080
	gitPort      = 8081
	dnsPort      = 5353
	gatewayPort  = 15001
	readyFile    = "/run/redactproxy/ready"
	sshDir       = "/run/redactproxy-ssh"
	sshSocket    = sshDir + "/agent.sock"
	stateMount   = "/var/lib/redactproxy"
	policyMount  = "/etc/redactproxy/policy.json"
	upCAMount    = "/etc/redactproxy/upstream-ca.pem"
	workspaceDir = "/workspace"
	// The variables the launcher passes the keys in.
	StoreKeyEnv = "REDACTPROXY_STORE_KEY"
	APIKeyEnv   = "REDACTPROXY_API_KEY"
	OAuthEnv    = "REDACTPROXY_OAUTH_TOKEN"
	// The agent's API key: a dummy, the proxy adds the real one (D-19).
	dummyAPIKey = "sk-ant-redactproxy-dummy"
	// The agent's token with a subscription: a dummy of the same kind, so
	// Claude Code behaves as a subscription client.
	dummyOAuthToken = "sk-ant-oat01-redactproxy-dummy"
)

type compose struct {
	Name     string              `json:"name"`
	Services map[string]service  `json:"services"`
	Networks map[string]network  `json:"networks"`
	Secrets  map[string]secret   `json:"secrets,omitempty"`
	Volumes  map[string]struct{} `json:"volumes,omitempty"`
}

type network struct {
	Driver   string `json:"driver"`
	Internal bool   `json:"internal"`
}

type service struct {
	Image       string                       `json:"image"`
	Command     []string                     `json:"command,omitempty"`
	Profiles    []string                     `json:"profiles,omitempty"`
	Networks    []string                     `json:"networks,omitempty"`
	NetworkMode string                       `json:"network_mode,omitempty"`
	Sysctls     map[string]string            `json:"sysctls,omitempty"`
	DependsOn   map[string]map[string]string `json:"depends_on,omitempty"`
	CapDrop     []string                     `json:"cap_drop"`
	CapAdd      []string                     `json:"cap_add,omitempty"`
	SecurityOpt []string                     `json:"security_opt"`
	Environment map[string]string            `json:"environment,omitempty"`
	Volumes     []mount                      `json:"volumes,omitempty"`
	Tmpfs       []string                     `json:"tmpfs,omitempty"`
	Secrets     []secretRef                  `json:"secrets,omitempty"`
	Healthcheck *healthcheck                 `json:"healthcheck,omitempty"`
	Labels      map[string]string            `json:"labels"`
	WorkingDir  string                       `json:"working_dir,omitempty"`
	Init        bool                         `json:"init,omitempty"`
}

type mount struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

type secret struct {
	Environment string `json:"environment,omitempty"`
	File        string `json:"file,omitempty"`
}

type secretRef struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type healthcheck struct {
	Test     []string `json:"test"`
	Interval string   `json:"interval"`
	Timeout  string   `json:"timeout"`
	Retries  int      `json:"retries"`
}

var (
	idRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Compose returns the Compose file (JSON) for the project.
func (p Project) Compose() ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	label := map[string]string{"redactproxy.container-id": p.ContainerID}
	upstream := p.Upstream
	if upstream == "" {
		upstream = "https://api.anthropic.com"
	}
	// The real credential is the proxy's, a secret from the launcher's
	// environment; the agent has a dummy the proxy replaces (D-19).
	cred := struct{ flag, secret, env, agentEnv, dummy string }{"api-key-file", "api_key", APIKeyEnv, "ANTHROPIC_API_KEY", dummyAPIKey}
	if p.Subscription {
		cred.flag, cred.secret, cred.env, cred.agentEnv, cred.dummy = "oauth-token-file", "oauth_token", OAuthEnv, "CLAUDE_CODE_OAUTH_TOKEN", dummyOAuthToken
	}
	// The proxy's endpoints the agent reaches at ServiceAddr.
	ports := []int{llmPort}
	if p.Git {
		ports = append(ports, gitPort)
	}
	firewall := "-service=" + ServiceAddr
	for _, port := range ports {
		firewall += fmt.Sprintf(" -port=%d", port)
	}
	firewall += fmt.Sprintf(" -dns-port=%d -gateway-port=%d", dnsPort, gatewayPort)
	proxy := service{
		Image: p.ProxyImage,
		// On every address: the firewall rules say who reaches a listener.
		Command: []string{
			fmt.Sprintf("-listen=:%d", llmPort), fmt.Sprintf("-dns-listen=:%d", dnsPort), fmt.Sprintf("-gateway-listen=:%d", gatewayPort),
			"-ready-file=" + readyFile,
			"-policy-file=" + policyMount, "-store=" + stateMount + "/store.bin", "-ca-file=" + stateMount + "/ca.bin",
			"-store-key-file=/run/secrets/store_key", "-" + cred.flag + "=/run/secrets/" + cred.secret,
			"-container-id=" + p.ContainerID, "-upstream=" + upstream,
		},
		Networks: []string{"sandbox", "default"},
		// The proxy is no router: nothing of the agent's passes through it
		// unseen, even if the rules are gone.
		Sysctls: map[string]string{"net.ipv4.ip_forward": "0"},
		CapDrop: []string{"ALL"},
		// For the image's entrypoint only. NET_ADMIN: it installs the
		// firewall rules (REDACTPROXY_FIREWALL holds their flags). SETUID
		// and SETGID: it then leaves root for the launcher's user, who owns
		// the state directory, and keeps no capability.
		CapAdd: []string{"NET_ADMIN", "SETUID", "SETGID"},
		Environment: map[string]string{"REDACTPROXY_UID": strconv.Itoa(p.UID), "REDACTPROXY_GID": strconv.Itoa(p.GID),
			"REDACTPROXY_FIREWALL": firewall},
		SecurityOpt: []string{"no-new-privileges:true"},
		Volumes: []mount{
			{Type: "bind", Source: p.StateDir, Target: stateMount},
			{Type: "bind", Source: p.PolicyFile, Target: policyMount, ReadOnly: true},
		},
		// Readable by all: the health check runs as root without DAC_OVERRIDE.
		Tmpfs:   []string{fmt.Sprintf("%s:uid=%d,gid=%d,mode=0755", path.Dir(readyFile), p.UID, p.GID)},
		Secrets: []secretRef{{"store_key", "store_key"}, {cred.secret, cred.secret}},
		Healthcheck: &healthcheck{
			Test:     []string{"CMD", "/usr/local/bin/redactproxy", "health", readyFile},
			Interval: "1s", Timeout: "5s", Retries: 60,
		},
		Labels: label,
	}
	secrets := map[string]secret{"store_key": {Environment: StoreKeyEnv}, cred.secret: {Environment: cred.env}}
	if p.UpstreamCA != "" {
		proxy.Command = append(proxy.Command, "-upstream-ca-file="+upCAMount)
		proxy.Volumes = append(proxy.Volumes, mount{Type: "bind", Source: p.UpstreamCA, Target: upCAMount, ReadOnly: true})
	}

	env := map[string]string{
		"ANTHROPIC_BASE_URL": fmt.Sprintf("http://%s:%d", ServiceAddr, llmPort),
		cred.agentEnv:        cred.dummy,
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
	}
	agent := service{
		Image:       p.AgentImage,
		Command:     []string{"sleep", "infinity"},
		Networks:    []string{"sandbox"},
		DependsOn:   map[string]map[string]string{"proxy": {"condition": "service_healthy"}},
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges:true"},
		Volumes: []mount{
			{Type: "bind", Source: p.Workspace, Target: workspaceDir},
			{Type: "bind", Source: filepath.Join(p.StateDir, resolvFile), Target: "/etc/resolv.conf", ReadOnly: true},
		},
		Labels:     label,
		WorkingDir: workspaceDir,
		Init:       true,
	}
	if p.Git {
		proxy.Command = append(proxy.Command, fmt.Sprintf("-git-listen=:%d", gitPort), "-git-worktree="+workspaceDir,
			"-git-user-name="+p.GitUserName, "-git-user-email="+p.GitUserEmail)
		proxy.Volumes = append(proxy.Volumes, mount{Type: "bind", Source: p.Workspace, Target: workspaceDir})
		// An empty directory hides the repository from the agent.
		agent.Tmpfs = []string{workspaceDir + "/.git:ro,size=4k,mode=0555"}
		env[gitexec.URLEnv], env[gitexec.WorkTreeEnv] = fmt.Sprintf("http://%s:%d", ServiceAddr, gitPort), workspaceDir
	}
	rels := make([]string, 0, len(p.Overlay))
	for rel := range p.Overlay {
		rels = append(rels, rel)
	}
	slices.Sort(rels)
	for _, rel := range rels {
		agent.Volumes = append(agent.Volumes, mount{Type: "bind", Source: p.Overlay[rel], Target: workspaceDir + "/" + rel, ReadOnly: true})
	}
	targets := make([]string, 0, len(p.Files))
	for t := range p.Files {
		targets = append(targets, t)
	}
	slices.Sort(targets)
	for _, t := range targets {
		agent.Volumes = append(agent.Volumes, mount{Type: "bind", Source: p.Files[t], Target: t, ReadOnly: true})
	}
	var volumes map[string]struct{}
	if len(p.SSHKeys) > 0 {
		volumes = map[string]struct{}{"ssh-agent": {}}
		proxy.Command = append(proxy.Command, "-ssh-agent-socket="+sshSocket)
		proxy.Volumes = append(proxy.Volumes, mount{Type: "volume", Source: "ssh-agent", Target: sshDir})
		agent.Volumes = append(agent.Volumes, mount{Type: "volume", Source: "ssh-agent", Target: sshDir, ReadOnly: true})
		env["SSH_AUTH_SOCK"] = sshSocket
		used := map[string]bool{}
		for _, k := range p.SSHKeys {
			name := filepath.Base(k)
			for i := 2; used[name]; i++ {
				name = fmt.Sprintf("%s-%d", filepath.Base(k), i)
			}
			used[name] = true
			secrets[name] = secret{File: k}
			proxy.Secrets = append(proxy.Secrets, secretRef{name, name})
			proxy.Command = append(proxy.Command, "-ssh-key-file=/run/secrets/"+name)
		}
	}
	for _, kv := range p.AgentEnv {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	agent.Environment = env

	// The route helper: once, in the agent's network namespace, it sends
	// everything to the proxy. It has NET_ADMIN there; the agent never does,
	// so the routes stay. "up" leaves it out (the profile): the launcher
	// runs it and sees it finish.
	routes := service{
		Image:       p.ProxyImage,
		Command:     []string{"routes"},
		Profiles:    []string{"routes"},
		NetworkMode: "service:agent",
		CapDrop:     []string{"ALL"},
		CapAdd:      []string{"NET_ADMIN"},
		SecurityOpt: []string{"no-new-privileges:true"},
		Labels:      label,
	}

	b, err := json.MarshalIndent(compose{
		Name:     p.Name,
		Services: map[string]service{"proxy": proxy, "agent": agent, "routes": routes},
		// The agent's network has no gateway and no way to the host. A
		// macvlan network, not a bridge: on a bridge the host drops packets
		// for addresses outside the network before they reach the proxy.
		Networks: map[string]network{"sandbox": {Driver: "macvlan", Internal: true}},
		Secrets:  secrets,
		Volumes:  volumes,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	// Every "$" is literal: Compose substitutes variables into every string
	// of the file, and "$" has no meaning in JSON syntax.
	return []byte(strings.ReplaceAll(string(b), "$", "$$")), nil
}

func (p Project) check() error {
	if !idRE.MatchString(p.ContainerID) || !idRE.MatchString(p.Name) {
		return errors.New("launch: invalid container ID or project name")
	}
	if p.ProxyImage == "" || p.AgentImage == "" {
		return errors.New("launch: both images are required")
	}
	if p.UID < 0 || p.GID < 0 {
		return errors.New("launch: invalid user or group ID")
	}
	for name, v := range map[string]string{"state dir": p.StateDir, "policy file": p.PolicyFile, "workspace": p.Workspace} {
		if !filepath.IsAbs(v) {
			return fmt.Errorf("launch: the %s must be an absolute path", name)
		}
	}
	if p.UpstreamCA != "" && !filepath.IsAbs(p.UpstreamCA) {
		return errors.New("launch: the upstream CA must be an absolute path")
	}
	for rel, src := range p.Overlay {
		if !filepath.IsAbs(src) || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("launch: overlay entry %q", rel)
		}
	}
	for target, src := range p.Files {
		inside := func(dir string) bool { return target == dir || strings.HasPrefix(target, dir+"/") }
		if !path.IsAbs(target) || path.Clean(target) != target || !filepath.IsAbs(src) || inside(workspaceDir) || inside(sshDir) {
			return fmt.Errorf("launch: credential file %q", target)
		}
	}
	for _, k := range p.SSHKeys {
		if !filepath.IsAbs(k) {
			return fmt.Errorf("launch: SSH key %q must be an absolute path", k)
		}
	}
	reserved := []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "SSH_AUTH_SOCK", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
		gitexec.URLEnv, gitexec.WorkTreeEnv}
	for _, kv := range p.AgentEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !envNameRE.MatchString(k) {
			return fmt.Errorf("launch: invalid environment entry for %q", k)
		}
		if slices.Contains(reserved, k) {
			return fmt.Errorf("launch: the agent's environment may not set %s", k)
		}
	}
	return nil
}
