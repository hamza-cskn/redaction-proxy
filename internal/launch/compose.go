// Package launch starts a sandbox around OpenCode: a proxy
// container that alone holds real values and network reach, and a sandbox
// container running OpenCode's server on a projection of the workspace,
// whose only network leads to the proxy (docs/network.md). Compose is given
// a generated file; keys reach the proxy through the launcher's environment
// as Compose secrets, never through a file on the host. SSH private keys
// are the exception: they are file secrets, read from where they lie.
package launch

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/acplink"
	"redactproxy/internal/database"
	"redactproxy/internal/gitexec"
)

// Project describes one sandbox.
type Project struct {
	Name         string // the Compose project
	ContainerID  string // launcher-assigned
	ProxyImage   string
	SandboxImage string            // the agent's image, with the proxy CA installed
	Agent        string            // a name of agents; "": opencode
	StateDir     string            // host directory for the store and the CA
	UID, GID     int               // the launcher's user: the proxy and the sandbox run as it
	PolicyFile   string            // host path of the gateway policy (JSON)
	Workspace    string            // host path; only the proxy mounts it
	Files        map[string]string // sandbox path → scrubbed copy of a credential file
	AgentNote    string            // the file that tells the agent what it sees (agentNote); "" for none
	// Dirs: sandbox path → host directory the sandbox gets beside the
	// workspace, each a projection of its own. Only the proxy mounts them.
	Dirs         map[string]string
	SandboxEnv   []string // the sandbox's scrubbed environment, NAME=value
	ClaudeToken  string   // the marker of the Claude subscription token, if any
	AnthropicKey string   // the marker of the Anthropic API key, if any
	HostPort     int      // published on the host's loopback: console, and UI face or ACP face
	Virtual      bool     // Docker runs in a virtual machine of its own (dockerIsVirtual)
	OpenCode     string   // OpenCode's configuration (JSON), see OpenCodeConfig
	// SandboxPassword guards the sandbox's server: OpenCode's, or the
	// bridge to the agent. The sandbox's own tools can read it; no
	// invariant rests on it.
	SandboxPassword string
	// VendorUpstreams: vendor ID → base URL in place of the built-in one
	// (tests).
	VendorUpstreams map[string]string
	UpstreamCA      string // optional host path: private CAs of allowlisted hosts
	// Network is the proxy of the host's network and its CAs.
	Network hostNetwork
	// SSHKeys are host paths of private keys for the ssh-agent socket:
	// the proxy signs with them, the sandbox sees the socket only.
	SSHKeys []string
	// DeclaredFile is the host path of a declared-secrets file (optional):
	// the proxy reads it as a file secret, the sandbox never sees it.
	DeclaredFile string
	// DeclaredDomains: comma-separated domains whose names are secrets.
	DeclaredDomains string
	// ProjectNames: comma-separated names that the project has for itself.
	ProjectNames string
	// Let are the settings files of the workspace that git ignores and the
	// user let the sandbox have (fsproj.Config.Let).
	Let []string
	// KubeAPIHosts are the servers of the kubeconfigs the user mounts,
	// read on the real side: the proxy streams their watches event by
	// event. The sandbox can't add one.
	KubeAPIHosts []string
	// Git: the workspace is a repository. The sandbox's .git is empty; its git
	// commands run in the proxy on the real one (internal/gitexec), and
	// commit as GitUserName.
	Git                       bool
	GitUserName, GitUserEmail string
	// GitKnownHosts is the host path of the user's known_hosts file
	// (optional): the proxy's git checks an SSH remote's key against it.
	GitKnownHosts string
	// SandboxMemory is the sandbox's memory limit, as Compose writes it
	// (16g, 12000m); "": defaultSandboxMemory.
	SandboxMemory string
}

// Fixed in-container layout.
const (
	// ServiceAddr is where the sandbox finds the proxy's own endpoints.
	// Every packet of the sandbox's reaches the proxy, so the address only
	// has to be one no real host has: it is from a range reserved for
	// documentation (192.0.2.0/24, RFC 5737).
	ServiceAddr = "192.0.2.1"
	// ResolvConf is the sandbox's /etc/resolv.conf: the sinkhole.
	ResolvConf   = "nameserver " + ServiceAddr + "\n"
	resolvFile   = "resolv.conf"  // in the state directory
	composeFile  = "compose.json" // there too
	caStore      = "ca.bin"       // the proxy's CA, with its key
	storeFile    = "store.bin"    // the store
	llmPort      = 8080
	gitPort      = 8081
	hostPort     = 7100 // inside the proxy container
	dnsPort      = 5353
	gatewayPort  = 15001
	readyFile    = "/run/redactproxy/ready"
	sshDir       = "/run/redactproxy-ssh" // the proxy image makes it writable for the launcher's user
	sshSocket    = sshDir + "/agent.sock"
	stateMount   = "/var/lib/redactproxy"
	policyMount  = "/etc/redactproxy/policy.json"
	upCAMount    = "/etc/redactproxy/upstream-ca.pem"
	realMount    = "/real"       // the real workspace, in the proxy only
	projMount    = "/projection" // the projection, in the proxy
	workspaceDir = "/workspace"  // the projection, in the sandbox
	// The variables the launcher passes the keys in.
	StoreKeyEnv     = "REDACTPROXY_STORE_KEY"
	ConsoleTokenEnv = "REDACTPROXY_CONSOLE_TOKEN"
	VendorKeysEnv   = "REDACTPROXY_VENDOR_KEYS"
	UIPasswordEnv   = "REDACTPROXY_UI_PASSWORD"
	ACPPasswordEnv  = "REDACTPROXY_ACP_PASSWORD"
	SandboxPassEnv  = "REDACTPROXY_SANDBOX_PASSWORD"
	NetworkProxyEnv = "REDACTPROXY_NETWORK_PROXY"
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
	Image        string                       `json:"image"`
	Command      []string                     `json:"command,omitempty"`
	Entrypoint   []string                     `json:"entrypoint,omitempty"`
	User         string                       `json:"user,omitempty"`
	Profiles     []string                     `json:"profiles,omitempty"`
	Networks     []string                     `json:"networks,omitempty"`
	NetworkMode  string                       `json:"network_mode,omitempty"`
	Ports        []port                       `json:"ports,omitempty"`
	Sysctls      map[string]string            `json:"sysctls,omitempty"`
	DependsOn    map[string]map[string]string `json:"depends_on,omitempty"`
	CapDrop      []string                     `json:"cap_drop"`
	CapAdd       []string                     `json:"cap_add,omitempty"`
	SecurityOpt  []string                     `json:"security_opt"`
	Environment  map[string]string            `json:"environment,omitempty"`
	Volumes      []mount                      `json:"volumes,omitempty"`
	Tmpfs        []string                     `json:"tmpfs,omitempty"`
	Secrets      []secretRef                  `json:"secrets,omitempty"`
	Healthcheck  *healthcheck                 `json:"healthcheck,omitempty"`
	Labels       map[string]string            `json:"labels"`
	WorkingDir   string                       `json:"working_dir,omitempty"`
	Init         bool                         `json:"init,omitempty"`
	ReadOnly     bool                         `json:"read_only,omitempty"`
	PidsLimit    int                          `json:"pids_limit,omitempty"`
	MemLimit     string                       `json:"mem_limit,omitempty"`
	MemswapLimit string                       `json:"memswap_limit,omitempty"`
	CPUPeriod    int                          `json:"cpu_period,omitempty"`
	CPUQuota     int                          `json:"cpu_quota,omitempty"`
}

type port struct {
	Target    int    `json:"target"`
	Published string `json:"published"`
	HostIP    string `json:"host_ip"`
	Protocol  string `json:"protocol"`
}

type mount struct {
	Type     string      `json:"type"`
	Source   string      `json:"source"`
	Target   string      `json:"target"`
	ReadOnly bool        `json:"read_only,omitempty"`
	Volume   *volumeOpts `json:"volume,omitempty"`
}

type volumeOpts struct {
	NoCopy bool `json:"nocopy"`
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
	memoryRE  = regexp.MustCompile(`^[1-9][0-9]*[mg]$`)
)

// The sandbox's limits: a fork bomb or a runaway build stops at them, and
// the proxy and the machine go on. Threads count as processes, of which a
// Gradle daemon or rustc on every core has a few hundred. 8 GB hold a large
// webpack or a parallel Rust build. There is no swap on top: what runs out of
// memory ends instead of slowing the machine.
// The CPU limit leaves one core to the proxy and the host. It is a quota, not
// "cpus": Docker refuses "cpus" above the CPUs it has, which inside Docker
// Desktop's VM can be fewer than the host's.
const (
	sandboxPids          = 4096
	defaultSandboxMemory = "8g"
	cpuPeriod            = 100000 // µs, Docker's own
)

// reservedEnv: the launcher sets these in the sandbox; the user's
// environment may not.
var reservedEnv = []string{"HOME", "OPENCODE_PASSWORD", "OPENCODE_SERVER_PASSWORD", "OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG",
	"OPENCODE_CONFIG_DIR", "OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_MODELS_FETCH", "OPENCODE_DISABLE_FREE_MODELS",
	"OPENCODE_DISABLE_CLAUDE_CODE", "OPENCODE_DISABLE_PROJECT_CONFIG", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS",
	"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY",
	"DISABLE_ERROR_REPORTING", "DISABLE_AUTOUPDATER", "SSH_AUTH_SOCK", gitexec.URLEnv, gitexec.WorkTreeEnv, acplink.PasswordEnv}

// Compose returns the Compose file (JSON) for the project.
func (p Project) Compose() ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	label := map[string]string{"redactproxy.container-id": p.ContainerID}
	a := agents[cmp.Or(p.Agent, "opencode")]
	// The face on the host listener, with a password of its own: the UI
	// face in front of OpenCode's server, or the ACP face in front of the
	// agent's bridge.
	face, faceEnv, faceFlag := "ui_password", UIPasswordEnv, fmt.Sprintf("-sandbox-url=http://sandbox:%d", sandboxPort)
	if a.acp {
		face, faceEnv, faceFlag = "acp_password", ACPPasswordEnv, fmt.Sprintf("-acp-bridge=sandbox:%d", sandboxPort)
	}
	proxy, sandbox := p.proxy(face, faceFlag, label), p.sandbox(a, label)
	secrets := map[string]secret{}
	give := func(name string, s secret) { // the proxy has it as /run/secrets/name
		secrets[name] = s
		proxy.Secrets = append(proxy.Secrets, secretRef{name, name})
	}
	give("store_key", secret{Environment: StoreKeyEnv})
	give("console_token", secret{Environment: ConsoleTokenEnv})
	give("vendor_keys", secret{Environment: VendorKeysEnv})
	give(face, secret{Environment: faceEnv})
	give("sandbox_password", secret{Environment: SandboxPassEnv})
	for _, id := range slices.Sorted(maps.Keys(p.VendorUpstreams)) {
		proxy.Command = append(proxy.Command, "-vendor-upstream="+id+"="+p.VendorUpstreams[id])
	}
	if p.UpstreamCA != "" {
		proxy.Command = append(proxy.Command, "-upstream-ca-file="+upCAMount)
		proxy.Volumes = append(proxy.Volumes, mount{Type: "bind", Source: p.UpstreamCA, Target: upCAMount, ReadOnly: true})
	}
	if p.Network.Proxy != "" {
		give("network_proxy", secret{Environment: NetworkProxyEnv})
	}
	if p.Virtual {
		proxy.Command = append(proxy.Command, "-databases-host="+database.DockersName)
	}
	proxy.Command = append(proxy.Command, p.Network.flags("/run/secrets/network_proxy")...)
	for _, h := range p.KubeAPIHosts {
		proxy.Command = append(proxy.Command, "-kube-api-host="+h)
	}
	if p.DeclaredFile != "" {
		give("declared_secrets", secret{File: p.DeclaredFile})
		proxy.Command = append(proxy.Command, "-declared-file=/run/secrets/declared_secrets")
	}
	if p.DeclaredDomains != "" {
		proxy.Command = append(proxy.Command, "-declared-domains="+p.DeclaredDomains)
	}
	if p.ProjectNames != "" {
		proxy.Command = append(proxy.Command, "-project-names="+p.ProjectNames)
	}
	for _, f := range p.Let {
		proxy.Command = append(proxy.Command, "-let-file="+f)
	}
	if p.Git {
		proxy.Command = append(proxy.Command, fmt.Sprintf("-git-listen=:%d", gitPort), "-git-worktree="+workspaceDir,
			"-git-user-name="+p.GitUserName, "-git-user-email="+p.GitUserEmail)
		if p.GitKnownHosts != "" {
			give("git_known_hosts", secret{File: p.GitKnownHosts})
			proxy.Command = append(proxy.Command, "-git-known-hosts=/run/secrets/git_known_hosts")
		}
	}
	volumes := map[string]struct{}{"projection": {}, "home": {}}
	if len(p.SSHKeys) > 0 {
		volumes["ssh-agent"] = struct{}{}
		proxy.Command = append(proxy.Command, "-ssh-agent-socket="+sshSocket)
		proxy.Volumes = append(proxy.Volumes, mount{Type: "volume", Source: "ssh-agent", Target: sshDir})
		sandbox.Volumes = append(sandbox.Volumes, mount{Type: "volume", Source: "ssh-agent", Target: sshDir, ReadOnly: true})
		// A key's secret is numbered, never named after its file: the name
		// says nothing of the host, and a key file named store_key can't
		// take the store key's place.
		for i, k := range p.SSHKeys {
			name := fmt.Sprintf("ssh_key_%d", i+1)
			give(name, secret{File: k})
			proxy.Command = append(proxy.Command, "-ssh-key-file=/run/secrets/"+name)
		}
	}
	for _, t := range slices.Sorted(maps.Keys(p.Files)) {
		// A file of the home directory goes beside it: the entrypoint
		// copies it in (homeFiles). Mounted in place, its directory would
		// be root's, and the file read-only.
		at := t
		if rel, ok := strings.CutPrefix(t, sandboxHome+"/"); ok {
			at = homeFiles + "/" + rel
		}
		sandbox.Volumes = append(sandbox.Volumes, mount{Type: "bind", Source: p.Files[t], Target: at, ReadOnly: true})
	}
	for _, t := range agentNoteFiles {
		if p.AgentNote != "" && !p.brings(t) {
			sandbox.Volumes = append(sandbox.Volumes, mount{Type: "bind", Source: p.AgentNote, Target: t, ReadOnly: true})
		}
	}

	// A directory beside the workspace is given as the workspace is: the
	// proxy has the real one and fills a volume, the sandbox mounts the
	// volume. Nothing the image has at that path is copied into it: the
	// proxy would take it for the sandbox's files and write it back.
	for i, t := range slices.Sorted(maps.Keys(p.Dirs)) {
		n := strconv.Itoa(i + 1)
		real, proj, vol := realMount+"-"+n, projMount+"-"+n, "projection-"+n
		volumes[vol] = struct{}{}
		proxy.Command = append(proxy.Command, "-dir="+real+"="+proj+"="+t)
		proxy.Volumes = append(proxy.Volumes, mount{Type: "bind", Source: p.Dirs[t], Target: real}, mount{Type: "volume", Source: vol, Target: proj})
		proxy.Environment["REDACTPROXY_CHOWN"] += " " + proj
		sandbox.Volumes = append(sandbox.Volumes, mount{Type: "volume", Source: vol, Target: t, Volume: &volumeOpts{NoCopy: true}})
	}

	b, err := json.MarshalIndent(compose{
		Name:     p.Name,
		Services: map[string]service{"proxy": proxy, "sandbox": sandbox, "routes": p.routes(label)},
		// The sandbox's network has no gateway and no way to the host. A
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

// proxy is the proxy's service, without what depends on the project's
// settings. face is the secret with the password of the face on the host
// listener, and faceFlag says what is behind that one.
func (p Project) proxy(face, faceFlag string, label map[string]string) service {
	// The proxy's endpoints the sandbox reaches at ServiceAddr.
	ports := fmt.Sprintf("-port=%d", llmPort)
	if p.Git {
		ports += fmt.Sprintf(" -port=%d", gitPort)
	}
	firewall := fmt.Sprintf("-service=%s %s -dns-port=%d -gateway-port=%d -host-port=%d",
		ServiceAddr, ports, dnsPort, gatewayPort, hostPort)
	return service{
		Image: p.ProxyImage,
		// On every address: the firewall rules say who reaches a listener.
		Command: []string{
			fmt.Sprintf("-listen=:%d", llmPort), fmt.Sprintf("-dns-listen=:%d", dnsPort), fmt.Sprintf("-gateway-listen=:%d", gatewayPort),
			fmt.Sprintf("-host-listen=:%d", hostPort), "-ready-file=" + readyFile,
			"-policy-file=" + policyMount, "-store=" + stateMount + "/" + storeFile, "-ca-file=" + stateMount + "/" + caStore,
			"-store-key-file=/run/secrets/store_key", "-console-token-file=/run/secrets/console_token",
			"-databases-socket=" + stateMount + "/" + database.Socket, fmt.Sprintf("-published-port=%d", p.HostPort),
			"-container-id=" + p.ContainerID, "-vendor-keys-file=/run/secrets/vendor_keys",
			"-" + strings.ReplaceAll(face, "_", "-") + "-file=/run/secrets/" + face, "-sandbox-password-file=/run/secrets/sandbox_password",
			faceFlag, "-host-workspace=" + p.Workspace,
			"-workspace-real=" + realMount, "-projection=" + projMount,
		},
		Networks: []string{"sandbox", "default"},
		// The UI face or the ACP face, and the console, on the host's loopback only.
		Ports: []port{{Target: hostPort, Published: strconv.Itoa(p.HostPort), HostIP: "127.0.0.1", Protocol: "tcp"}},
		// The proxy is no router: nothing of the sandbox's passes through it
		// unseen, even if the rules are gone.
		Sysctls: map[string]string{"net.ipv4.ip_forward": "0"},
		CapDrop: []string{"ALL"},
		// For the image's entrypoint only. NET_ADMIN: it installs the
		// firewall rules. CHOWN: the projection volume is given to the
		// launcher's user. SETUID and SETGID: it then leaves root for that
		// user, who owns the state directory, and keeps no capability.
		CapAdd: []string{"NET_ADMIN", "CHOWN", "SETUID", "SETGID"},
		Environment: map[string]string{"REDACTPROXY_UID": strconv.Itoa(p.UID), "REDACTPROXY_GID": strconv.Itoa(p.GID),
			"REDACTPROXY_FIREWALL": firewall, "REDACTPROXY_CHOWN": projMount},
		SecurityOpt: []string{"no-new-privileges:true"},
		Volumes: []mount{
			{Type: "bind", Source: p.StateDir, Target: stateMount},
			{Type: "bind", Source: p.PolicyFile, Target: policyMount, ReadOnly: true},
			{Type: "bind", Source: p.Workspace, Target: realMount},
			{Type: "volume", Source: "projection", Target: projMount},
		},
		// Readable by all: the health check runs as root without DAC_OVERRIDE.
		Tmpfs: []string{fmt.Sprintf("%s:uid=%d,gid=%d,mode=0755", path.Dir(readyFile), p.UID, p.GID)},
		Healthcheck: &healthcheck{
			Test:     []string{"CMD", "/usr/local/bin/redactproxy", "health", readyFile},
			Interval: "1s", Timeout: "5s", Retries: 86400, // a day: the launcher sees whether it gets on, and gives up before (up)
		},
		Labels: label,
		// Not read_only: Compose copies the secrets taken from the
		// environment into the container, and refuses to on a read-only
		// root. The proxy runs as the launcher's user, who can't write the
		// image's files anyway.
	}
}

// sandbox is the sandbox's service, without what is mounted for the project's
// settings.
func (p Project) sandbox(a agent, label map[string]string) service {
	return service{
		Image:       p.SandboxImage,
		Entrypoint:  []string{"/usr/local/bin/redactproxy-sandbox"},
		User:        fmt.Sprintf("%d:%d", p.UID, p.GID),
		Networks:    []string{"sandbox"},
		DependsOn:   map[string]map[string]string{"proxy": {"condition": "service_healthy"}},
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges:true"},
		Environment: p.sandboxEnv(a),
		// Volumes only, and one read-only file: no path of the host's
		// workspace, no host socket, no secret. With SSH keys,
		// the proxy's ssh-agent socket, read-only (Compose).
		Volumes: []mount{
			{Type: "volume", Source: "projection", Target: workspaceDir},
			{Type: "volume", Source: "home", Target: sandboxHome},
			{Type: "bind", Source: filepath.Join(p.StateDir, resolvFile), Target: "/etc/resolv.conf", ReadOnly: true},
		},
		Tmpfs:        []string{database.SocketDir + ":mode=1777"},
		Labels:       label,
		WorkingDir:   workspaceDir,
		Init:         true,
		PidsLimit:    sandboxPids,
		MemLimit:     cmp.Or(p.SandboxMemory, defaultSandboxMemory),
		MemswapLimit: cmp.Or(p.SandboxMemory, defaultSandboxMemory),
		CPUPeriod:    cpuPeriod,
		CPUQuota:     max(runtime.NumCPU()-1, 1) * cpuPeriod,
	}
}

// sandboxEnv is the sandbox's environment.
func (p Project) sandboxEnv(a agent) map[string]string {
	env := map[string]string{
		"HOME": sandboxHome,
		// The sandbox's Claude Code (the agent, or OpenCode's Claude Agent
		// provider): the model call only, through the vendor face; no
		// telemetry, error reports, update checks or account lookups.
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"DISABLE_TELEMETRY":                        "1",
		"DISABLE_ERROR_REPORTING":                  "1",
		"DISABLE_AUTOUPDATER":                      "1",
	}
	if p.ClaudeToken != "" {
		env["CLAUDE_CODE_OAUTH_TOKEN"] = p.ClaudeToken
	}
	for _, kv := range p.SandboxEnv {
		k, v, _ := strings.Cut(kv, "=")
		if k == "NODE_OPTIONS" {
			v = strings.TrimSpace(v + " " + nodeCA) // takes the place of the image's
		}
		env[k] = v
	}
	// The agent's own, last: the user's environment doesn't stand in
	// front of its key's marker or the model's address.
	maps.Copy(env, a.env(p))
	if p.Git {
		env[gitexec.URLEnv], env[gitexec.WorkTreeEnv] = fmt.Sprintf("http://%s:%d", ServiceAddr, gitPort), workspaceDir
	}
	if len(p.SSHKeys) > 0 {
		env["SSH_AUTH_SOCK"] = sshSocket
	}
	return env
}

// routes is the route helper: once, in the sandbox's network namespace, it sends
// everything to the proxy. It has NET_ADMIN there; the sandbox never
// does, so the routes stay. "up" leaves it out (the profile): the
// launcher runs it and sees it finish.
func (p Project) routes(label map[string]string) service {
	return service{
		Image:       p.ProxyImage,
		Command:     []string{"routes"},
		Profiles:    []string{"routes"},
		NetworkMode: "service:sandbox",
		CapDrop:     []string{"ALL"},
		CapAdd:      []string{"NET_ADMIN"},
		SecurityOpt: []string{"no-new-privileges:true"},
		Labels:      label,
		ReadOnly:    true,
	}
}

func (p Project) check() error {
	if !idRE.MatchString(p.ContainerID) || !idRE.MatchString(p.Name) {
		return errors.New("launch: invalid container ID or project name")
	}
	if _, ok := agents[cmp.Or(p.Agent, "opencode")]; !ok {
		return fmt.Errorf("launch: no agent %q", p.Agent)
	}
	if p.ProxyImage == "" || p.SandboxImage == "" {
		return errors.New("launch: both images are required")
	}
	if p.UID < 0 || p.GID < 0 {
		return errors.New("launch: invalid user or group ID")
	}
	if len(p.SandboxPassword) < 16 {
		return errors.New("launch: the sandbox's server needs a password")
	}
	if p.HostPort <= 0 || p.HostPort > 65535 {
		return errors.New("launch: invalid host port")
	}
	if p.SandboxMemory != "" && !memoryRE.MatchString(p.SandboxMemory) {
		return fmt.Errorf("launch: the sandbox's memory %q: want a size like 16g or 12000m", p.SandboxMemory)
	}
	for name, v := range map[string]string{"state dir": p.StateDir, "policy file": p.PolicyFile, "workspace": p.Workspace} {
		if !filepath.IsAbs(v) {
			return fmt.Errorf("launch: the %s must be an absolute path", name)
		}
	}
	if p.UpstreamCA != "" && !filepath.IsAbs(p.UpstreamCA) {
		return errors.New("launch: the upstream CA must be an absolute path")
	}
	if p.DeclaredFile != "" && !filepath.IsAbs(p.DeclaredFile) {
		return errors.New("launch: the declared-secrets file must be an absolute path")
	}
	for target, src := range p.Files {
		if !path.IsAbs(target) || path.Clean(target) != target || !filepath.IsAbs(src) || target == sandboxHome ||
			under(target, workspaceDir) || under(target, sshDir) || under(target, homeFiles) {
			return fmt.Errorf("launch: credential file %q", target)
		}
	}
	for target, src := range p.Dirs {
		if err := dirTarget(target); err != nil || !filepath.IsAbs(src) {
			return fmt.Errorf("launch: mounted directory %q", target)
		}
		for other := range p.Dirs {
			if other != target && under(other, target) {
				return fmt.Errorf("launch: mounted directory %q lies in %q", other, target)
			}
		}
		for file := range p.Files {
			if under(file, target) || under(target, file) {
				return fmt.Errorf("launch: credential file %q and mounted directory %q", file, target)
			}
		}
	}
	for _, k := range p.SSHKeys {
		if !filepath.IsAbs(k) {
			return fmt.Errorf("launch: SSH key %q must be an absolute path", k)
		}
	}
	for _, kv := range p.SandboxEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !envNameRE.MatchString(k) {
			return fmt.Errorf("launch: invalid environment entry for %q", k)
		}
		if slices.Contains(reservedEnv, k) {
			return fmt.Errorf("launch: the sandbox's environment may not set %s", k)
		}
	}
	return nil
}

// OpenCodeConfig is the sandbox's OpenCode configuration: no updates, no
// sharing, no snapshots (they need a git directory of OpenCode's own for
// the workspace, and the sandbox's git there is the proxy's). The vendor face fills in
// the providers.
func OpenCodeConfig(providers map[string]any) (string, error) {
	cfg := map[string]any{"$schema": "https://opencode.ai/config.json", "update": "disable", "share": "disabled",
		"snapshots": false, "instructions": []string{openCodeNote}}
	if len(providers) > 0 {
		cfg["providers"] = providers
	}
	b, err := json.Marshal(cfg)
	return string(b), err
}

// VendorBase is the base URL of a vendor's provider in the sandbox: the
// vendor face, at the proxy's reserved address.
func VendorBase(id, basePath string) string {
	return fmt.Sprintf("http://%s:%d/v/%s%s", ServiceAddr, llmPort, id, basePath)
}
