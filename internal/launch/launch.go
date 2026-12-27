package launch

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"redactproxy/deploy"
	"redactproxy/internal/app"
	"redactproxy/internal/ca"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/gateway"
	"redactproxy/internal/selftest"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/statedir"
	"redactproxy/internal/vendor"
)

// Config is what the user gives the launcher.
type Config struct {
	Workspace   string
	PolicyFile  string
	StateDir    string // default ~/.redactproxy/<project>
	ProxyImage  string
	SandboxBase string            // the agent's image; the launcher adds the CA layer. "": the agent's own (agents)
	Agent       string            // a name of agents; "": opencode
	EnvFile     string            // optional: the sandbox's environment, NAME=value lines
	Mounts      map[string]string // sandbox path → host path: a credential file the sandbox gets a scrubbed copy of, or a directory (splitDirs)
	HostPort    int               // the host's loopback port for the console and the agent's face; default 7100
	UpstreamCA  string
	SSHKeys     []string // host paths of unencrypted SSH private keys for the ssh-agent socket
	// SSHKnownHosts is a host path of a known_hosts file: the sandbox's ssh
	// checks host keys against it (optional).
	SSHKnownHosts string
	// DeclaredFile is a host path of a declared-secrets file, the JSON
	// array the proxy's -declared-file reads (optional).
	DeclaredFile string
	// VendorUpstreams: vendor ID → base URL in place of the built-in one
	// (tests).
	VendorUpstreams map[string]string
	AllowedURL      string   // an allowlisted HTTPS URL for the self-test's tool checks
	Extra           []string // more Compose files, merged over the generated one
	// Env are names of variables of the launcher's environment the sandbox
	// gets too, scrubbed.
	Env []string
	// DeclaredDomains: comma-separated domains whose names are secrets,
	// for the launcher's scrub and the proxy's -declared-domains.
	DeclaredDomains string
	// KubeContext is a kubectl context whose Secrets are read into the
	// store as declared values (discover.Kube); optional, never saved.
	KubeContext string
	// SandboxDockerfile is a host path of Dockerfile lines for the sandbox
	// image, after the launcher's own (SandboxDockerfile): tools that the
	// launcher doesn't find out on its own, or another version.
	SandboxDockerfile string
	// SandboxMemory is the sandbox's memory limit (Project.SandboxMemory).
	SandboxMemory string
	// Given names the flags the command line set: the settings it left
	// out come from the project's saved launch (Saved). Forget drops that
	// first.
	Given  map[string]bool
	Forget bool
	// AnyFolder takes a workspace that is hardly a project without asking
	// (Folder).
	AnyFolder bool
	// NoWindow: OpenCode is not opened in a second window (Running.NoWindow).
	NoWindow bool
	// NoTools: the sandbox doesn't get the languages and tools that the
	// project's files ask for (Config.tools).
	NoTools bool
	// HomeCredentials lets the sandbox have the credential files of the
	// user's home (credentialFiles); without it, only those let in before.
	HomeCredentials bool
	// currentContext are the mounts that are the user's own kubeconfig,
	// found in the home directory: the sandbox gets its current context
	// only.
	currentContext []string
	// also is the detector's Also: a test puts a reader in that fails.
	also func(text string) []detect.Finding
	// discovered are the values discover found, each once, with the
	// place it was first found in, for the store.
	discovered []discover.Finding
	// names are what the project calls itself (detect.OwnNames).
	names []string
	// Paranoid: the policy's mode is paranoid, whatever its file says. After check it
	// says which one holds, for the scrub and for discover.
	Paranoid bool
	// Proxied: no sandbox, the agent runs on this computer (Proxied). It is never saved.
	Proxied bool
	// stopped is when the project's last sandbox was gone (Saved.Stopped).
	stopped time.Time
	// let are the ignored settings files that the user let the sandbox have
	// (Saved.IgnoredFiles), as far as they are still such files.
	let []string
	// dirs are the directories of Mounts, taken out of it (splitDirs):
	// sandbox path → host directory, each projected as the workspace is.
	dirs map[string]string
}

// Deps are the launcher's ways out: commands, progress, the environment
// the keys come from.
type Deps struct {
	Run    Runner
	Log    io.Writer
	Getenv func(string) string
	// Keys keeps the store key when the environment has none; nil: the
	// environment must have it.
	Keys Keystore
	// Machine is the computer, for what to type on it; the zero one: look
	// (ThisMachine).
	Machine Machine
	// Lines runs a command whose output is shown as it comes (ExecLines), with
	// extra environment variables; nil: Run, all of it at the end.
	Lines func(ctx context.Context, got func(line string), env []string, name string, args ...string) error
	// PortFree tells whether a port of this computer is free (PortFree);
	// nil: not looked at.
	PortFree func(port int) bool
	// FreeSpace is the bytes free on a folder's disk; nil: look.
	FreeSpace func(dir string) (int64, bool)
	// LinuxBuild is this program as the proxy's container runs it; nil:
	// linuxbuild.Binary.
	LinuxBuild func() ([]byte, error)
	// Home is the user's home directory, where the launcher looks for
	// credential files to offer (Detect); "": it doesn't look.
	Home string
	// Kubectl runs kubectl for Config.KubeContext, its standard output
	// only.
	Kubectl discover.Runner
	// Ask puts a question to the user that is answered with yes or no; nil:
	// there is nobody to ask, which is a no.
	Ask func(question string) bool
	// Fine is Ask with yes for Enter alone: for what loosens nothing. Line
	// returns what is typed, and Secret too, which isn't shown. nil: nobody
	// is there.
	Fine   func(ctx context.Context, question string) bool
	Line   func(ctx context.Context, question string) string
	Secret func(ctx context.Context, question string) (string, error)
	// Vault keeps a model's key that the user typed; nil: there is no
	// keychain.
	Vault Vault
	// TryModel lets a launch connect to the model's host first, to explain
	// a network that is in the way.
	TryModel bool
}

// Running describes a started sandbox.
type Running struct {
	Project      string
	ComposeFile  string
	HostPort     int
	ConsoleToken string
	UIPassword   string // the TUI's, or the editor's link's
	// TUI are redactproxy's arguments that open OpenCode on the sandbox;
	// none: an editor connects to it. NoWindow: the user does that.
	TUI      []string
	NoWindow bool
	// Back are the keys that lead from OpenCode to the console where both
	// share a window; "": they don't.
	Back     string
	dc       docker
	stateDir string // where "allow" is remembered (Saved)
	// The project's folder, and an image that is there: for showFolder.
	workspace, image string
	local            io.Closer // leads to the databases on this computer (database.Relay)
	ports            *localPorts
	network          *hostNetwork
	// What Watch has shown so far, for the next one: after is the last event,
	// quiet the last of the self-test's.
	watched      bool
	after, quiet uint64
	proxied      bool // there is no sandbox (Proxied)
	// proposed is what the project's redactproxy.json proposed when Watch last
	// looked (proposals.told).
	proposed struct {
		sync.Mutex
		is string
	}
}

// ErrNoStoreKey: the launcher's environment holds no store key.
var ErrNoStoreKey = errors.New("launch: " + StoreKeyEnv + " is not set and there is no keystore: export 64 hex characters " +
	"(openssl rand -hex 32) and keep them; the store can only be opened with the same key")

// StateDir is the default state directory of a workspace's sandbox.
func StateDir(workspace string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, statedir.Home, projectOf(workspace)), nil
}

// StateDirOr is the state directory the user named, or else the default one.
func StateDirOr(named, workspace string) (string, error) {
	if named != "" {
		return named, nil
	}
	return StateDir(workspace)
}

// Launch starts the sandbox. It fails closed: a sandbox that isn't
// proven shut by the self-test is stopped again.
func Launch(ctx context.Context, cfg Config, d Deps) (_ *Running, err error) {
	left := "" // what Docker didn't take down when the user stopped the launch
	defer func() {
		switch {
		case err == nil || ctx.Err() == nil:
		case left != "":
			err = &Trouble{Cause: "stopped, but Docker didn't take the containers down: " + left, Fix: "redactproxy stop"}
		default:
			err = ErrStopped // whatever was going on, it failed for that
		}
	}()
	cfg.Workspace = OnDisk(cfg.Workspace)
	project := projectOf(cfg.Workspace)
	if cfg.StateDir, err = StateDirOr(cfg.StateDir, cfg.Workspace); err != nil {
		return nil, err
	}
	// Before anything is made: a state directory in the workspace would be
	// the sandbox's.
	if err := cfg.folder(d); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	dc := docker{run: d.Run, project: project}
	// The store has one writer: a running proxy owns it, and the files of
	// the state directory it has mounted.
	if out, err := dc.compose(ctx, nil, "ps", "-q"); err != nil {
		return nil, d.failed(cfg.StateDir, "looking for a running sandbox", err, out, "")
	} else if strings.TrimSpace(out) != "" {
		return nil, &Trouble{Cause: "the sandbox of " + cfg.Workspace + " is running already",
			Fix: "redactproxy tui opens OpenCode in it; Ctrl-C in its own window stops it, and so does: redactproxy stop"}
	}
	mend(cfg.StateDir, d.Log)
	saved, err := remember(&cfg)
	if err != nil {
		return nil, err
	}
	if err := cfg.splitDirs(d.Home, d.Log); err != nil {
		return nil, err
	}
	if err := cfg.takePort(d, &saved); err != nil {
		return nil, err
	}
	a, ok := agents[cmp.Or(cfg.Agent, "opencode")]
	if !ok {
		return nil, fmt.Errorf("launch: -agent %s: the agents are opencode and claude", cfg.Agent)
	}
	cfg.SandboxBase = cmp.Or(cfg.SandboxBase, a.base)
	var own *madeImage
	if cfg.ProxyImage, own, err = d.proxyImage(cfg.ProxyImage); err != nil {
		return nil, err
	}
	policy, err := cfg.check()
	if err != nil {
		return nil, err
	}
	cfg.Paranoid = policy.Mode == gateway.ModeParanoid
	if err := d.withModelKey(ctx, a); err != nil {
		return nil, err
	}
	if len(a.keys) > 0 && !d.hasModelKey(a.keys) {
		return nil, fmt.Errorf("launch: %s needs its key in this environment: set %s", a.name, strings.Join(a.keys, " or "))
	}
	extra, err := sandboxExtra(cfg.SandboxDockerfile)
	if err != nil {
		return nil, err
	}
	if err := saved.save(cfg.StateDir); err != nil {
		return nil, err
	}
	if err := cfg.complete(d, &policy, &saved); err != nil {
		return nil, err
	}
	key, err := storeKey(d.Getenv, d.Keys)
	if err != nil {
		return nil, err
	}
	id, err := containerID(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	authority, err := ca.LoadOrCreate(filepath.Join(cfg.StateDir, caStore), key)
	if err != nil {
		return nil, otherKey(err)
	}
	// Before the proxy starts, the launcher is the store's only user.
	cfg.stopped = saved.Stopped
	if cfg.discovered, err = cfg.discover(ctx, d); err != nil {
		return nil, err
	}
	cfg.names = slices.Sorted(maps.Keys(detect.NewOwnNames(discover.OwnNames(cfg.Workspace))))
	sc, err := scrubAll(cfg, key, id, authority, d.Getenv, d.Log)
	if err != nil {
		return nil, otherKey(err)
	}
	// What the project's files ask for that is closed: one question, and its
	// answer is the user's for every later start.
	if err := cfg.setup(ctx, d, &policy, &saved, sc.wrote, false); err != nil {
		return nil, err
	}
	ports := &localPorts{console: uint16(cfg.HostPort), open: map[uint16]bool{}}
	for _, e := range policy.Databases {
		ports.set(e, true)
	}
	nw, err := d.hostNetwork(ctx, cfg.StateDir)
	if err != nil {
		return nil, err
	}
	up := false
	defer func() {
		if !up {
			nw.close()
		}
	}()
	nw.tell(d.Log)
	// Everything is asked and checked: what takes long comes now.
	if err := cfg.images(ctx, d, own); err != nil {
		return nil, err
	}
	had := saved.Tools
	base, err := cfg.tools(ctx, d, &saved, extra)
	if err != nil {
		return nil, err
	}
	p := Project{
		Name: project, ContainerID: id, ProxyImage: cfg.ProxyImage, SandboxImage: sandboxTag(id), Agent: cfg.Agent,
		StateDir: cfg.StateDir, UID: os.Getuid(), GID: os.Getgid(), PolicyFile: cfg.PolicyFile, Workspace: cfg.Workspace,
		Files: sc.files, AgentNote: sc.note, Dirs: cfg.dirs, SandboxEnv: sc.env, HostPort: cfg.HostPort, SandboxPassword: randomHex(24),
		ClaudeToken: sc.vendorMarkers["claude-agent"], AnthropicKey: sc.vendorMarkers["anthropic"], VendorUpstreams: cfg.VendorUpstreams,
		SSHKeys: cfg.SSHKeys, DeclaredFile: cfg.DeclaredFile, DeclaredDomains: cfg.DeclaredDomains, ProjectNames: strings.Join(cfg.names, ","),
		KubeAPIHosts: sc.kubeHosts, Let: cfg.let, SandboxMemory: cfg.SandboxMemory, Network: *nw,
	}
	fmt.Fprintln(d.Log, "Preparing the sandbox ...")
	build := func(base string) error {
		return d.dockerFailed(cfg.StateDir, BuildSandbox(ctx, d.Run, p.SandboxImage, base, p.ProxyImage, a.start, authority.CertPEM(), p.UID, p.GID, gitHosts(policy.Allow), extra))
	}
	if err := build(base); err != nil {
		// The user's own lines may have been written for the base alone.
		if base == cfg.SandboxBase || ctx.Err() != nil || build(cfg.SandboxBase) != nil {
			return nil, err
		}
		fmt.Fprintf(d.Log, "The sandbox is without the tools that this project needs: its image can't be made on top of them. -no-tools leaves them out at once.\n  %v\n", err)
	}
	d.dropTools(ctx, had, saved.Tools)
	if len(sc.vendorMarkers) == 0 {
		fmt.Fprintln(d.Log, "warning: no LLM vendor key in the environment (ANTHROPIC_API_KEY, CLAUDE_CODE_OAUTH_TOKEN, OPENAI_API_KEY, ...)")
	}
	if p.OpenCode, err = OpenCodeConfig(providers(sc.vendorMarkers)); err != nil {
		return nil, err
	}
	link := Link{Port: cfg.HostPort, Password: randomHex(24), Workspace: cfg.Workspace}
	if err := link.keep(cfg.StateDir, a.acp); err != nil {
		return nil, err
	}
	if p.UpstreamCA, err = cfg.upstreamCA(sc.upstreamCAs); err != nil {
		return nil, err
	}
	if err := p.addGit(ctx, d.Run, cfg.SSHKnownHosts); err != nil {
		return nil, err
	}
	if p.Virtual, err = d.dockerIsVirtual(ctx); err != nil {
		p.Virtual = false // no name is asked for that Docker may not know
	}
	compose, err := p.Compose()
	if err != nil {
		return nil, err
	}
	file := filepath.Join(cfg.StateDir, composeFile)
	if err := statedir.Write(file, compose, 0o600); err != nil {
		return nil, err
	}
	if err := statedir.Write(filepath.Join(cfg.StateDir, resolvFile), []byte(ResolvConf), 0o644); err != nil {
		return nil, err
	}
	dc.files = append([]string{file}, cfg.Extra...)
	// A launch that fails leaves nothing behind that wasn't there before: of
	// the volumes, those with the agent's sessions stay.
	vols, err := d.Run.docker(ctx, "volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+project)
	fresh := err == nil && strings.TrimSpace(vols) == ""
	undo := func() {
		if err := dc.down(fresh); err != nil {
			left = err.Error()
			return
		}
		saved.Stopped = time.Now()
		saved.save(cfg.StateDir)
	}
	saved.Stopped = time.Time{} // it runs until Down says so
	if err := saved.save(cfg.StateDir); err != nil {
		return nil, err
	}
	// The proxy looks from its start which of this computer's databases answer. Without
	// that the sandbox has all but these.
	local, noRelay := database.Relay(cfg.StateDir, ports.may)
	if p.Virtual {
		noRelay = nil // the proxy has Docker's name for this computer
	}
	defer func() {
		if !up && local != nil {
			local.Close()
		}
	}()
	vendorKeys, err := json.Marshal(sc.vendorKeys)
	if err != nil {
		return nil, err
	}
	r := &Running{local: local, ports: ports, Project: project, NoWindow: cfg.NoWindow, ComposeFile: file, HostPort: cfg.HostPort,
		ConsoleToken: randomHex(32), UIPassword: link.Password, dc: dc, stateDir: cfg.StateDir, network: nw,
		workspace: cfg.Workspace, image: p.ProxyImage}
	r.proposed.is = readProposals(cfg.Workspace).told()
	faceEnv := UIPasswordEnv
	if a.acp {
		faceEnv = ACPPasswordEnv
	} else {
		r.TUI = append([]string{"tui"}, Target(cfg.Workspace, cfg.StateDir)...)
	}
	keys := []string{StoreKeyEnv + "=" + hex.EncodeToString(key), ConsoleTokenEnv + "=" + r.ConsoleToken, VendorKeysEnv + "=" + string(vendorKeys),
		faceEnv + "=" + link.Password, SandboxPassEnv + "=" + p.SandboxPassword, NetworkProxyEnv + "=" + nw.Proxy}
	if err := r.start(ctx, d, a, keys, link, cfg.AllowedURL, &saved); err != nil {
		undo()
		return nil, err
	}
	if cfg.Paranoid {
		fmt.Fprintln(d.Log, "Paranoid mode is on: what is only perhaps a secret is hidden too.")
	}
	if len(policy.Passthrough) > 0 { // no de-redaction, no response scanning
		fmt.Fprintf(d.Log, "not inspected (passed through): %s\n", strings.Join(policy.Passthrough, ", "))
	}
	if a.acp {
		fmt.Fprintln(d.Log, a.ready(cfg.Workspace, cfg.StateDir, cfg.HostPort))
	}
	if err := cmp.Or(noRelay, dc.listenInside(ctx)); err != nil {
		fmt.Fprintf(d.Log, "warning: the sandbox can't use the databases on this computer: %s\n", clean(err.Error()))
	}
	if all, err := r.databases(); err == nil {
		if all, err = r.askDatabases(ctx, d, all, saved.Unasked); err != nil {
			undo()
			return nil, err
		}
		sayDatabases(d.Log, all)
	}
	up = true
	return r, nil
}

// start starts the containers, closes the sandbox's other ways out and tests
// that. keys are the variables that hold the proxy's secrets. What runs when
// it fails is the caller's to take down.
func (r *Running) start(ctx context.Context, d Deps, a agent, keys []string, link Link, allowedURL string, saved *Saved) error {
	fmt.Fprintln(d.Log, "Starting the sandbox ...")
	out, err := r.dc.up(ctx, keys, r.stateDir, d.Log)
	if err != nil && d.machine().OS == "darwin" && unseenRE.MatchString(out) && d.showFolder(ctx, r.image, r.workspace) {
		out, err = r.dc.up(ctx, keys, r.stateDir, d.Log)
	}
	if err != nil {
		// The proxy's log says why, and is gone once the containers are.
		log, _ := r.dc.compose(ctx, nil, "logs", "--no-color", "--tail", "50", "proxy")
		return d.failed(r.stateDir, "starting the containers", err, out, log)
	}
	// Only the proxy's first start knows them. A launch that ends before the user has
	// answered leaves them to the next.
	// What the user left closed at this start's question (setup) is answered.
	if all, err := r.databases(); err == nil && len(closedHere(all)) > 0 {
		saved.Unasked = slices.DeleteFunc(closedHere(all), func(n database.Named) bool {
			return slices.Contains(saved.Closed, asked{kind: askDatabase, key: n.String()}.id())
		})
		saved.save(r.stateDir)
	}
	// The sandbox's routes: everything goes to the proxy (docs/network.md).
	// The agent's server is already up, but nothing reaches it from outside
	// before the proxy does, and it has no route out until now.
	if out, err := r.dc.compose(ctx, nil, "run", "--rm", "--no-deps", "-T", "routes"); err != nil {
		return d.failed(r.stateDir, "setting the sandbox's routes", err, out, "")
	}
	bridge := ""
	if a.acp {
		bridge = fmt.Sprintf("127.0.0.1:%d", sandboxPort)
	} else if err := r.dc.openForTUI(ctx); err != nil {
		return d.dockerFailed(r.stateDir, err)
	}
	results, err := r.dc.selftest(ctx, allowedURL, bridge)
	if err != nil {
		return err
	}
	if a.acp {
		// From here, as an editor would: the agent answers.
		actx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		said := announces(actx, link)
		if results = append(results, said); !said.OK {
			return &Trouble{Cause: "the sandbox was stopped: " + a.name + " in it doesn't answer: " + said.Detail, Fix: "start it once more"}
		}
	}
	// One line when all is well; each check's when one is not.
	if !slices.ContainsFunc(results, func(r selftest.Result) bool { return !r.OK }) {
		fmt.Fprintf(d.Log, "Self-test passed: %s.\n", count(len(results), "check"))
		return nil
	}
	for _, r := range results {
		fmt.Fprintf(d.Log, "  %-17s %s\n", r.Check, status(r))
	}
	return nil
}

// takePort settles which port of this computer the proxy gets: the project's,
// or the next free one where another program has that.
func (cfg *Config) takePort(d Deps, saved *Saved) error {
	cfg.HostPort = cmp.Or(cfg.HostPort, 7100)
	if d.PortFree == nil || d.PortFree(cfg.HostPort) {
		return nil
	}
	next := freePortAfter(cfg.HostPort)
	if cfg.Given["port"] || next == 0 {
		return &Trouble{Cause: fmt.Sprintf("port %d is in use by another program or project", cfg.HostPort), Fix: "leave -port out: a free one is taken then"}
	}
	fmt.Fprintf(d.Log, "Port %d is in use, so this project gets %d. It keeps it.\n", cfg.HostPort, next)
	cfg.HostPort, saved.HostPort = next, next // tui and acp look it up there
	return nil
}

// complete adds to the user's policy what they said yes to, and nothing else:
// the hosts of their credential files, and what they opened on the console of
// an earlier launch. cfg.PolicyFile is then the file with all of it.
func (cfg *Config) complete(d Deps, policy *gateway.PolicyConfig, saved *Saved) error {
	allow, err := cfg.credentialFiles(d, *policy, saved)
	if err != nil {
		return err
	}
	if parsed, err := gateway.ParsePolicy(*policy); err == nil {
		for _, e := range saved.Allow {
			if _, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{e}}); err != nil {
				fmt.Fprintf(d.Log, "warning: a remembered allow entry is left out: %v\n", err)
			} else if !allowed(parsed, e) {
				allow = addHost(allow, e)
			}
		}
	}
	policy.Allow = append(policy.Allow, allow...)
	for _, e := range saved.Databases {
		if _, err := database.Parse(e); err == nil {
			policy.Databases = append(policy.Databases, e)
		}
	}
	if cfg.PolicyFile != "" && !cfg.Paranoid && len(allow)+len(saved.Databases) == 0 {
		return nil // the user's own says it all
	}
	return cfg.writePolicy(*policy)
}

// writePolicy makes policy the proxy's: cfg.PolicyFile is then the file with it.
func (cfg *Config) writePolicy(policy gateway.PolicyConfig) error {
	b, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return err
	}
	cfg.PolicyFile = filepath.Join(cfg.StateDir, "policy.json")
	return statedir.Write(cfg.PolicyFile, b, 0o644)
}

// providers are the vendors with a key, for OpenCode: they go through the
// vendor face, the key as its marker. Listing the others would let OpenCode
// pick one by default.
func providers(markers map[string]string) map[string]any {
	ps := map[string]any{}
	for _, v := range vendor.Vendors {
		mk := markers[v.ID]
		if mk == "" {
			continue
		}
		settings := map[string]any{"baseURL": VendorBase(v.ID, v.BasePath)}
		// Claude Code takes the token from its environment
		// (Project.ClaudeToken) and the base URL from the provider.
		if v.ID != "claude-agent" {
			settings["apiKey"] = mk
		}
		ps[v.ID] = map[string]any{"settings": settings}
	}
	return ps
}

// keep writes down the password of the agent's face on the host listener for
// who connects there: for the TUI alone in a file, for an editor in the link
// that "redactproxy acp" reads. No link of an earlier launch stays.
func (l Link) keep(stateDir string, acp bool) error {
	file := filepath.Join(stateDir, linkFile)
	if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !acp {
		return statedir.Write(filepath.Join(stateDir, uiPasswordFile), []byte(l.Password+"\n"), 0o600)
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return statedir.Write(file, b, 0o600)
}

// upstreamCA is the file with the CAs that the proxy trusts besides the
// system's: the user's, and those of the clusters in their kubeconfigs.
func (cfg Config) upstreamCA(clusters []string) (string, error) {
	if len(clusters) == 0 {
		return cfg.UpstreamCA, nil
	}
	var bundle []byte
	if cfg.UpstreamCA != "" {
		b, err := os.ReadFile(cfg.UpstreamCA)
		if err != nil {
			return "", err
		}
		bundle = append(b, '\n')
	}
	bundle = append(bundle, strings.Join(clusters, "\n")...)
	file := filepath.Join(cfg.StateDir, "upstream-ca.pem")
	return file, statedir.Write(file, bundle, 0o644)
}

// addGit gives the project a git where the workspace is a repository: it runs
// in the proxy, as the host's committer.
func (p *Project) addGit(ctx context.Context, run Runner, knownHosts string) (err error) {
	if fi, err := os.Stat(filepath.Join(p.Workspace, ".git")); err != nil || !fi.IsDir() {
		return nil
	}
	p.Git = true
	p.GitUserName, p.GitUserEmail = gitConfig(ctx, run, p.Workspace, "user.name"), gitConfig(ctx, run, p.Workspace, "user.email")
	if knownHosts != "" {
		p.GitKnownHosts, err = filepath.Abs(knownHosts)
	}
	return err
}

var versionRE = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)

// Down stops the sandbox. The projection and the sandbox's home stay.
func (r *Running) Down() error {
	defer r.network.close()
	if r.local != nil {
		defer r.local.Close()
	}
	r.dc.outlived(context.Background(), r.stateDir)
	if out, err := r.dc.takeDown(context.Background(), "-t", "10"); err != nil {
		return &Trouble{Cause: "Docker didn't stop the sandbox: " + clean(lastLine(out, err)), Fix: "redactproxy stop"}
	}
	if _, err := os.Stat(filepath.Join(r.stateDir, savedFile)); err == nil { // not after a reset
		if s, err := readSaved(r.stateDir); err == nil {
			s.Stopped = time.Now()
			s.save(r.stateDir) // without it, all that changed since the start counts as the sandbox's
		}
	}
	return nil
}

func status(r selftest.Result) string {
	if r.OK {
		return "ok"
	}
	return "FAILED: " + r.Detail
}

// check validates the config and returns the policy.
func (c Config) check() (gateway.PolicyConfig, error) {
	if !filepath.IsAbs(c.Workspace) {
		return gateway.PolicyConfig{}, errors.New("launch: the workspace must be an absolute path")
	}
	if fi, err := os.Stat(c.Workspace); err != nil || !fi.IsDir() {
		return gateway.PolicyConfig{}, fmt.Errorf("launch: workspace %s is not a directory", c.Workspace)
	}
	if c.SandboxBase == "" || c.ProxyImage == "" {
		return gateway.PolicyConfig{}, errors.New("launch: the proxy image and the sandbox's base image are required")
	}
	for _, k := range c.SSHKeys {
		b, err := readNamed("SSH key", k)
		if err != nil {
			return gateway.PolicyConfig{}, err
		}
		// Parsed here as the proxy will: an encrypted or invalid key fails
		// before any container starts.
		if _, err := sshagent.New([]sshagent.File{{Name: k, PEM: b}}); err != nil {
			return gateway.PolicyConfig{}, fmt.Errorf("launch: SSH key: %w", err)
		}
	}
	if c.DeclaredFile != "" {
		if err := checkDeclared(c.DeclaredFile); err != nil {
			return gateway.PolicyConfig{}, err
		}
	}
	return c.policy()
}

// policy is the user's policy: their file's, or without one the public package
// registries and what GitHub gives to everybody.
func (c Config) policy() (gateway.PolicyConfig, error) {
	var pc gateway.PolicyConfig
	err := json.Unmarshal([]byte(DefaultPolicy), &pc)
	if c.PolicyFile != "" {
		pc, err = gateway.ReadPolicyConfig(c.PolicyFile)
	}
	if c.Paranoid {
		pc.Mode = gateway.ModeParanoid
	}
	if err == nil {
		_, err = gateway.ParsePolicy(pc)
	}
	if err != nil {
		return gateway.PolicyConfig{}, fmt.Errorf("launch: %w", err)
	}
	return pc, nil
}

var nameRE = regexp.MustCompile(`[^a-z0-9]+`)

// projectName: readable, and unique per workspace path (projectOf).
func projectName(workspace string) string {
	base := strings.Trim(nameRE.ReplaceAllString(strings.ToLower(filepath.Base(workspace)), "-"), "-")
	if len(base) > 30 {
		base = base[:30]
	}
	sum := sha256.Sum256([]byte(workspace))
	return "rp-" + base + "-" + hex.EncodeToString(sum[:3])
}

// count is n of a thing: "1 secret", "3 secrets".
func count(n int, thing string) string {
	if n != 1 {
		thing += "s"
	}
	return fmt.Sprintf("%d %s", n, thing)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// sandboxTag is the image the launcher builds for container ID id.
func sandboxTag(id string) string { return "redactproxy-sandbox:" + id }

// containerID is assigned once per state directory and kept. One
// that can't be read is the one that the last launch wrote into its compose
// file, or a new one: each launch registers the project's secrets for the
// sandbox it starts, and nothing else goes by the ID.
func containerID(stateDir string) (string, error) {
	p := filepath.Join(stateDir, statedir.IDFile)
	if b, err := os.ReadFile(p); err == nil {
		if id := strings.TrimSpace(string(b)); idRE.MatchString(id) {
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	id := "rp-" + randomHex(6)
	if b, err := os.ReadFile(filepath.Join(stateDir, composeFile)); err == nil {
		id = cmp.Or(string(anyID.Find(b)), id)
	}
	return id, statedir.Write(p, []byte(id+"\n"), 0o600)
}

// anyID is a container ID in a text.
var anyID = regexp.MustCompile(`\brp-[0-9a-f]{12}\b`)

type docker struct {
	run     Runner
	project string
	files   []string
}

func (d docker) compose(ctx context.Context, env []string, args ...string) (string, error) {
	full := []string{"compose", "-p", d.project}
	for _, f := range d.files {
		full = append(full, "-f", f)
	}
	out, err := d.run(ctx, nil, env, "docker", append(full, args...)...)
	return strings.TrimSpace(string(out)), err
}

// down stops the sandbox after a failure (fail closed), with its volumes if
// they are of this launch.
func (d docker) down(volumes bool) error {
	args := []string{"-t", "5"}
	if volumes {
		args = append(args, "-v")
	}
	if out, err := d.takeDown(context.Background(), args...); err != nil {
		return errors.New(clean(lastLine(out, err)))
	}
	return nil
}

func selftestFailed(what string) error {
	return &Trouble{Cause: "the sandbox was stopped: it didn't pass its self-test: " + what, Fix: "start it once more; if it fails again, Docker doesn't keep the sandbox closed on this computer: don't use it here"}
}

// selftest runs the self-test in the sandbox container.
func (d docker) selftest(ctx context.Context, allowedURL, bridge string) ([]selftest.Result, error) {
	args := []string{"exec", "-T", "sandbox", "redactproxy-selftest", "selftest"}
	if allowedURL != "" {
		args = append(args, "-allowed-url", allowedURL)
	}
	if bridge != "" {
		args = append(args, "-bridge", bridge)
	}
	out, _ := d.compose(ctx, nil, args...) // a failed check exits non-zero; the results say which
	var results []selftest.Result
	for _, line := range strings.Split(out, "\n") {
		var r selftest.Result
		if json.Unmarshal([]byte(line), &r) == nil && r.Check != "" {
			results = append(results, r)
		}
	}
	if len(results) == 0 {
		return nil, selftestFailed("it didn't run: " + clean(lastLine(out, errors.New("no word"))))
	}
	var failed []string
	for _, r := range results {
		if r.Required && !r.OK {
			failed = append(failed, r.Check+" ("+r.Detail+")")
		}
	}
	if len(failed) > 0 {
		return results, selftestFailed(strings.Join(failed, ", "))
	}
	return results, nil
}

// checkDeclared reads a declared-secrets file as the proxy will
// (app.ParseDeclared), so a bad one fails before any container starts.
// An error never quotes the file's content.
func checkDeclared(f string) error {
	b, err := readNamed("the declared-secrets file", f)
	if err != nil {
		return err
	}
	if _, _, err := app.ParseDeclared(b); err != nil {
		return fmt.Errorf("launch: the declared-secrets file %s: %w", f, err)
	}
	return nil
}

// readNamed reads a file that the user named; what says what it is.
func readNamed(what, file string) ([]byte, error) {
	if !filepath.IsAbs(file) {
		return nil, fmt.Errorf("launch: %s %s must be an absolute path", what, file)
	}
	// Stat first: opening a FIFO would block.
	if fi, err := os.Stat(file); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("launch: %s %s is not a regular file", what, file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("launch: %s: %w", what, err)
	}
	return b, nil
}

// DefaultPolicy is the policy of a launch without -policy-file.
var DefaultPolicy = deploy.DefaultPolicy

// SplitList is a list with commas in between, without its empty places.
func SplitList(s string) []string {
	var out []string
	for _, d := range strings.Split(s, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}
