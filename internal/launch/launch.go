package launch

import (
	"bufio"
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
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/alarm"
	"redactproxy/internal/app"
	"redactproxy/internal/ca"
	"redactproxy/internal/console"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/egress"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/selftest"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/standin"
	"redactproxy/internal/statedir"
	"redactproxy/internal/store"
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
	// stopped is when the project's last sandbox was gone (Saved.Stopped).
	stopped time.Time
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
	stateDir string    // where "allow" is remembered (Saved)
	local    io.Closer // leads to the databases on this computer (database.Relay)
	ports    *localPorts
	network  *hostNetwork
	// What Watch has shown so far, for the next one: after is the last event,
	// quiet the last of the self-test's.
	watched      bool
	after, quiet uint64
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

// Launch starts the sandbox (§3): the settings of the project's earlier
// launches (Saved), the credential files the user lets it have
// (credentialFiles), the store key from the environment or the keystore, the
// scrub of the sandbox's environment and credential files (§9), the sandbox
// image with the CA (§12), both containers, the sandbox's routes, and the
// self-test. A failed self-test stops the containers again.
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
	ports := &localPorts{console: uint16(cfg.HostPort), open: map[uint16]bool{}}
	for _, e := range policy.Databases {
		ports.set(e, true)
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
		Files: sc.files, Dirs: cfg.dirs, SandboxEnv: sc.env, HostPort: cfg.HostPort, SandboxPassword: randomHex(24),
		ClaudeToken: sc.vendorMarkers["claude-agent"], AnthropicKey: sc.vendorMarkers["anthropic"], VendorUpstreams: cfg.VendorUpstreams,
		SSHKeys: cfg.SSHKeys, DeclaredFile: cfg.DeclaredFile, DeclaredDomains: cfg.DeclaredDomains, ProjectNames: strings.Join(cfg.names, ","),
		KubeAPIHosts: sc.kubeHosts, SandboxMemory: cfg.SandboxMemory, Network: *nw,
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
		ConsoleToken: randomHex(32), UIPassword: link.Password, dc: dc, stateDir: cfg.StateDir, network: nw}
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
	if len(policy.Passthrough) > 0 { // §12: no de-redaction, no response scanning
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
	if out, err := r.dc.up(ctx, keys, r.stateDir, d.Log); err != nil {
		// The proxy's log says why, and is gone once the containers are.
		log, _ := r.dc.compose(ctx, nil, "logs", "--no-color", "--tail", "50", "proxy")
		return d.failed(r.stateDir, "starting the containers", err, out, log)
	}
	// Only the proxy's first start knows them. A launch that ends before the user has
	// answered leaves them to the next.
	if all, err := r.databases(); err == nil && len(closedHere(all)) > 0 {
		saved.Unasked = closedHere(all)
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

// seq is the number of the proxy's last event; 0 if the console doesn't
// say.
func (r *Running) seq() uint64 {
	var s struct{ Seq uint64 }
	r.read(context.Background(), "status", &s)
	return s.Seq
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

// Watch prints the proxy's alarms and notices until ctx is done, and calls
// notify for each alarm and each request that waits for approval. It
// reconnects when the stream drops. A sandbox that is gone ends it too, with
// an error that says so: nothing would ever be printed here again. A second
// call goes on where the first one was.
func (r *Running) Watch(ctx context.Context, out io.Writer, notify func(alarm.Event)) error {
	hosts := &together{out: out}
	defer hosts.tell()
	out = hosts
	// The connections the gateway blocked before the console opened are
	// the self-test's, dialed on purpose: no news.
	if !r.watched {
		r.watched, r.quiet = true, r.seq()
	}
	var silent int
	var said string
	var flood bool
	for ctx.Err() == nil {
		resp, err := r.console(ctx, http.MethodGet, fmt.Sprintf("events?after=%d", r.after))
		if silent++; err == nil {
			sc := bufio.NewScanner(resp.Body)
			if resp.StatusCode == http.StatusOK {
				silent, said = 0, ""
			}
			for sc.Scan() {
				data, ok := strings.CutPrefix(sc.Text(), "data: ")
				if !ok {
					continue
				}
				var e alarm.Event
				if json.Unmarshal([]byte(data), &e) != nil {
					continue
				}
				r.after = e.Seq
				if e.Face == "gateway" && e.Seq <= r.quiet {
					continue
				}
				p := e.Approval
				if e.Allow != "" {
					hosts.add(e)
				} else if p == nil {
					fmt.Fprintln(out, Describe(e))
				} else if text := r.question(*p, &flood); text != "" {
					fmt.Fprintln(out, text)
				}
				if (e.Severity == alarm.Alarm || p != nil && p.Open <= atOnce) && notify != nil {
					notify(e)
				}
			}
			resp.Body.Close()
		}
		if silent >= 3 {
			why, gone := r.silence(ctx)
			if ctx.Err() == nil && gone {
				return errors.New(why)
			} else if ctx.Err() == nil && why != said {
				fmt.Fprintln(out, why)
				said = why
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(again):
		}
	}
	return nil
}

// again is how long the console waits before it asks for the events anew.
var again = 2 * time.Second

// silence is why the proxy doesn't answer its console, and whether it is
// gone for good.
func (r *Running) silence(ctx context.Context) (why string, gone bool) {
	out, err := r.dc.compose(ctx, nil, "ps", "-q", "proxy")
	switch {
	case err != nil:
		return "Docker doesn't answer, so the sandbox can't work: start Docker again. This window waits for it.", false
	case strings.TrimSpace(out) != "":
		return "The proxy doesn't answer at the moment. This window tries on.", false
	}
	log, _ := r.dc.compose(ctx, nil, "logs", "--no-color", "--tail", "50", "proxy")
	if why := proxyError(log); why != "" {
		return "the proxy stopped, and the sandbox with it: " + why, true
	}
	return "the sandbox was stopped, by Docker or from another window", true
}

// console calls the proxy's console.
func (r *Running) console(ctx context.Context, method, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d/__redactproxy/%s", r.HostPort, path), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.ConsoleToken)
	return http.DefaultClient.Do(req)
}

// read reads into v what the console has at path.
func (r *Running) read(ctx context.Context, path string, v any) error {
	resp, err := r.console(ctx, http.MethodGet, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the console says %s", resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// say calls the console and returns the answer's text, and whether the call
// did what was asked.
func (r *Running) say(method, path string) (string, bool) {
	resp, err := r.console(context.Background(), method, path)
	if err != nil {
		return err.Error(), false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return strings.TrimSpace(string(b)), resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent
}

// Commands is the console's help line. What was replaced without an event
// has no number: an address in a settings file.
const Commands = "You can type: list, approve N, deny N, show N, fp N (or show and fp with what stands in a value's place), allow HOST[:PORT], databases, deny HOST:PORT, resume, stop. Ctrl-C stops everything too."

// Command runs one console command the user typed. It returns what to
// print.
func (r *Running) Command(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	if len(f) == 2 && word(f[0]) == "deny" {
		if a, err := database.Parse(f[1]); err == nil {
			return r.closeDatabase(a)
		}
	}
	switch {
	case isAnswer(f):
		return r.answer(f)
	case f[0] == "databases" && len(f) == 1:
		return r.allDatabases()
	case f[0] == "list" && len(f) == 1:
		return strings.TrimSpace(r.questions() + r.alarms())
	case f[0] == "fp" && len(f) == 2:
		if body, ok := r.say(http.MethodPost, "exempt?"+valueQuery(f[1])); !ok {
			return clean(body)
		}
		return "that value is no longer treated as a secret: it is not hidden again, from the sandbox and the model either, and its markers stay as they are"
	case f[0] == "show" && (len(f) == 2 || len(f) == 3 && f[1] == "approval"):
		if len(f) == 3 {
			return r.show("approval=" + url.QueryEscape(f[2]))
		}
		return r.show(valueQuery(f[1]))
	case f[0] == "allow" && len(f) == 2:
		return r.allow(f[1])
	case f[0] == "resume" && len(f) == 1:
		if body, ok := r.say(http.MethodPost, "resume"); !ok {
			return clean(body)
		}
		return "resumed"
	case f[0] == "help" || f[0] == "?":
		return Commands
	case slices.Contains([]string{"list", "show", "fp", "allow", "resume", "databases"}, f[0]):
		return "\"" + f[0] + "\" is typed another way. " + Commands
	}
	return "\"" + clean(f[0]) + "\" is no command here. " + Commands
}

// valueQuery names a value in a query: an event's number, or a marker ID, a
// marker or a stand-in.
func valueQuery(s string) string {
	if _, err := strconv.ParseUint(s, 10, 64); err == nil && len(s) < marker.IDLen {
		return "n=" + s
	}
	return "id=" + url.QueryEscape(s)
}

// alarms is the second part of "list": the last events about values.
func (r *Running) alarms() string {
	var es []alarm.Event
	if r.read(context.Background(), "alarms", &es) != nil || len(es) == 0 {
		return ""
	}
	const last = 20
	head := "alarms and notices about values"
	if len(es) > last {
		head += fmt.Sprintf(" (the last %d of %d)", last, len(es))
		es = es[len(es)-last:]
	}
	var b strings.Builder
	b.WriteString(head + ":\n")
	for _, e := range es {
		b.WriteString(Describe(e) + "\n")
	}
	return b.String()
}

// show is the answer to "show", for the value that the query names.
func (r *Running) show(query string) string {
	body, ok := r.say(http.MethodGet, "value?"+query)
	var v console.Value
	if !ok || json.Unmarshal([]byte(body), &v) != nil {
		return clean(body)
	}
	// The value as it is, unless it could draw on the terminal.
	if strings.ContainsFunc(v.Value, func(c rune) bool { return !unicode.IsPrint(c) }) {
		v.Value = strconv.Quote(v.Value)
	}
	return "a " + clean(v.Type) + " value, " + clean(v.Origin) + ":\n" + v.Value
}

// allow is the answer to "allow", for the entry as it was typed.
func (r *Running) allow(typed string) string {
	body, ok := r.say(http.MethodPost, "allow?entry="+url.QueryEscape(typed))
	if !ok {
		return "not allowed: " + clean(body)
	}
	// The launcher opens what the user typed, and nothing that the proxy says instead.
	a, _ := database.Parse(typed)
	if s := (database.State{}); json.Unmarshal([]byte(body), &s) == nil && s.Open {
		if s.Address != a {
			return "not allowed: the proxy answered for another address"
		}
		return r.openDatabase(s)
	}
	// The proxy took the entry: it is a valid one.
	entry := strings.ToLower(typed)
	if err := rememberAllow(r.stateDir, entry); err != nil {
		why := clean(err.Error())
		if t, ok := Full(err).(*Trouble); ok {
			why = t.Cause
		}
		return fmt.Sprintf("the sandbox may now reach %s, until the sandbox stops: it could not be remembered (%s). "+
			"To keep it, add %q to \"allow\" in your policy file.", entry, why, entry)
	}
	return fmt.Sprintf("the sandbox may now reach %s. It is remembered for this project's next launches (launch -forget drops it).", entry)
}

// clean is text for the console that may hold the sandbox's: a path, a
// host. Nothing in it moves the cursor or starts a line, and it is cut to
// a length.
func clean(s string) string { return cleanTo(200, s) }

// own is that length for a sentence of the proxy's own that has a host in it twice.
const own = 700

func cleanTo(max int, s string) string {
	cut := false
	if len(s) > max {
		s, cut = s[:max], true
	}
	s = strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return '?'
		}
		return c
	}, s)
	if cut {
		s += "…"
	}
	return s
}

// Describe is one line for the console: when, what happened, what kind of
// value it is about and where that was first found, where it happened,
// what the proxy did, and what the user can type. It never holds a value.
func Describe(e alarm.Event) string {
	if e.Approval != nil {
		return console.Notice(*e.Approval)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %-6s", e.Time.Local().Format("15:04:05"), strings.ToUpper(string(e.Severity)))
	if e.MarkerID != "" {
		fmt.Fprintf(&b, " #%d", e.Seq)
	}
	fmt.Fprintf(&b, " [%s] %s", clean(e.Face), clean(e.Kind))
	if e.Type != "" {
		b.WriteString(": a " + clean(e.Type) + " value")
		if e.Origin != "" {
			b.WriteString(", " + clean(e.Origin))
		}
	}
	for _, kv := range [][2]string{{"path", e.Path}, {"destination", e.Dest}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "; %s=%s", kv[0], gateway.Quiet(clean(kv[1])))
		}
	}
	if e.Detail != "" {
		b.WriteString("; " + gateway.Quiet(clean(e.Detail)))
	}
	if e.Count > 1 {
		fmt.Fprintf(&b, "; %d times", e.Count)
	}
	switch {
	case e.MarkerID == "":
	case e.OfMarker:
		fmt.Fprintf(&b, ". \"show %d\" prints the value (marker %s)", e.Seq, clean(e.MarkerID))
	case e.TooLarge:
		fmt.Fprintf(&b, ". It is too large to show; \"fp %d\" says it is no secret (ID %s)", e.Seq, clean(e.MarkerID))
	default:
		fmt.Fprintf(&b, ". \"show %d\" prints the value, \"fp %d\" says it is no secret (marker %s)", e.Seq, e.Seq, clean(e.MarkerID))
	}
	return b.String()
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
	// Without a policy file: the public package registries, and what GitHub
	// gives to everybody.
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

// containerID is assigned once per state directory and kept (D-57, D-76). One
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

type scrubbed struct {
	files         map[string]string // sandbox path → scrubbed copy of a credential file
	env           []string
	vendorKeys    map[string]string // vendor ID → real key, for the proxy
	vendorMarkers map[string]string // vendor ID → its key's marker, for the sandbox
	upstreamCAs   []string          // PEM: the CAs of the clusters in mounted kubeconfigs
	kubeHosts     []string          // the servers of mounted kubeconfigs: Kubernetes API hosts
}

// scrubAll scrubs what the sandbox gets besides the projection (§9):
// credential files become fresh copies, and its environment is scrubbed.
// A client certificate and its key in a credential file become a stand-in
// pair authority signs (scrub.Standins); the workspace gets none. The
// workspace itself is the proxy's to project.
func scrubAll(cfg Config, key []byte, id string, authority *ca.CA, getenv func(string) string, log io.Writer) (scrubbed, error) {
	sc := scrubbed{vendorKeys: map[string]string{}, vendorMarkers: map[string]string{}, files: map[string]string{}}
	st, err := store.Open(filepath.Join(cfg.StateDir, storeFile), key, id)
	if err != nil {
		return sc, err
	}
	if err := standin.Check(st); err != nil {
		return sc, err
	}
	cfg.stopped = st.SandboxGone(cfg.stopped)
	// What an earlier launch mounted says nothing about this one: a signing
	// key is a mounted file's only by the files below.
	st.ResetMounted()
	if err := app.HideKey(st, key); err != nil {
		return sc, err
	}
	// The vendors' keys: the proxy gets them, the sandbox their markers.
	for _, v := range vendor.Vendors {
		k := strings.TrimSpace(getenv(v.Env))
		if k == "" {
			continue
		}
		mk, err := vendor.BindKey(st, v.ID, k)
		if err != nil {
			return sc, err
		}
		sc.vendorKeys[v.ID], sc.vendorMarkers[v.ID] = k, mk
	}
	if err := cfg.registerFound(st); err != nil {
		return sc, err
	}
	eng := detect.New(st, detect.Config{DeclaredDomains: SplitList(cfg.DeclaredDomains), ProjectNames: cfg.names, Paranoid: cfg.Paranoid, Also: cfg.also})
	tellKeys(log, eng, st, cfg.discovered)
	copies, err := cfg.scrubFiles(&sc, st, eng, authority, log)
	if err != nil {
		return sc, err
	}
	if sc.env, err = cfg.environment(getenv, log); err != nil {
		return sc, err
	}
	if sc.env, err = scrub.Env(sc.env, eng); err != nil {
		return sc, err
	}
	if copies > 0 || len(sc.env) > 0 {
		fmt.Fprintf(log, "The sandbox gets %s and %s, with stand-ins for their secrets.\n", count(copies, "credential file"), count(len(sc.env), "variable"))
	}
	return sc, st.Flush()
}

// registerFound puts the values that the user declared, and those that discover
// found, into the store.
func (cfg Config) registerFound(st *store.Store) error {
	// Declared values are secrets in the sandbox's copies too, as the
	// proxy registers them when it starts (app.ParseDeclared, checked).
	var declared []string
	if cfg.DeclaredFile != "" {
		b, err := os.ReadFile(cfg.DeclaredFile)
		if err != nil {
			return err
		}
		if declared, _, err = app.ParseDeclared(b); err != nil {
			return fmt.Errorf("launch: the declared-secrets file: %w", err)
		}
		for _, v := range declared {
			if _, err := st.Register(v, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
				return err
			}
		}
	}
	// So are the values discover found where their place says what they
	// are: they go into the store and nowhere else. A declared value is
	// matched wherever its bytes are, which a value of four or five
	// characters must not be: that one is registered as a password, and
	// so matched as a whole token (detect's rule on short values). Its
	// origin is the file it was found in: the console says so, and the
	// user may say there that it is no secret ("fp"), which holds for the
	// launches after. What they declared by hand as well stays declared. An
	// address (SMTP_AUTH_USER) is the token a secret file's line makes it,
	// which has an address for a stand-in.
	for _, f := range cfg.discovered {
		if slices.Contains(declared, f.Value) || st.Exempted(f.Value) {
			continue
		}
		t := marker.Declared
		if detect.TokenOnly(f.Value) {
			t = marker.Password
		} else if detect.IsAddress(f.Key, f.Value) {
			t = marker.Token
		}
		if _, err := st.Register(f.Value, t, store.Origin{Source: store.SourceFile, Ref: f.Source, Rule: "discover", Key: f.Key, Changed: cfg.changed(f.Source)}); err != nil {
			return err
		}
	}
	return nil
}

// scrubFiles writes the sandbox's copies of the credential files, says in sc
// where they are and what the proxy has to know of them, and returns how many
// there are.
func (cfg Config) scrubFiles(sc *scrubbed, st *store.Store, eng *detect.Engine, authority *ca.CA, log io.Writer) (int, error) {
	mounts := filepath.Join(cfg.StateDir, "mounts")
	if err := os.RemoveAll(mounts); err != nil { // copies from an earlier launch
		return 0, err
	}
	standins := &scrub.Standins{CA: authority, Store: st}
	targets := slices.Sorted(maps.Keys(cfg.Mounts))
	// A certificate and its key in files of their own pair up too.
	for _, target := range targets {
		if b, err := os.ReadFile(cfg.Mounts[target]); err == nil {
			if b, err = scrub.File(target, b, eng); err == nil {
				standins.Peers = append(standins.Peers, string(b))
			}
		}
	}
	copies := map[string][]byte{}
	standinKeys := map[string]string{} // stand-in key PEM → the mount it went to
	for i, target := range targets {
		b, placed, err := cfg.scrubFile(target, sc, st, eng, standins, log)
		if err != nil {
			return 0, err
		}
		for _, p := range placed {
			standinKeys[strings.TrimSuffix(p.KeyPEM, "\n")] = target
		}
		name := strconv.Itoa(i) + "-" + path.Base(target)
		copies[name], sc.files[target] = b, filepath.Join(mounts, name)
	}
	if cfg.SSHKnownHosts != "" {
		if _, ok := cfg.Mounts[knownHostsFile]; ok {
			return 0, fmt.Errorf("launch: -mount on %s and -ssh-known-hosts", knownHostsFile)
		}
		b, err := os.ReadFile(cfg.SSHKnownHosts)
		if err != nil {
			return 0, err
		}
		if b, err = knownHostsCopy(b, eng); err != nil {
			return 0, err
		}
		copies["ssh_known_hosts"], sc.files[knownHostsFile] = b, filepath.Join(mounts, "ssh_known_hosts")
	}
	if err := scrub.WriteOverlay(mounts, copies); err != nil {
		return 0, err
	}
	// A stand-in key is useless outside, but a key the sandbox holds: what
	// the agent shows of it is redacted as any key. Registered once the
	// copies are written, so they keep it.
	for k, target := range standinKeys {
		if _, err := st.Register(k, marker.PrivateKey, store.Origin{Source: store.SourceFile, Ref: target, Rule: "standin", InSandbox: true}); err != nil {
			return 0, err
		}
	}
	return len(copies), nil
}

// scrubFile is the sandbox's copy of the credential file mounted at target,
// and the stand-in pairs that were placed in it.
func (cfg Config) scrubFile(target string, sc *scrubbed, st *store.Store, eng *detect.Engine, standins *scrub.Standins, log io.Writer) ([]byte, []store.Standin, error) {
	file := cfg.Mounts[target]
	real, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	if slices.Contains(cfg.currentContext, target) {
		var ok bool
		if real, _, _, ok = kubeCurrentContext(real); !ok {
			return nil, nil, fmt.Errorf("launch: %s: the current context can't be told from the others", file)
		}
	}
	b, err := scrub.File(target, real, eng)
	if err != nil {
		return nil, nil, fmt.Errorf("launch: %s can't be searched for secrets, and the sandbox may not have it as it is: %w", file, err)
	}
	text, placed, err := standins.Apply(string(b))
	if err != nil {
		return nil, nil, err
	}
	// A credential that names its destination is bound to it (§6).
	fsproj.BindCredentials(st, eng, target, string(real))
	// A stand-in goes unasked only where this file binds the real key.
	for _, sd := range placed {
		sd.Hosts = nil
		for _, bd := range st.Bindings(sd.Key) {
			if bd.Ref == target && bd.Position == "auth" && !slices.Contains(sd.Hosts, bd.Host) {
				sd.Hosts = append(sd.Hosts, bd.Host)
			}
		}
		st.AddStandin(sd)
	}
	// A key that signs assertions (a service account's, a GitHub App's)
	// goes as a stand-in the sandbox signs with; the proxy signs again
	// with the real key. A file that names its host (a service
	// account's) binds its values to it: there the key signs unasked,
	// and the file's other values go back in what it signs. Any other
	// key signs by the user's approval.
	if hosts, ok := egress.SigningKey(real); ok && len(placed) == 0 {
		for _, m := range standin.FindAll(st, text) {
			for _, h := range hosts {
				st.Bind(m.ID, store.Binding{Host: h, Position: egress.PosSign.String(), Ref: target})
			}
		}
		if text, err = standins.Data(text); err != nil {
			return nil, nil, err
		}
	}
	if !isKubeconfig(real) {
		return []byte(text), placed, nil
	}
	b, cas, dropped := kubeSandboxCopy([]byte(text), real, placed)
	sc.upstreamCAs = append(sc.upstreamCAs, cas...)
	for _, h := range fsproj.KubeServers(string(real)) {
		sc.kubeHosts = addHost(sc.kubeHosts, h)
	}
	fmt.Fprintf(log, "%s: the sandbox's copy goes without %d CA and client-certificate fields (stand-ins stay); the proxy checks the clusters' CAs\n", target, dropped)
	return b, placed, nil
}

// environment is what the user gives the sandbox of variables, unscrubbed: the
// lines of -env-file, and the launcher's own that -env names.
func (cfg Config) environment(getenv func(string) string, log io.Writer) (env []string, err error) {
	if cfg.EnvFile != "" {
		b, err := os.ReadFile(cfg.EnvFile)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				env = append(env, line)
			}
		}
	}
	for _, name := range cfg.Env {
		if v := getenv(name); v != "" {
			env = append(env, name+"="+v)
		} else {
			fmt.Fprintf(log, "warning: -env %s: not set in the launcher's environment\n", name)
		}
	}
	return env, nil
}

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

// DefaultPolicy is the policy of a launch without -policy-file: the public
// package registries, hosts of fonts and libraries for downloads, and GitHub
// for downloads without a login
// (deploy/default-policy.json).
const DefaultPolicy = `{
  "mode": "default",
  "allow": [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "nodejs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "rubygems.org",
    "index.rubygems.org",
    "repo.hex.pm",
    "builds.hex.pm",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "plugins.gradle.org",
    "services.gradle.org",
    "downloads.gradle.org",
    "plugins-artifacts.gradle.org",
    "api.nuget.org",
    "repo.packagist.org",
    "binaries.prisma.sh"
  ],
  "downloads": [
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "fonts.bunny.net",
    "cdn.jsdelivr.net",
    "api.cdnjs.com",
    "cdn.sheetjs.com",
    "registry.npmjs.com",
    "packagist.org"
  ],
  "passthrough": [],
  "registries": ["services.gradle.org", "downloads.gradle.org", "plugins-artifacts.gradle.org"],
  "data_hosts": [],
  "public_github": true
}
`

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

// tellKeys says which of the values found have a stand-in that looks like a key too: who
// sees it in the sandbox must not take it for a leak.
func tellKeys(log io.Writer, eng *detect.Engine, st *store.Store, found []discover.Finding) {
	var names []string
	for _, f := range found {
		e, ok := st.Find(f.Value)
		if !ok {
			continue
		}
		if _, ok = eng.KeyStandin(e.ID); ok && !slices.Contains(names, clean(f.Key)) {
			names = append(names, clean(f.Key))
		}
	}
	if len(names) == 0 {
		return
	}
	const most = 10
	more := ""
	if len(names) > most {
		more, names = fmt.Sprintf(" and %d more", len(names)-most), names[:most]
	}
	fmt.Fprintf(log, "These are keys, and programs check a key's form: %s%s. In the sandbox a key that begins with %q is a stand-in, not yours.\n",
		strings.Join(names, ", "), more, standin.KeyHead)
}

// discover finds the workspace's secrets where their place says what they
// are (internal/discover), and a kubectl context's if the user named one.
// They are declared values: matched exactly wherever they show up. Only
// their count is printed, and the store is the only place they are kept.
// A value under five characters would match widely and is left to the
// detectors.
func (cfg Config) discover(ctx context.Context, d Deps) ([]discover.Finding, error) {
	found, err := d.search(cfg.Workspace, "", cfg.Paranoid)
	if err != nil {
		return nil, err
	}
	if cfg.KubeContext != "" {
		if d.Kubectl == nil {
			return nil, errors.New("launch: -kube-context needs kubectl")
		}
		k, err := discover.Kube(ctx, d.Kubectl, cfg.KubeContext)
		if err != nil {
			return nil, err
		}
		found = append(found, k...)
	}
	more, moreNames, err := cfg.discoverDirs(d)
	if err != nil {
		return nil, err
	}
	found = append(found, more...)
	var values []discover.Finding
	seen := map[string]bool{}
	short := 0
	for _, f := range found {
		if _, _, err := detect.ValidateDeclared([]string{f.Value}); err != nil {
			continue
		} else if utf8.RuneCountInString(f.Value) < 4 {
			short++
		} else if !seen[f.Value] {
			seen[f.Value], values = true, append(values, f)
		}
	}
	if len(values) == 0 {
		fmt.Fprintln(d.Log, "No secrets found in the project's settings files.")
	} else {
		fmt.Fprintf(d.Log, "Found %s in the project's settings files: the agent gets stand-ins.\n", count(len(values), "secret"))
	}
	if short > 0 {
		fmt.Fprintf(d.Log, "Values shorter than four characters stay as they are, they would match everywhere: %d.\n", short)
	}
	if dirs := installed(cfg.Workspace); len(dirs) > 0 {
		fmt.Fprintf(d.Log, "Not shared: %s. The agent installs its own in the sandbox, the first time; they stay there.\n", strings.Join(dirs, " and "))
	}
	if n := repositories(cfg.Workspace); n > 0 {
		fmt.Fprintf(d.Log, "git doesn't work inside the repositories in this folder (%d). To work on one: %s.\n", n, inOne)
	}
	names, err := discover.Names(cfg.Workspace)
	if err != nil {
		return nil, err
	}
	for _, n := range append(names, moreNames...) {
		fmt.Fprintf(d.Log, "warning: the agent sees this file name as it is, and the model can't name it back once redacted: %s\n", n)
	}
	return values, nil
}
