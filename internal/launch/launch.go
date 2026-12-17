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
	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/egress"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/selftest"
	"redactproxy/internal/sshagent"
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
	Mounts      map[string]string // credential files: sandbox path → host path; the sandbox gets scrubbed copies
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
	// image, after the launcher's own (SandboxDockerfile): more tools.
	SandboxDockerfile string
	// Given names the flags the command line set: the settings it left
	// out come from the project's saved launch (Saved). Forget drops that
	// first.
	Given  map[string]bool
	Forget bool
	// currentContext are the mounts that are the user's own kubeconfig,
	// found in the home directory: the sandbox gets its current context
	// only.
	currentContext []string
	// discovered are the values discover found, each once, with the
	// place it was first found in, for the store.
	discovered []discover.Finding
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
	// Home is the user's home directory, where the launcher looks for
	// credential files to offer (Detect); "": it doesn't look.
	Home string
	// Confirm asks the user a yes-or-no question in the terminal; nil:
	// nothing that needs a yes is done.
	Confirm func(question string) bool
	// Kubectl runs kubectl for Config.KubeContext, its standard output
	// only.
	Kubectl discover.Runner
	// Terminal: Log is a terminal, the wait for the containers is one
	// line redrawn in place.
	Terminal bool
}

// Running describes a started sandbox.
type Running struct {
	Project      string
	ComposeFile  string
	HostPort     int
	ConsoleToken string
	UIPassword   string // the TUI's, or the editor's link's
	Results      []selftest.Result
	dc           docker
	stateDir     string // where "allow" is remembered (Saved)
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
	return filepath.Join(home, ".redactproxy", projectName(workspace)), nil
}

// Launch starts the sandbox (§3): the settings of the project's earlier
// launches (Saved), the credential files the user lets it have
// (credentialFiles), the store key from the environment or the keystore, the
// scrub of the sandbox's environment and credential files (§9), the sandbox
// image with the CA (§12), both containers, the sandbox's routes, and the
// self-test. A failed self-test stops the containers again.
func Launch(ctx context.Context, cfg Config, d Deps) (*Running, error) {
	project := projectName(cfg.Workspace)
	if cfg.StateDir == "" {
		var err error
		if cfg.StateDir, err = StateDir(cfg.Workspace); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	dc := docker{run: d.Run, project: project}
	// The store has one writer: a running proxy owns it, and the files of
	// the state directory it has mounted.
	if out, err := dc.compose(ctx, nil, "ps", "-q"); err != nil {
		return nil, fmt.Errorf("launch: docker compose: %v: %s", err, out)
	} else if strings.TrimSpace(out) != "" {
		return nil, fmt.Errorf("launch: %s is already running; stop it with: docker compose -p %s down", project, project)
	}
	saved, err := remember(&cfg)
	if err != nil {
		return nil, err
	}
	if cfg.HostPort == 0 {
		cfg.HostPort = 7100
	}
	a, ok := agents[cmp.Or(cfg.Agent, "opencode")]
	if !ok {
		return nil, fmt.Errorf("launch: -agent %s: the agents are opencode and claude", cfg.Agent)
	}
	if cfg.SandboxBase == "" {
		cfg.SandboxBase = a.base
	}
	policy, err := cfg.check()
	if err != nil {
		return nil, err
	}
	if len(a.keys) > 0 && !slices.ContainsFunc(a.keys, func(k string) bool { return strings.TrimSpace(d.Getenv(k)) != "" }) {
		return nil, fmt.Errorf("launch: %s needs its key in this environment: set %s", a.name, strings.Join(a.keys, " or "))
	}
	if w := openCodeWarning(ctx, d.Run, cfg.SandboxBase); w != "" && !a.acp {
		fmt.Fprintln(d.Log, w)
	}
	extra, err := sandboxExtra(cfg.SandboxDockerfile)
	if err != nil {
		return nil, err
	}
	if err := saved.save(cfg.StateDir); err != nil {
		return nil, err
	}
	// Nothing is added to the user's policy but what they said yes to.
	allow, err := cfg.credentialFiles(d, policy, &saved)
	if err != nil {
		return nil, err
	}
	// And the entries they typed on the console of an earlier launch.
	if parsed, err := gateway.ParsePolicy(policy); err == nil {
		for _, e := range saved.Allow {
			if _, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{e}}); err != nil {
				fmt.Fprintf(d.Log, "warning: a remembered allow entry is left out: %v\n", err)
			} else if !allowed(parsed, e) {
				allow = addHost(allow, e)
			}
		}
	}
	policy.Allow = append(policy.Allow, allow...)
	if cfg.PolicyFile == "" || len(allow) > 0 {
		b, err := json.MarshalIndent(policy, "", "  ")
		if err != nil {
			return nil, err
		}
		cfg.PolicyFile = filepath.Join(cfg.StateDir, "policy.json")
		if err := os.WriteFile(cfg.PolicyFile, b, 0o644); err != nil {
			return nil, err
		}
	}
	key, err := storeKey(d.Getenv, d.Keys)
	if err != nil {
		return nil, err
	}
	id, err := containerID(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	authority, err := ca.LoadOrCreate(filepath.Join(cfg.StateDir, "ca.bin"), key)
	if err != nil {
		return nil, err
	}
	// Before the proxy starts, the launcher is the store's only user.
	scrubStart := time.Now()
	found, err := cfg.discover(ctx, d)
	if err != nil {
		return nil, err
	}
	cfg.discovered = found
	sc, err := scrubAll(cfg, key, id, authority, d.Getenv, d.Log)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(d.Log, "secrets scrubbed (%s)\n", took(time.Since(scrubStart)))
	sandboxImage := sandboxTag(id)
	fmt.Fprintf(d.Log, "building %s\n", sandboxImage)
	buildStart := time.Now()
	uid, gid := os.Getuid(), os.Getgid()
	if err := BuildSandbox(ctx, d.Run, sandboxImage, cfg.SandboxBase, cfg.ProxyImage, a.start, authority.CertPEM(), uid, gid, gitHosts(policy.Allow), extra); err != nil {
		return nil, err
	}
	fmt.Fprintf(d.Log, "image built (%s)\n", took(time.Since(buildStart)))
	// The vendors with a key go through the vendor face, the key as its
	// marker. Listing the others would let OpenCode pick one by default.
	providers := map[string]any{}
	for _, v := range vendor.Vendors {
		mk := sc.vendorMarkers[v.ID]
		switch {
		case mk == "":
		case v.ID == "claude-agent":
			// Claude Code takes the token from its environment
			// (Project.ClaudeToken) and the base URL from the provider.
			providers[v.ID] = map[string]any{"settings": map[string]any{"baseURL": VendorBase(v.ID, v.BasePath)}}
		default:
			providers[v.ID] = map[string]any{"settings": map[string]any{"baseURL": VendorBase(v.ID, v.BasePath), "apiKey": mk}}
		}
	}
	if len(sc.vendorMarkers) == 0 {
		fmt.Fprintln(d.Log, "warning: no LLM vendor key in the environment (ANTHROPIC_API_KEY, CLAUDE_CODE_OAUTH_TOKEN, OPENAI_API_KEY, ...)")
	}
	oc, err := OpenCodeConfig(providers)
	if err != nil {
		return nil, err
	}
	// The password of the agent's face on the host listener is kept for
	// who connects there: the TUI's in a file to read it from, the
	// editor's in the link "redactproxy acp" reads. A launch leaves no
	// link of an earlier one behind.
	sandboxPassword, uiPassword := randomHex(24), randomHex(24)
	link := Link{Port: cfg.HostPort, Password: uiPassword, Workspace: cfg.Workspace}
	kept, name, faceEnv := []byte(uiPassword+"\n"), uiPasswordFile, UIPasswordEnv
	if err := os.Remove(filepath.Join(cfg.StateDir, linkFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if a.acp {
		if kept, err = json.Marshal(link); err != nil {
			return nil, err
		}
		name, faceEnv = linkFile, ACPPasswordEnv
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, name), kept, 0o600); err != nil {
		return nil, err
	}
	// The proxy trusts the given CAs and the clusters' from kubeconfigs.
	upstreamCA := cfg.UpstreamCA
	if len(sc.upstreamCAs) > 0 {
		var bundle []byte
		if upstreamCA != "" {
			if bundle, err = os.ReadFile(upstreamCA); err != nil {
				return nil, err
			}
			bundle = append(bundle, '\n')
		}
		bundle = append(bundle, strings.Join(sc.upstreamCAs, "\n")...)
		upstreamCA = filepath.Join(cfg.StateDir, "upstream-ca.pem")
		if err := os.WriteFile(upstreamCA, bundle, 0o644); err != nil {
			return nil, err
		}
	}
	// A repository's git runs in the proxy, as the host's committer.
	git, gitName, gitEmail := false, "", ""
	if fi, err := os.Stat(filepath.Join(cfg.Workspace, ".git")); err == nil && fi.IsDir() {
		git = true
		gitName, gitEmail = gitConfig(ctx, d.Run, cfg.Workspace, "user.name"), gitConfig(ctx, d.Run, cfg.Workspace, "user.email")
	}
	gitKnownHosts := ""
	if git && cfg.SSHKnownHosts != "" {
		if gitKnownHosts, err = filepath.Abs(cfg.SSHKnownHosts); err != nil {
			return nil, err
		}
	}
	compose, err := Project{
		Name: project, ContainerID: id, ProxyImage: cfg.ProxyImage, SandboxImage: sandboxImage, Agent: cfg.Agent,
		StateDir: cfg.StateDir, UID: uid, GID: gid, PolicyFile: cfg.PolicyFile, Workspace: cfg.Workspace,
		Files: sc.files, SandboxEnv: sc.env, HostPort: cfg.HostPort, OpenCode: oc, SandboxPassword: sandboxPassword, ClaudeToken: sc.vendorMarkers["claude-agent"], AnthropicKey: sc.vendorMarkers["anthropic"], VendorUpstreams: cfg.VendorUpstreams, UpstreamCA: upstreamCA,
		SSHKeys: cfg.SSHKeys, DeclaredFile: cfg.DeclaredFile, DeclaredDomains: cfg.DeclaredDomains, KubeAPIHosts: sc.kubeHosts,
		Git: git, GitUserName: gitName, GitUserEmail: gitEmail, GitKnownHosts: gitKnownHosts,
	}.Compose()
	if err != nil {
		return nil, err
	}
	file := filepath.Join(cfg.StateDir, "compose.json")
	if err := os.WriteFile(file, compose, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, resolvFile), []byte(ResolvConf), 0o644); err != nil {
		return nil, err
	}
	dc.files = append([]string{file}, cfg.Extra...)
	// An earlier launch's progress would show as this one's.
	progress := filepath.Join(cfg.StateDir, progressFile)
	if err := os.Remove(progress); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	token := randomHex(32)
	fmt.Fprintf(d.Log, "starting %s\n", project)
	vendorKeys, err := json.Marshal(sc.vendorKeys)
	if err != nil {
		return nil, err
	}
	keys := []string{StoreKeyEnv + "=" + hex.EncodeToString(key), ConsoleTokenEnv + "=" + token, VendorKeysEnv + "=" + string(vendorKeys),
		faceEnv + "=" + uiPassword, SandboxPassEnv + "=" + sandboxPassword}
	upStart, every := time.Now(), plainEvery
	if d.Terminal {
		every = ttyEvery
	}
	stopProgress := showProgress(d.Log, d.Terminal, progress, every)
	out, err := dc.compose(ctx, keys, "up", "-d", "--wait", "--wait-timeout", "600")
	stopProgress()
	if err != nil {
		// The proxy's log says why, and is gone once the containers are.
		log, _ := dc.compose(ctx, nil, "logs", "--no-color", "--tail", "20", "proxy")
		dc.down()
		return nil, fmt.Errorf("launch: starting the containers: %v: %s\nproxy log:\n%s", err, out, log)
	}
	fmt.Fprintf(d.Log, "containers up (%s)\n", took(time.Since(upStart)))
	// The sandbox's routes: everything goes to the proxy (docs/network.md).
	// The agent's server is already up, but nothing reaches it from outside
	// before the proxy does, and it has no route out until now.
	routesStart := time.Now()
	if out, err := dc.compose(ctx, nil, "run", "--rm", "--no-deps", "-T", "routes"); err != nil {
		dc.down()
		return nil, fmt.Errorf("launch: setting the sandbox's routes: %v: %s", err, out)
	}
	fmt.Fprintf(d.Log, "routes set (%s)\n", took(time.Since(routesStart)))
	testStart := time.Now()
	bridge := ""
	if a.acp {
		bridge = fmt.Sprintf("127.0.0.1:%d", sandboxPort)
	}
	results, err := dc.selftest(ctx, cfg.AllowedURL, bridge)
	if a.acp && err == nil {
		// From here, as an editor would: the agent answers.
		actx, cancel := context.WithTimeout(ctx, time.Minute)
		r := announces(actx, link)
		cancel()
		if results = append(results, r); !r.OK {
			err = fmt.Errorf("launch: self-test failed, containers stopped: %s (%s)", r.Check, r.Detail)
		}
	}
	if err != nil {
		dc.down()
		return nil, err
	}
	fmt.Fprintf(d.Log, "self-test (%s)\n", took(time.Since(testStart)))
	for _, r := range results {
		fmt.Fprintf(d.Log, "  %-17s %s\n", r.Check, status(r))
	}
	if len(policy.Passthrough) > 0 { // §12: no de-redaction, no response scanning
		fmt.Fprintf(d.Log, "not inspected (passed through): %s\n", strings.Join(policy.Passthrough, ", "))
	}
	fmt.Fprintln(d.Log, a.ready(cfg.Workspace, cfg.StateDir, cfg.HostPort))
	return &Running{Project: project, ComposeFile: file, HostPort: cfg.HostPort, ConsoleToken: token, UIPassword: uiPassword, Results: results, dc: dc,
		stateDir: cfg.StateDir}, nil
}

// seq is the number of the proxy's last event; 0 if the console doesn't
// say.
func (r *Running) seq() uint64 {
	resp, err := r.console(http.MethodGet, "status")
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	var s struct{ Seq uint64 }
	json.NewDecoder(resp.Body).Decode(&s)
	return s.Seq
}

var versionRE = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)

// openCodeWarning is a line for the user when this machine's OpenCode, the
// TUI, is not the version the sandbox's image is tagged with: the UI face
// knows that version's requests and refuses any other's. "" when they are
// the same, or when either is not known: no OpenCode here, an answer that
// is no version, or a base image of the user's own naming.
func openCodeWarning(ctx context.Context, run Runner, sandboxBase string) string {
	i := strings.LastIndexByte(sandboxBase, ':')
	if i < 0 || versionRE.FindString(sandboxBase[i+1:]) != sandboxBase[i+1:] {
		return ""
	}
	want := sandboxBase[i+1:]
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := run(ctx, nil, nil, "opencode", "--version")
	have := versionRE.FindString(string(out))
	if err != nil || have == "" || have == want {
		return ""
	}
	return fmt.Sprintf("warning: OpenCode on this machine is %s, the sandbox's is %s: the TUI may ask for what the proxy refuses (403 in the proxy's log). "+
		"Install OpenCode %s here, or build a sandbox base of your version (deploy/opencode.Dockerfile) and pass it with -sandbox-base.", have, want, want)
}

// Down stops the sandbox. The projection and the sandbox's home stay.
func (r *Running) Down() error {
	_, err := r.dc.compose(context.Background(), nil, "down", "-t", "10")
	return err
}

// Reset removes a sandbox's containers, volumes, image and state directory:
// what was kept in marker form under a store key that is gone.
func Reset(ctx context.Context, workspace, stateDir string, d Deps) error {
	project := projectName(workspace)
	if stateDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		stateDir = filepath.Join(home, ".redactproxy", project)
	}
	dc := docker{run: d.Run, project: project}
	if out, err := dc.compose(ctx, nil, "down", "-v", "-t", "5"); err != nil {
		return fmt.Errorf("launch: docker compose down: %v: %s", err, out)
	}
	// The image the launcher built is named after the state's container ID.
	if b, err := os.ReadFile(filepath.Join(stateDir, "container-id")); err == nil {
		if id := strings.TrimSpace(string(b)); idRE.MatchString(id) {
			out, err := d.Run(ctx, nil, nil, "docker", "image", "rm", sandboxTag(id))
			if err != nil && !strings.Contains(strings.ToLower(string(out)), "no such image") {
				return fmt.Errorf("launch: docker image rm: %v: %s", err, out)
			}
		}
	}
	return os.RemoveAll(stateDir)
}

// Watch prints the proxy's alarms and notices until ctx is done, and calls
// notify for each alarm and each request that waits for approval. It
// reconnects when the stream drops.
func (r *Running) Watch(ctx context.Context, out io.Writer, notify func(alarm.Event)) {
	// The connections the gateway blocked before the console opened are
	// the self-test's, dialed on purpose: no news.
	quiet := r.seq()
	var after uint64
	for ctx.Err() == nil {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("http://127.0.0.1:%d/__redactproxy/events?after=%d", r.HostPort, after), nil)
		req.Header.Set("Authorization", "Bearer "+r.ConsoleToken)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				data, ok := strings.CutPrefix(sc.Text(), "data: ")
				if !ok {
					continue
				}
				var e alarm.Event
				if json.Unmarshal([]byte(data), &e) != nil {
					continue
				}
				after = e.Seq
				if e.Face == "gateway" && e.Seq <= quiet {
					continue
				}
				fmt.Fprintln(out, Describe(e))
				if (e.Severity == alarm.Alarm || e.Approval != nil) && notify != nil {
					notify(e)
				}
			}
			resp.Body.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

// console calls the proxy's console.
func (r *Running) console(method, path string) (*http.Response, error) {
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d/__redactproxy/%s", r.HostPort, path), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.ConsoleToken)
	return http.DefaultClient.Do(req)
}

// Commands is the console's help line.
const Commands = "commands: list, approve N, deny N, show N, fp N, allow HOST[:PORT], allow #N, show #N, resume (Ctrl-C stops the sandbox)"

// Command runs one console command the user typed. It returns what to
// print.
func (r *Running) Command(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	// get calls the console and returns the answer's body, and whether
	// the call did what was asked.
	get := func(method, path string) (string, bool) {
		resp, err := r.console(method, path)
		if err != nil {
			return err.Error(), false
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return strings.TrimSpace(string(b)), resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent
	}
	// value names a value in a query: an event's number, or a marker ID.
	value := func(s string) string {
		if _, err := strconv.ParseUint(s, 10, 64); err == nil && len(s) < marker.IDLen {
			return "n=" + s
		}
		return "id=" + url.QueryEscape(s)
	}
	switch {
	case f[0] == "list" && len(f) == 1:
		var b strings.Builder
		var ps []store.Approval
		if body, ok := get(http.MethodGet, "approvals"); ok && json.Unmarshal([]byte(body), &ps) == nil {
			for _, p := range ps {
				b.WriteString(describeApproval(p.N, p) + "\n")
			}
		}
		if len(ps) == 0 {
			b.WriteString("nothing waits for a decision\n")
		}
		var es []alarm.Event
		if body, ok := get(http.MethodGet, "alarms"); ok && json.Unmarshal([]byte(body), &es) == nil && len(es) > 0 {
			const last = 20
			b.WriteString("alarms and notices about values")
			if len(es) > last {
				fmt.Fprintf(&b, " (the last %d of %d)", last, len(es))
				es = es[len(es)-last:]
			}
			b.WriteString(":\n")
			for _, e := range es {
				b.WriteString(Describe(e) + "\n")
			}
		}
		return strings.TrimSpace(b.String())
	case (f[0] == "approve" || f[0] == "deny") && len(f) == 2:
		if _, ok := get(http.MethodPost, "decide?verdict="+f[0]+"&n="+url.QueryEscape(f[1])); !ok {
			return "no such request: " + clean(f[1])
		}
		return f[0] + "d " + f[1]
	case f[0] == "fp" && len(f) == 2:
		if body, ok := get(http.MethodPost, "exempt?"+value(f[1])); !ok {
			return clean(body)
		}
		return "that value is no longer treated as a secret: it is not hidden again, from the sandbox and the model either, and its markers stay as they are"
	case f[0] == "show" && (len(f) == 2 || len(f) == 3 && f[1] == "approval"):
		q := value(f[len(f)-1])
		n, numbered := strings.CutPrefix(f[1], "#")
		if numbered && len(f) == 2 {
			q = "allow=" + url.QueryEscape(n) // a blocked stand-in's real allow entry
		}
		if len(f) == 3 {
			q = "approval=" + url.QueryEscape(f[2])
		}
		body, ok := get(http.MethodGet, "value?"+q)
		var v console.Value
		if !ok || json.Unmarshal([]byte(body), &v) != nil {
			return clean(body)
		}
		// The value as it is, unless it could draw on the terminal.
		if strings.ContainsFunc(v.Value, func(c rune) bool { return !unicode.IsPrint(c) }) {
			v.Value = strconv.Quote(v.Value)
		}
		switch {
		case numbered && v.Type == "":
			return "the allow entry:\n" + v.Value
		case numbered:
			return "the allow entry of a " + clean(v.Type) + " value, " + clean(v.Origin) + ":\n" + v.Value
		}
		return "a " + clean(v.Type) + " value, " + clean(v.Origin) + ":\n" + v.Value
	case f[0] == "allow" && len(f) == 2:
		q := "entry=" + url.QueryEscape(f[1])
		n, numbered := strings.CutPrefix(f[1], "#")
		if numbered {
			q = "n=" + url.QueryEscape(n) // a blocked stand-in: the proxy answers with its real entry
		}
		body, ok := get(http.MethodPost, "allow?"+q)
		if !ok {
			return "not allowed: " + clean(body)
		}
		// The proxy took the entry: it is a valid one.
		entry := strings.ToLower(f[1])
		if numbered {
			entry = strings.ToLower(clean(body))
		}
		if err := rememberAllow(r.stateDir, entry); err != nil {
			return fmt.Sprintf("the sandbox may now reach %s, until the sandbox stops: it could not be remembered (%v). "+
				"To keep it, add %q to \"allow\" in your policy file.", entry, err, entry)
		}
		return fmt.Sprintf("the sandbox may now reach %s. It is remembered for this project's next launches (launch -forget drops it).", entry)
	case f[0] == "resume" && len(f) == 1:
		if body, ok := get(http.MethodPost, "resume"); !ok {
			return clean(body)
		}
		return "resumed"
	}
	return Commands
}

// clean is text for the console that may hold the sandbox's: a path, a
// host. Nothing in it moves the cursor or starts a line, and it is cut to
// a length.
func clean(s string) string {
	const max = 200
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

// describeApproval is the console line of pending request i. A host-wide
// approval names no value: approving it lets base64 markers of the host's
// own values (learned from it or bound to it) resolve toward it in request
// bodies. A client certificate's is no value in a field: approving it lets
// the proxy present the real certificate for its stand-in to the host.
func describeApproval(i int, p store.Approval) string {
	p.Host = clean(p.Host) // the sandbox's choice of destination
	switch {
	case p.ID == "" && p.Position == "body-base64":
		return fmt.Sprintf("%d: resolve base64 markers in request bodies to %s, only %s's own values (learned from it or bound to it), %d time(s): %s",
			i, p.Host, p.Host, p.Count, p.Reason)
	case p.Position == egress.PosSigV4:
		return fmt.Sprintf("%d: sign requests to %s with the AWS key whose secret has marker %s (from %s; the secret itself is not sent), %d time(s): %s",
			i, p.Host, p.ID, p.Source, p.Count, p.Reason)
	case p.Position == egress.PosClientCert:
		return fmt.Sprintf("%d: present the client certificate of a mounted file (key %s) to %s in the TLS handshake, %d time(s): %s",
			i, p.ID, p.Host, p.Count, p.Reason)
	}
	return fmt.Sprintf("%d: a %s value (from %s %s) to %s in the %s field, %d time(s): %s",
		i, p.Type, p.Source, p.Rule, p.Host, p.Position, p.Count, p.Reason)
}

// Describe is one line for the console: when, what happened, what kind of
// value it is about and where that was first found, where it happened,
// what the proxy did, and what the user can type. It never holds a value.
func Describe(e alarm.Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %-6s", e.Time.Local().Format("15:04:05"), strings.ToUpper(string(e.Severity)))
	if p := e.Approval; p != nil {
		fmt.Fprintf(&b, " [%s] waits for your decision: %s. Type \"approve %d\" or \"deny %d\"", clean(e.Face), describeApproval(p.N, *p), p.N, p.N)
		if p.ID != "" && p.Type != "" {
			fmt.Fprintf(&b, " (\"show approval %d\" prints the value)", p.N)
		}
		return b.String()
	}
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
			fmt.Fprintf(&b, "; %s=%s", kv[0], clean(kv[1]))
		}
	}
	if e.Detail != "" {
		b.WriteString("; " + clean(e.Detail))
	}
	if e.Count > 1 {
		fmt.Fprintf(&b, "; %d times", e.Count)
	}
	switch {
	case e.MarkerID == "":
	case e.OfMarker:
		fmt.Fprintf(&b, ". \"show %d\" prints the value (marker %s)", e.Seq, clean(e.MarkerID))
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
	if fi, err := os.Lstat(filepath.Join(c.Workspace, ".git")); err == nil && !fi.IsDir() {
		return gateway.PolicyConfig{}, errors.New("launch: the workspace is a linked worktree (.git is a file); use the main worktree")
	}
	if c.SandboxBase == "" || c.ProxyImage == "" {
		return gateway.PolicyConfig{}, errors.New("launch: the proxy image and the sandbox's base image are required")
	}
	for _, k := range c.SSHKeys {
		if !filepath.IsAbs(k) {
			return gateway.PolicyConfig{}, fmt.Errorf("launch: SSH key %s must be an absolute path", k)
		}
		// Stat first: opening a FIFO would block.
		if fi, err := os.Stat(k); err != nil || !fi.Mode().IsRegular() {
			return gateway.PolicyConfig{}, fmt.Errorf("launch: SSH key %s is not a regular file", k)
		}
		b, err := os.ReadFile(k)
		if err != nil {
			return gateway.PolicyConfig{}, fmt.Errorf("launch: SSH key: %w", err)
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
	// Without a policy file: the public package registries.
	var pc gateway.PolicyConfig
	err := json.Unmarshal([]byte(DefaultPolicy), &pc)
	if c.PolicyFile != "" {
		pc, err = gateway.ReadPolicyConfig(c.PolicyFile)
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

// projectName: readable, and unique per workspace path.
func projectName(workspace string) string {
	base := strings.Trim(nameRE.ReplaceAllString(strings.ToLower(filepath.Base(workspace)), "-"), "-")
	if len(base) > 30 {
		base = base[:30]
	}
	sum := sha256.Sum256([]byte(workspace))
	return "rp-" + base + "-" + hex.EncodeToString(sum[:3])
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

// containerID is assigned once per state directory and kept (D-57, D-76).
func containerID(stateDir string) (string, error) {
	p := filepath.Join(stateDir, "container-id")
	if b, err := os.ReadFile(p); err == nil {
		if id := strings.TrimSpace(string(b)); idRE.MatchString(id) {
			return id, nil
		}
		return "", fmt.Errorf("launch: %s is malformed", p)
	}
	id := "rp-" + randomHex(6)
	return id, os.WriteFile(p, []byte(id+"\n"), 0o600)
}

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
	sc := scrubbed{vendorKeys: map[string]string{}, vendorMarkers: map[string]string{}}
	st, err := store.Open(filepath.Join(cfg.StateDir, "store.bin"), key, id)
	if err != nil {
		return sc, err
	}
	// What an earlier launch mounted says nothing about this one: a signing
	// key is a mounted file's only by the files below.
	st.ResetMounted()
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
	// Declared values are secrets in the sandbox's copies too, as the
	// proxy registers them when it starts (app.ParseDeclared, checked).
	var declared []string
	if cfg.DeclaredFile != "" {
		b, err := os.ReadFile(cfg.DeclaredFile)
		if err != nil {
			return sc, err
		}
		values, _, err := app.ParseDeclared(b)
		if err != nil {
			return sc, fmt.Errorf("launch: the declared-secrets file: %w", err)
		}
		declared = values
		for _, v := range values {
			if _, err := st.Register(v, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
				return sc, err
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
	// launches after. What they declared by hand as well stays declared.
	for _, f := range cfg.discovered {
		if slices.Contains(declared, f.Value) || st.Exempted(f.Value) {
			continue
		}
		t := marker.Declared
		if detect.TokenOnly(f.Value) {
			t = marker.Password
		}
		if _, err := st.Register(f.Value, t, store.Origin{Source: store.SourceFile, Ref: f.Source, Rule: "discover"}); err != nil {
			return sc, err
		}
	}
	eng := detect.New(st, detect.Config{DeclaredDomains: splitDomains(cfg.DeclaredDomains)})
	standins := &scrub.Standins{CA: authority, Store: st}
	mounts := filepath.Join(cfg.StateDir, "mounts")
	if err := os.RemoveAll(mounts); err != nil { // copies from an earlier launch
		return sc, err
	}
	targets := make([]string, 0, len(cfg.Mounts))
	for t := range cfg.Mounts {
		targets = append(targets, t)
	}
	slices.Sort(targets)
	copies := map[string][]byte{}
	sc.files = map[string]string{}
	standinKeys := map[string]string{} // stand-in key PEM → the mount it went to
	// A certificate and its key in files of their own pair up too.
	for _, target := range targets {
		if b, err := os.ReadFile(cfg.Mounts[target]); err == nil {
			if b, err = scrub.File(target, b, eng); err == nil {
				standins.Peers = append(standins.Peers, string(b))
			}
		}
	}
	for i, target := range targets {
		b, err := os.ReadFile(cfg.Mounts[target])
		if err != nil {
			return sc, err
		}
		if slices.Contains(cfg.currentContext, target) {
			var ok bool
			if b, _, _, ok = kubeCurrentContext(b); !ok {
				return sc, fmt.Errorf("launch: %s: the current context can't be told from the others", cfg.Mounts[target])
			}
		}
		real := b
		if b, err = scrub.File(target, b, eng); err != nil {
			return sc, err
		}
		text, placed, err := standins.Apply(string(b))
		if err != nil {
			return sc, err
		}
		b = []byte(text)
		for _, p := range placed {
			standinKeys[strings.TrimSuffix(p.KeyPEM, "\n")] = target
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
			for _, m := range marker.FindAll(string(b)) {
				for _, h := range hosts {
					st.Bind(m.ID, store.Binding{Host: h, Position: egress.PosSign.String(), Ref: target})
				}
			}
			if text, err = standins.Data(string(b)); err != nil {
				return sc, err
			}
			b = []byte(text)
		}
		if isKubeconfig(real) {
			var cas []string
			var dropped int
			b, cas, dropped = kubeSandboxCopy(b, real, placed)
			sc.upstreamCAs = append(sc.upstreamCAs, cas...)
			for _, h := range fsproj.KubeServers(string(real)) {
				if !slices.Contains(sc.kubeHosts, h) {
					sc.kubeHosts = append(sc.kubeHosts, h)
				}
			}
			fmt.Fprintf(log, "%s: the sandbox's copy goes without %d CA and client-certificate fields (stand-ins stay); the proxy checks the clusters' CAs\n", target, dropped)
		}
		name := strconv.Itoa(i) + "-" + path.Base(target)
		copies[name], sc.files[target] = b, filepath.Join(mounts, name)
	}
	if cfg.SSHKnownHosts != "" {
		if _, ok := cfg.Mounts[knownHostsFile]; ok {
			return sc, fmt.Errorf("launch: -mount on %s and -ssh-known-hosts", knownHostsFile)
		}
		b, err := os.ReadFile(cfg.SSHKnownHosts)
		if err != nil {
			return sc, err
		}
		if b, err = knownHostsCopy(b, eng); err != nil {
			return sc, err
		}
		copies["ssh_known_hosts"], sc.files[knownHostsFile] = b, filepath.Join(mounts, "ssh_known_hosts")
	}
	if err := scrub.WriteOverlay(mounts, copies); err != nil {
		return sc, err
	}
	// A stand-in key is useless outside, but a key the sandbox holds: what
	// the agent shows of it is redacted as any key. Registered once the
	// copies are written, so they keep it.
	for k, target := range standinKeys {
		if _, err := st.Register(k, marker.PrivateKey, store.Origin{Source: store.SourceFile, Ref: target, Rule: "standin", InSandbox: true}); err != nil {
			return sc, err
		}
	}
	if cfg.EnvFile != "" {
		b, err := os.ReadFile(cfg.EnvFile)
		if err != nil {
			return sc, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				sc.env = append(sc.env, line)
			}
		}
	}
	// The launcher's own variables the user named.
	for _, name := range cfg.Env {
		if v := getenv(name); v != "" {
			sc.env = append(sc.env, name+"="+v)
		} else {
			fmt.Fprintf(log, "warning: -env %s: not set in the launcher's environment\n", name)
		}
	}
	if sc.env, err = scrub.Env(sc.env, eng); err != nil {
		return sc, err
	}
	fmt.Fprintf(log, "scrubbed %d credential files and %d environment entries\n", len(copies), len(sc.env))
	return sc, st.Flush()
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

// down stops the sandbox after a failure (fail closed).
func (d docker) down() {
	d.compose(context.Background(), nil, "down", "-t", "5")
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
		return nil, fmt.Errorf("launch: the self-test didn't run: %s", out)
	}
	var failed []string
	for _, r := range results {
		if r.Required && !r.OK {
			failed = append(failed, r.Check+" ("+r.Detail+")")
		}
	}
	if len(failed) > 0 {
		return results, fmt.Errorf("launch: self-test failed, containers stopped: %s", strings.Join(failed, ", "))
	}
	return results, nil
}

// checkDeclared reads a declared-secrets file as the proxy will
// (app.ParseDeclared), so a bad one fails before any container starts.
// An error never quotes the file's content.
func checkDeclared(f string) error {
	if !filepath.IsAbs(f) {
		return fmt.Errorf("launch: the declared-secrets file %s must be an absolute path", f)
	}
	// Stat first: opening a FIFO would block.
	if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("launch: the declared-secrets file %s is not a regular file", f)
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return fmt.Errorf("launch: the declared-secrets file: %w", err)
	}
	if _, _, err := app.ParseDeclared(b); err != nil {
		return fmt.Errorf("launch: the declared-secrets file %s: %w", f, err)
	}
	return nil
}

// DefaultPolicy is the policy of a launch without -policy-file: the public
// package registries (deploy/default-policy.json).
const DefaultPolicy = `{
  "mode": "default",
  "allow": [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "rubygems.org",
    "index.rubygems.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "plugins.gradle.org",
    "services.gradle.org",
    "downloads.gradle.org",
    "plugins-artifacts.gradle.org",
    "api.nuget.org",
    "repo.packagist.org"
  ],
  "passthrough": [],
  "registries": ["services.gradle.org", "downloads.gradle.org", "plugins-artifacts.gradle.org"],
  "data_hosts": []
}
`

func splitDomains(s string) []string {
	var out []string
	for _, d := range strings.Split(s, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// discover finds the workspace's secrets where their place says what they
// are (internal/discover), and a kubectl context's if the user named one.
// They are declared values: matched exactly wherever they show up. Only
// their count is printed, and the store is the only place they are kept.
// A value under five characters would match widely and is left to the
// detectors.
func (cfg Config) discover(ctx context.Context, d Deps) ([]discover.Finding, error) {
	found, err := discover.Dir(cfg.Workspace)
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
	var values []discover.Finding
	short := 0
	for _, f := range found {
		if _, _, err := detect.ValidateDeclared([]string{f.Value}); err != nil {
			continue
		} else if utf8.RuneCountInString(f.Value) < 4 {
			short++
		} else if !slices.ContainsFunc(values, func(v discover.Finding) bool { return v.Value == f.Value }) {
			values = append(values, f)
		}
	}
	fmt.Fprintf(d.Log, "found %d secret values in the workspace's configuration; they are kept in the store only\n", len(values))
	if short > 0 {
		fmt.Fprintf(d.Log, "%d shorter than four characters are not declared: they would match widely\n", short)
	}
	names, err := discover.Names(cfg.Workspace)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		fmt.Fprintf(d.Log, "warning: the agent sees this file name as it is, and the model can't name it back once redacted: %s\n", n)
	}
	return values, nil
}
