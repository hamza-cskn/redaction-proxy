package launch

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/scrub"
	"redactproxy/internal/selftest"
	"redactproxy/internal/store"
)

// Config is what the user gives the launcher.
type Config struct {
	Workspace  string
	PolicyFile string
	StateDir   string // default ~/.redactproxy/<project>
	ProxyImage string
	AgentBase  string            // the agent's base image; the launcher adds the CA layer
	EnvFile    string            // optional: the agent's environment, NAME=value lines
	Mounts     map[string]string // credential files: agent path → host path; the agent gets scrubbed copies
	SSHKeys    []string
	Upstream   string
	UpstreamCA string
	AllowedURL string   // an allowlisted HTTPS URL for the self-test's tool checks
	Extra      []string // more Compose files, merged over the generated one
}

// Deps are the launcher's ways out: the keychain, commands, and progress.
type Deps struct {
	Keychain Keychain
	Run      Runner
	Log      io.Writer
}

// Running describes a started sandbox.
type Running struct {
	Project     string
	ComposeFile string
	Results     []selftest.Result
}

// Keychain accounts (service "redactproxy").
const (
	StoreKeyAccount = "store-key"
	APIKeyAccount   = "anthropic-api-key"
	OAuthAccount    = "claude-oauth-token" // a Claude subscription's token (claude setup-token)
)

// ErrNoCredentials: the keychain holds neither a subscription's token nor an
// API key.
var ErrNoCredentials = errors.New("launch: no Claude credentials in the keychain; log in with: redactproxy login")

// Launch starts the sandbox (§3): the store key and Claude's credential
// from the keychain, the pre-session scrub (§9), the agent image with the
// CA (§12), both containers, the agent's routes, and the self-test. A
// failed self-test stops the containers again.
func Launch(ctx context.Context, cfg Config, d Deps) (*Running, error) {
	policy, err := cfg.check()
	if err != nil {
		return nil, err
	}
	project := projectName(cfg.Workspace)
	if cfg.StateDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		cfg.StateDir = filepath.Join(home, ".redactproxy", project)
	}
	// A subscription's token first, then an API key.
	credEnv, subscription := OAuthEnv, true
	cred, err := d.Keychain.Get(OAuthAccount)
	if errors.Is(err, ErrNotFound) {
		credEnv, subscription = APIKeyEnv, false
		cred, err = d.Keychain.Get(APIKeyAccount)
	}
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNoCredentials
	}
	if err != nil {
		return nil, err
	}
	key, err := storeKey(d.Keychain)
	if err != nil {
		return nil, err
	}
	dc := docker{run: d.Run, project: project}
	// The store has one writer: a running proxy owns it.
	if out, err := dc.compose(ctx, nil, "ps", "-q"); err != nil {
		return nil, fmt.Errorf("launch: docker compose: %v: %s", err, out)
	} else if strings.TrimSpace(out) != "" {
		return nil, fmt.Errorf("launch: %s is already running; stop it with: docker compose -p %s down", project, project)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	id, err := containerID(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	// The CA first: the scrub's stand-ins for certificates are signed by it.
	authority, err := ca.LoadOrCreate(filepath.Join(cfg.StateDir, "ca.bin"), key)
	if err != nil {
		return nil, err
	}
	sc, err := scrubAll(cfg, key, id, authority, d.Log)
	if err != nil {
		return nil, err
	}
	agentImage := "redactproxy-agent:" + id
	fmt.Fprintf(d.Log, "building %s\n", agentImage)
	if err := BuildAgent(ctx, d.Run, agentImage, cfg.AgentBase, cfg.ProxyImage, authority.CertPEM(), gitHosts(policy.Allow)); err != nil {
		return nil, err
	}
	// A repository's git runs in the proxy; the agent gets no .git.
	git, name, email := false, "", ""
	if fi, err := os.Stat(filepath.Join(cfg.Workspace, ".git")); err == nil && fi.IsDir() {
		git = true
		name, email = gitConfig(ctx, d.Run, cfg.Workspace, "user.name"), gitConfig(ctx, d.Run, cfg.Workspace, "user.email")
	}
	compose, err := Project{
		Name: project, ContainerID: id, ProxyImage: cfg.ProxyImage, AgentImage: agentImage,
		StateDir: cfg.StateDir, UID: os.Getuid(), GID: os.Getgid(), PolicyFile: cfg.PolicyFile, Workspace: cfg.Workspace,
		Overlay: sc.overlay, Files: sc.files, AgentEnv: sc.env, SSHKeys: cfg.SSHKeys, Upstream: cfg.Upstream, UpstreamCA: cfg.UpstreamCA,
		Git: git, GitUserName: name, GitUserEmail: email, Subscription: subscription,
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
	fmt.Fprintf(d.Log, "starting %s\n", project)
	keys := []string{StoreKeyEnv + "=" + hex.EncodeToString(key), credEnv + "=" + cred}
	if out, err := dc.compose(ctx, keys, "up", "-d", "--wait", "--wait-timeout", "120"); err != nil {
		// The proxy's log says why, and is gone once the containers are.
		log, _ := dc.compose(ctx, nil, "logs", "--no-color", "--tail", "20", "proxy")
		dc.down()
		return nil, fmt.Errorf("launch: starting the containers: %v: %s\nproxy log:\n%s", err, out, log)
	}
	// Nothing runs in the agent container yet. Its routes first: everything
	// goes to the proxy (docs/network.md).
	if out, err := dc.compose(ctx, nil, "run", "--rm", "--no-deps", "-T", "routes"); err != nil {
		dc.down()
		return nil, fmt.Errorf("launch: setting the agent's routes: %v: %s", err, out)
	}
	results, err := dc.selftest(ctx, cfg.AllowedURL)
	if err != nil {
		dc.down()
		return nil, err
	}
	for _, r := range results {
		fmt.Fprintf(d.Log, "  %-17s %s\n", r.Check, status(r))
	}
	if len(policy.Passthrough) > 0 { // §12: no de-redaction, no response scanning
		fmt.Fprintf(d.Log, "not inspected (passed through): %s\n", strings.Join(policy.Passthrough, ", "))
	}
	fmt.Fprintf(d.Log, "ready. Use it with: docker compose -p %s -f %s exec agent %s\n", project, file, agentCommand(ctx, d.Run, agentImage))
	return &Running{Project: project, ComposeFile: file, Results: results}, nil
}

// gitConfig is a value of the host's git configuration for the workspace,
// "" if it has none.
func gitConfig(ctx context.Context, run Runner, workspace, key string) string {
	out, err := run(ctx, nil, nil, "git", "-C", workspace, "config", key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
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
	if c.AgentBase == "" || c.ProxyImage == "" {
		return gateway.PolicyConfig{}, errors.New("launch: the proxy image and the agent's base image are required")
	}
	pc, err := gateway.ReadPolicyConfig(c.PolicyFile)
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

// storeKey returns the store key, creating it in the keychain on first use.
func storeKey(k Keychain) ([]byte, error) {
	v, err := k.Get(StoreKeyAccount)
	if errors.Is(err, ErrNotFound) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		return key, k.Set(StoreKeyAccount, hex.EncodeToString(key))
	}
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(v))
	if err != nil || len(key) != 32 {
		return nil, errors.New("launch: the store key in the keychain is not 64 hex characters")
	}
	return key, nil
}

// containerID is assigned once per state directory and kept (D-57, D-76).
func containerID(stateDir string) (string, error) {
	path := filepath.Join(stateDir, "container-id")
	if b, err := os.ReadFile(path); err == nil {
		if id := strings.TrimSpace(string(b)); idRE.MatchString(id) {
			return id, nil
		}
		return "", fmt.Errorf("launch: %s is malformed", path)
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := "rp-" + hex.EncodeToString(b)
	return id, os.WriteFile(path, []byte(id+"\n"), 0o600)
}

type scrubbed struct {
	overlay map[string]string // workspace-relative path → scrubbed copy
	files   map[string]string // agent path → scrubbed copy of a credential file
	env     []string
}

// scrubAll runs the pre-session scrub (§9): secret files go to a
// fresh overlay, credential files to fresh copies, and the agent's
// environment is scrubbed. Certificates and keys get stand-ins signed by
// authority (scrub.Standins).
func scrubAll(cfg Config, key []byte, id string, authority *ca.CA, log io.Writer) (scrubbed, error) {
	var sc scrubbed
	st, err := store.Open(filepath.Join(cfg.StateDir, "store.bin"), key, id)
	if err != nil {
		return sc, err
	}
	eng := detect.New(st, detect.Config{})
	// Only this launch's credential files add CAs the proxy trusts.
	st.ResetUpstream()
	sd := &scrub.Standins{CA: authority, Store: st}
	untracked, err := scrub.Files(cfg.Workspace)
	if err != nil {
		return sc, err
	}
	files, err := scrub.Workspace(cfg.Workspace, untracked, eng, sd)
	if err != nil {
		return sc, err
	}
	dir, mounts := filepath.Join(cfg.StateDir, "overlay"), filepath.Join(cfg.StateDir, "mounts")
	for _, d := range []string{dir, mounts} {
		if err := os.RemoveAll(d); err != nil { // copies from an earlier launch
			return sc, err
		}
	}
	if err := scrub.WriteOverlay(dir, files); err != nil {
		return sc, err
	}
	sc.overlay = map[string]string{}
	for rel := range files {
		sc.overlay[rel] = filepath.Join(dir, filepath.FromSlash(rel))
	}
	targets := make([]string, 0, len(cfg.Mounts))
	for t := range cfg.Mounts {
		targets = append(targets, t)
	}
	slices.Sort(targets)
	copies := map[string][]byte{}
	sc.files = map[string]string{}
	for i, target := range targets {
		b, err := os.ReadFile(cfg.Mounts[target])
		if err != nil {
			return sc, err
		}
		if b, err = scrub.File(target, b, eng, &scrub.Standins{CA: authority, Store: st, TrustCAs: true}); err != nil {
			return sc, err
		}
		name := fmt.Sprintf("%d-%s", i, path.Base(target))
		copies[name], sc.files[target] = b, filepath.Join(mounts, name)
	}
	if err := scrub.WriteOverlay(mounts, copies); err != nil {
		return sc, err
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
		if sc.env, err = scrub.Env(sc.env, eng); err != nil {
			return sc, err
		}
	}
	fmt.Fprintf(log, "scrubbed %d workspace files, %d credential files and %d environment entries\n", len(files), len(copies), len(sc.env))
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

// selftest runs the self-test in the agent container and checks the proxy's
// log: the canary was redacted, and it appears nowhere.
func (d docker) selftest(ctx context.Context, allowedURL string) ([]selftest.Result, error) {
	args := []string{"exec", "-T", "agent", "redactproxy-selftest", "selftest"}
	if allowedURL != "" {
		args = append(args, "-allowed-url", allowedURL)
	}
	out, _ := d.compose(ctx, nil, args...) // a failed check exits non-zero; the results say which
	var results []selftest.Result
	var canary string
	for _, line := range strings.Split(out, "\n") {
		var r selftest.Result
		if json.Unmarshal([]byte(line), &r) != nil || r.Check == "" {
			continue
		}
		results = append(results, r)
		if r.Check == "llm-endpoint" && r.OK {
			canary = strings.TrimPrefix(r.Detail, "canary=")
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
	if canary == "" {
		return results, errors.New("launch: the self-test sent no canary")
	}
	log, err := d.compose(ctx, nil, "logs", "--no-color", "proxy")
	if err != nil {
		return results, fmt.Errorf("launch: proxy log: %v", err)
	}
	if strings.Contains(log, canary) {
		return results, errors.New("launch: the canary appears in the proxy's log")
	}
	if !canaryRedacted(log) {
		return results, errors.New("launch: the proxy's log shows no redaction of the canary")
	}
	return results, nil
}

// canaryRedacted looks for the self-test's count_tokens request in the
// proxy's log with at least one redaction.
func canaryRedacted(log string) bool {
	for _, line := range strings.Split(log, "\n") {
		i := strings.IndexByte(line, '{')
		if i < 0 {
			continue
		}
		var e struct {
			Msg      string `json:"msg"`
			Path     string `json:"path"`
			Redacted int    `json:"redacted"`
		}
		if json.Unmarshal([]byte(line[i:]), &e) == nil && e.Msg == "llm request" &&
			e.Path == "/v1/messages/count_tokens" && e.Redacted > 0 {
			return true
		}
	}
	return false
}
