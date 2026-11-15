// Command redactproxy runs the redaction proxy: the LLM endpoint (design
// §3.2), which Claude Code reaches through ANTHROPIC_BASE_URL, and the DNS
// sinkhole (§3.4).
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/app"
	"redactproxy/internal/detect"
	"redactproxy/internal/firewall"
	"redactproxy/internal/gateway"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/launch"
	"redactproxy/internal/netutil"
	"redactproxy/internal/scrub"
	"redactproxy/internal/selftest"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/store"
	"redactproxy/internal/unpack"
)

func main() {
	if filepath.Base(os.Args[0]) == "git" { // the agent container's git (gitexec.Shim)
		os.Exit(gitexec.Shim(os.Args[1:], os.Stdout, os.Stderr))
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log, os.Args[1:]); err != nil {
		log.Error("redactproxy failed", "err", err)
		os.Exit(1)
	}
}

// addrs are the addresses to listen on.
type addrs struct {
	llm, dns, gateway string
	sshAgent          string // a socket file path
	git               string
	ready             string // file written once the proxy serves
}

func run(log *slog.Logger, args []string) error {
	if len(args) > 0 && args[0] == "discover" {
		return discoverCmd(args[1:], os.Stdout, kubectl)
	}
	if len(args) > 0 && args[0] == "completion" {
		return completionCmd(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "approvals" {
		return approvalsCmd(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "unpack" {
		return unpackCmd(args[1:], os.Stdin, os.Stdout)
	}
	if len(args) > 0 && args[0] == "scrub" {
		return scrubCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "health" {
		return healthCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "launch" {
		keys := launch.MacKeychain{Run: launch.Exec}
		deps := launch.Deps{Keychain: keys, Run: launch.Exec, Log: os.Stdout}
		return launchCmd(args[1:], func(ctx context.Context, c launch.Config) error {
			if runtime.GOOS != "darwin" {
				return errors.New("launch: the launcher keeps its keys in the macOS keychain")
			}
			return launchOrLogin(onTerminal(),
				func() error { _, err := launch.Launch(ctx, c, deps); return err },
				func() error { return launch.Login(ctx, c.AgentBase, keys, terminal(), os.Stdout) })
		})
	}
	if len(args) > 0 && args[0] == "login" {
		fs := flag.NewFlagSet("login", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		base := fs.String("agent-base", "redactproxy-agent-base:latest", "an image with Claude Code, for its token setup")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if runtime.GOOS != "darwin" {
			return errors.New("login: the launcher keeps its keys in the macOS keychain")
		}
		return launch.Login(context.Background(), *base, launch.MacKeychain{Run: launch.Exec}, terminal(), os.Stdout)
	}
	if len(args) > 0 && args[0] == "selftest" {
		return selftestCmd(args[1:], os.Getenv, os.Stdout, selftest.Run)
	}
	if len(args) > 0 && args[0] == "firewall" {
		return firewallCmd(log, args[1:], runCommand, os.ReadFile)
	}
	if len(args) > 0 && args[0] == "routes" {
		return routesCmd(args[1:], dockerLookup, runCommand)
	}
	cfg, at, err := parse(log, args)
	if err != nil {
		return err
	}
	var ls app.Listeners
	if ls.LLM, err = net.Listen("tcp", at.llm); err != nil {
		return err
	}
	if at.dns != "" {
		if ls.DNSUDP, err = net.ListenPacket("udp", at.dns); err != nil {
			return err
		}
		if ls.DNSTCP, err = net.Listen("tcp", at.dns); err != nil {
			return err
		}
	}
	if at.gateway != "" {
		if ls.Gateway, err = net.Listen("tcp", at.gateway); err != nil {
			return err
		}
	}
	if at.sshAgent != "" {
		if ls.SSHAgent, err = sshagent.Listen(at.sshAgent); err != nil {
			return err
		}
	}
	if at.git != "" {
		if ls.Git, err = net.Listen("tcp", at.git); err != nil {
			return err
		}
	}
	if at.ready != "" {
		cfg.Ready = func() {
			if err := os.WriteFile(at.ready, nil, 0o644); err != nil {
				log.Error("ready file not written", "err", err)
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return app.Run(ctx, cfg, ls)
}

// parse turns the command line into the app's configuration, reading the
// secret files it names. Secret values are never logged.
func parse(log *slog.Logger, args []string) (app.Config, addrs, error) {
	fs := flag.NewFlagSet("redactproxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		listen       = fs.String("listen", "127.0.0.1:8080", "address of the LLM endpoint (the target of ANTHROPIC_BASE_URL)")
		dnsListen    = fs.String("dns-listen", "", "address of the DNS sinkhole, UDP and TCP; empty disables it")
		gwListen     = fs.String("gateway-listen", "", "address the firewall redirects the agent's outbound TCP to; empty disables the gateway")
		policyFile   = fs.String("policy-file", "", "JSON gateway policy: mode, allow, passthrough (required with -gateway-listen)")
		caFile       = fs.String("ca-file", "/var/lib/redactproxy/ca.bin", "the proxy CA, encrypted with the store key; created on first start")
		caCertOut    = fs.String("ca-cert-out", "", "where to write the CA certificate (PEM) for the agent's trust stores")
		upstream     = fs.String("upstream", "https://api.anthropic.com", "Anthropic API base URL")
		apiKeyFile   = fs.String("api-key-file", "", "file holding the real Anthropic API key; empty forwards the client's own credentials (testing only)")
		oauthFile    = fs.String("oauth-token-file", "", "file holding a Claude subscription's token (claude setup-token), in place of -api-key-file")
		storePath    = fs.String("store", "/var/lib/redactproxy/store.bin", "marker store file")
		storeKeyFile = fs.String("store-key-file", "", "file holding the store key as 64 hex characters (from the host keychain, via the launcher)")
		containerID  = fs.String("container-id", "", "launcher-assigned ID of the agent container")
		declaredFile = fs.String("declared-file", "", "optional JSON array of declared secrets (exact strings)")
		domains      = fs.String("declared-domains", "", "comma-separated domains whose names are secrets")
		dumpLimit    = fs.Int("dump-limit", 50, "personal-data values per tool result before it is withheld")
		debugLLM     = fs.Bool("debug-llm", false, "log what the client sends to the LLM endpoint: paths, header names, the credential's kind, body keys (testing only)")
		sshSocket    = fs.String("ssh-agent-socket", "", "path of the ssh-agent socket file shared with the agent container; empty disables it")
		sshKeyFiles  stringList
		readyFile    = fs.String("ready-file", "", "file written once the proxy serves; the container's health check looks for it")
		upstreamCA   = fs.String("upstream-ca-file", "", "PEM certificates trusted for allowlisted hosts besides the system roots (private CAs)")
	)
	gitListen := fs.String("git-listen", "", "address of the git endpoint for the agent's git shim; empty disables it")
	gitWorkTree := fs.String("git-worktree", "", "the workspace whose repository the git endpoint serves, at the agent's path for it")
	gitName := fs.String("git-user-name", "", "committer name for the agent's commits")
	gitEmail := fs.String("git-user-email", "", "committer email for the agent's commits")
	fs.Var(&sshKeyFiles, "ssh-key-file", "an unencrypted SSH private key the ssh-agent socket signs with (repeatable)")
	if err := fs.Parse(args); err != nil {
		return app.Config{}, addrs{}, err
	}
	if *debugLLM {
		log.Warn("-debug-llm: request paths and header names are logged (testing only)")
	}
	cfg := app.Config{StorePath: *storePath, ContainerID: *containerID, DumpLimit: *dumpLimit, DebugLLM: *debugLLM,
		DeclaredDomains: splitList(*domains), Log: log}
	switch {
	case *apiKeyFile != "" && *oauthFile != "":
		return app.Config{}, addrs{}, errors.New("-api-key-file and -oauth-token-file exclude each other")
	case *apiKeyFile != "":
		k, err := readSecret(*apiKeyFile, "api-key-file")
		if err != nil {
			return app.Config{}, addrs{}, err
		}
		cfg.APIKey = k
	case *oauthFile != "":
		k, err := readSecret(*oauthFile, "oauth-token-file")
		if err != nil {
			return app.Config{}, addrs{}, err
		}
		cfg.OAuthToken = k
	default:
		log.Warn("no -api-key-file: forwarding the client's own credentials (testing only)")
	}
	keyHex, err := readSecret(*storeKeyFile, "store-key-file")
	if err != nil {
		return app.Config{}, addrs{}, err
	}
	if cfg.StoreKey, err = hex.DecodeString(keyHex); err != nil || len(cfg.StoreKey) != 32 {
		return app.Config{}, addrs{}, errors.New("-store-key-file must hold 64 hex characters")
	}
	if *declaredFile != "" {
		b, err := os.ReadFile(*declaredFile)
		if err != nil {
			return app.Config{}, addrs{}, fmt.Errorf("-declared-file: %w", err)
		}
		values, short, err := app.ParseDeclared(b)
		if err != nil {
			return app.Config{}, addrs{}, fmt.Errorf("-declared-file: %w", err)
		}
		for _, i := range short {
			log.Warn("short declared secret matches widely", "entry", i)
		}
		cfg.Declared = values
	}
	if (*sshSocket == "") != (len(sshKeyFiles) == 0) {
		return app.Config{}, addrs{}, errors.New("-ssh-agent-socket and -ssh-key-file go together")
	}
	for _, f := range sshKeyFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			return app.Config{}, addrs{}, fmt.Errorf("-ssh-key-file: %w", err)
		}
		cfg.SSHKeys = append(cfg.SSHKeys, sshagent.File{Name: filepath.Base(f), PEM: b})
	}
	if cfg.Upstream, err = url.Parse(*upstream); err != nil || cfg.Upstream.Scheme == "" || cfg.Upstream.Host == "" {
		return app.Config{}, addrs{}, errors.New("invalid -upstream URL")
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if *gwListen != "" {
		if cfg.Policy, err = readPolicy(*policyFile); err != nil {
			return app.Config{}, addrs{}, err
		}
		// The proxy's own lookups and connections aren't redirected: the
		// rules match what arrives from the agent (docs/network.md).
		cfg.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
		cfg.Dial = dialer.DialContext
		cfg.OrigDst = netutil.OriginalDst
		cfg.CAPath, cfg.CACertOut = *caFile, *caCertOut
		self, err := os.Executable()
		if err != nil {
			return app.Config{}, addrs{}, err
		}
		cfg.Unpack = unpackProcess(self).Each
		if *upstreamCA != "" {
			if cfg.UpstreamRoots, err = readRoots(*upstreamCA); err != nil {
				return app.Config{}, addrs{}, err
			}
		}
	}
	at := addrs{llm: *listen, dns: *dnsListen, gateway: *gwListen, sshAgent: *sshSocket, git: *gitListen, ready: *readyFile}
	if (*gitListen == "") != (*gitWorkTree == "") {
		return app.Config{}, addrs{}, errors.New("-git-listen and -git-worktree go together")
	}
	if *gitListen != "" {
		cfg.Git = &gitexec.Config{WorkTree: *gitWorkTree, UserName: *gitName, UserEmail: *gitEmail}
	}
	cfg.Client = &http.Client{Transport: &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 10 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
	}}
	return cfg, at, nil
}

// firewallCmd installs the rules of the proxy's network namespace
// (docs/network.md). The image's entrypoint runs it as root with NET_ADMIN,
// before the proxy, which then runs as the launcher's user with no
// capabilities.
func firewallCmd(log *slog.Logger, args []string, run firewall.Runner, readFile func(string) ([]byte, error)) error {
	fs := flag.NewFlagSet("firewall", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var c firewall.Config
	port := func(dst *uint16) func(string) error {
		return func(v string) error {
			n, err := strconv.ParseUint(v, 10, 16)
			*dst = uint16(n)
			return err
		}
	}
	fs.Func("service", "the reserved address the agent dials for the proxy's own endpoints", func(v string) (err error) {
		c.Service, err = netip.ParseAddr(v)
		return err
	})
	fs.Func("port", "a port of the proxy's own endpoints (repeatable)", func(v string) error {
		var p uint16
		err := port(&p)(v)
		c.Ports = append(c.Ports, p)
		return err
	})
	fs.Func("dns-port", "the DNS sinkhole's port", port(&c.DNSPort))
	fs.Func("gateway-port", "the gateway's port", port(&c.GatewayPort))
	if err := fs.Parse(args); err != nil {
		return err
	}
	// The launcher's compose file turns forwarding off, which holds even
	// when the rules are gone: the proxy is no router for the agent.
	if b, err := readFile("/proc/sys/net/ipv4/ip_forward"); err != nil || strings.TrimSpace(string(b)) != "0" {
		return errors.New("firewall: IPv4 forwarding is on in the proxy's namespace (net.ipv4.ip_forward must be 0)")
	}
	out, err := run("", "ip", "-4", "route", "show")
	if err != nil {
		return fmt.Errorf("firewall: ip route show: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if c.Interface, err = firewall.AgentInterface(string(out)); err != nil {
		return err
	}
	if err := firewall.Apply(c, run); err != nil {
		return err
	}
	log.Info("firewall rules in force", "interface", c.Interface)
	return nil
}

// routesCmd sets the routes of the agent's network namespace: everything
// goes to the proxy (docs/network.md). The launcher runs it once the agent
// container is up, in a container that shares the agent's namespace and has
// NET_ADMIN, which the agent never has.
func routesCmd(args []string, lookup func(context.Context, string) ([]netip.Addr, error), run firewall.Runner) error {
	fs := flag.NewFlagSet("routes", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("proxy", "proxy", "the proxy container's name on the sandbox network")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := lookup(ctx, *name)
	if err != nil {
		return fmt.Errorf("routes: looking up %s: %w", *name, err)
	}
	if len(addrs) != 1 {
		return fmt.Errorf("routes: %s has %d addresses on the agent's network, want one", *name, len(addrs))
	}
	return firewall.Routes(addrs[0], run)
}

// dockerLookup asks Docker's own resolver, which knows the containers of the
// agent's network by name. The agent's resolv.conf names the sinkhole.
func dockerLookup(ctx context.Context, name string) ([]netip.Addr, error) {
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.11:53")
	}}
	return res.LookupNetIP(ctx, "ip4", name)
}

// readRoots returns the system roots plus the certificates in path.
func readRoots(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("-upstream-ca-file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("-upstream-ca-file holds no PEM certificate")
	}
	return pool, nil
}

// runCommand runs a tool with stdin (the firewall's iptables and ip commands).
func runCommand(stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.CombinedOutput()
}

// launchOrLogin launches; on first use, when the keychain holds no
// credential and a user is at the terminal, the sandbox's login comes first.
func launchOrLogin(interactive bool, start, login func() error) error {
	err := start()
	if !errors.Is(err, launch.ErrNoCredentials) || !interactive {
		return err
	}
	if err := login(); err != nil {
		return err
	}
	return start()
}

// onTerminal reports whether a user is at the terminal.
func onTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// terminal is the user's terminal, for the login.
func terminal() launch.Terminal {
	return launch.Terminal{
		Run: func(ctx context.Context, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			return cmd.Run()
		},
		// A line read with the terminal's echo off.
		Secret: func(prompt string) (string, error) {
			stty := func(arg string) {
				cmd := exec.Command("stty", arg)
				cmd.Stdin = os.Stdin
				cmd.Run()
			}
			fmt.Fprint(os.Stderr, prompt)
			stty("-echo")
			defer func() {
				stty("echo")
				fmt.Fprintln(os.Stderr)
			}()
			return bufio.NewReader(os.Stdin).ReadString('\n')
		},
	}
}

// launchCmd starts a sandbox from the host (§3): the launcher.
func launchCmd(args []string, start func(context.Context, launch.Config) error) error {
	fs := flag.NewFlagSet("launch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var c launch.Config
	var sshKeys, mounts stringList
	fs.StringVar(&c.Workspace, "workspace", ".", "the workspace the agent works in")
	fs.StringVar(&c.PolicyFile, "policy-file", "", "the gateway policy (JSON): mode, allow, passthrough, registries, data_hosts")
	fs.StringVar(&c.StateDir, "state-dir", "", "where the store, the CA and the compose file live (default ~/.redactproxy/<project>)")
	fs.StringVar(&c.ProxyImage, "proxy-image", "redactproxy-proxy:latest", "the proxy image (make images)")
	fs.StringVar(&c.AgentBase, "agent-base", "redactproxy-agent-base:latest", "the agent's base image; the CA is added on top")
	fs.StringVar(&c.EnvFile, "env-file", "", "the agent's environment (NAME=value lines), scrubbed before use")
	fs.Var(&sshKeys, "ssh-key", "an unencrypted SSH private key for the ssh-agent socket (repeatable)")
	fs.Var(&mounts, "mount", "host-path:agent-path: a credential file the agent gets as a scrubbed copy (repeatable)")
	fs.StringVar(&c.Upstream, "upstream", "", "Anthropic API base URL (default https://api.anthropic.com)")
	fs.StringVar(&c.UpstreamCA, "upstream-ca-file", "", "PEM certificates of private CAs for allowlisted hosts")
	fs.StringVar(&c.AllowedURL, "allowed-url", "", "an allowlisted HTTPS URL; the self-test checks which tools trust the CA with it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if c.PolicyFile == "" {
		return errors.New("launch: -policy-file is required")
	}
	c.SSHKeys = sshKeys
	for _, p := range []*string{&c.Workspace, &c.PolicyFile, &c.StateDir, &c.EnvFile, &c.UpstreamCA} {
		if *p != "" {
			abs, err := filepath.Abs(*p)
			if err != nil {
				return err
			}
			*p = abs
		}
	}
	for i, k := range c.SSHKeys {
		abs, err := filepath.Abs(k)
		if err != nil {
			return err
		}
		c.SSHKeys[i] = abs
	}
	for _, m := range mounts {
		i := strings.LastIndexByte(m, ':')
		if i <= 0 || i == len(m)-1 {
			return fmt.Errorf("launch: -mount %q: want host-path:agent-path", m)
		}
		host, err := filepath.Abs(m[:i])
		if err != nil {
			return err
		}
		if c.Mounts == nil {
			c.Mounts = map[string]string{}
		}
		c.Mounts[m[i+1:]] = host
	}
	return start(context.Background(), c)
}

// selftestCmd runs inside the agent container (§12): one JSON line per
// check; it fails if an isolation check failed.
func selftestCmd(args []string, getenv func(string) string, out io.Writer,
	run func(context.Context, selftest.Config) []selftest.Result) error {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	allowed := fs.String("allowed-url", "", "an allowlisted HTTPS URL, to check which tools trust the proxy CA")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rs := run(context.Background(), selftest.Config{LLMBase: getenv("ANTHROPIC_BASE_URL"), AllowedURL: *allowed})
	enc := json.NewEncoder(out)
	for _, r := range rs {
		enc.Encode(r)
	}
	if !selftest.Passed(rs) {
		return errors.New("self-test failed: the sandbox can get around the proxy")
	}
	return nil
}

// healthCmd is the container's health check: the proxy is healthy once it
// wrote its ready file.
func healthCmd(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: health <ready-file>")
	}
	_, err := os.Stat(args[0])
	return err
}

func readPolicy(path string) (*gateway.Policy, error) {
	if path == "" {
		return nil, errors.New("-policy-file is required with -gateway-listen")
	}
	p, err := gateway.LoadPolicy(path)
	if err != nil {
		return nil, fmt.Errorf("-policy-file: %w", err)
	}
	return p, nil
}

// stringList is a repeatable flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// scrubCmd is the pre-session scrub (§9), run by the launcher before the
// containers start. It writes scrubbed copies under -overlay (workspace/
// for secret files, mounts/ for credential files to be mounted)
// and a manifest telling the launcher what to mount where; the values go
// to the store. Nothing is changed in place (D-33).
func scrubCmd(args []string) error {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	storePath := fs.String("store", "/var/lib/redactproxy/store.bin", "marker store file")
	storeKeyFile := fs.String("store-key-file", "", "file holding the store key as 64 hex characters")
	containerID := fs.String("container-id", "", "launcher-assigned ID of the agent container")
	workspace := fs.String("workspace", "", "the workspace the agent will see")
	overlay := fs.String("overlay", "", "directory for the scrubbed copies")
	envFile := fs.String("env-file", "", "the agent container's environment (NAME=value lines)")
	envOut := fs.String("env-out", "", "where to write the scrubbed environment")
	manifest := fs.String("manifest", "", "where to write the manifest (JSON)")
	var mounts stringList
	fs.Var(&mounts, "mount", "a credential file to be mounted into the agent container (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *workspace == "" || *overlay == "" || *manifest == "" || (*envFile == "") != (*envOut == "") {
		return errors.New("scrub: -workspace, -overlay and -manifest are required; -env-file goes with -env-out")
	}
	keyHex, err := readSecret(*storeKeyFile, "store-key-file")
	if err != nil {
		return err
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return errors.New("-store-key-file must hold 64 hex characters")
	}
	st, err := store.Open(*storePath, key, *containerID)
	if err != nil {
		return err
	}
	eng := detect.New(st, detect.Config{})
	m := struct {
		Workspace []string          `json:"workspace"`
		Mounts    map[string]string `json:"mounts"`
	}{Workspace: []string{}, Mounts: map[string]string{}}

	untracked, err := scrub.Files(*workspace)
	if err != nil {
		return err
	}
	files, err := scrub.Workspace(*workspace, untracked, eng, nil)
	if err != nil {
		return err
	}
	if err := scrub.WriteOverlay(filepath.Join(*overlay, "workspace"), files); err != nil {
		return err
	}
	for rel := range files {
		m.Workspace = append(m.Workspace, rel)
	}
	slices.Sort(m.Workspace)
	for i, src := range mounts {
		b, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("scrub: -mount: %w", err)
		}
		s, err := scrub.File("mount:"+src, b, eng, nil)
		if err != nil {
			return err
		}
		dst := filepath.Join(*overlay, "mounts", strconv.Itoa(i)+"-"+filepath.Base(src))
		if err := scrub.WriteOverlay(filepath.Dir(dst), map[string][]byte{filepath.Base(dst): s}); err != nil {
			return err
		}
		m.Mounts[src] = dst
	}
	if *envFile != "" {
		b, err := os.ReadFile(*envFile)
		if err != nil {
			return fmt.Errorf("scrub: -env-file: %w", err)
		}
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		env, err := scrub.Env(lines, eng)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*envOut, []byte(strings.Join(env, "\n")+"\n"), 0o600); err != nil {
			return err
		}
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*manifest, out, 0o600); err != nil {
		return err
	}
	return st.Flush()
}

// unpackProcess runs the decoders in a child process (D-48): this binary
// again, as "redactproxy unpack <kind>", with nothing from this process's
// environment.
func unpackProcess(self string) *unpack.Process {
	return &unpack.Process{Command: func(ctx context.Context, kind string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, self, "unpack", kind)
		cmd.Env, cmd.Dir = []string{}, "/"
		return cmd
	}}
}

// unpackCmd is the child process: it decodes stdin and writes frames to
// stdout.
func unpackCmd(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: unpack gitpack|gzip|zip")
	}
	switch args[0] {
	case unpack.KindPack, unpack.KindGzip, unpack.KindZip:
		return unpack.Child(args[0], in, out, unpack.Limits{})
	}
	return fmt.Errorf("unpack: unknown kind %q", args[0])
}

// approvalsCmd lists and decides the de-redactions the gateway blocked and
// queued (§8). It runs between sessions, when the proxy isn't using the
// store. Usage: redactproxy approvals [flags] list | approve N | deny N
func approvalsCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("approvals", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	storePath := fs.String("store", "/var/lib/redactproxy/store.bin", "marker store file")
	storeKeyFile := fs.String("store-key-file", "", "file holding the store key as 64 hex characters")
	containerID := fs.String("container-id", "", "launcher-assigned ID of the agent container")
	if err := fs.Parse(args); err != nil {
		return err
	}
	keyHex, err := readSecret(*storeKeyFile, "store-key-file")
	if err != nil {
		return err
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return errors.New("-store-key-file must hold 64 hex characters")
	}
	st, err := store.Open(*storePath, key, *containerID)
	if err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: approvals list | approve N | deny N")
	}
	switch rest[0] {
	case "list":
		for i, a := range st.Pending() {
			fmt.Fprintf(out, "%d\t%s\t%s\tsource=%s rule=%s\thost=%s field=%s\tseen=%d last=%s\t%s\n",
				i, a.Type, a.ID, a.Source, a.Rule, a.Host, a.Position, a.Count, a.Last.Format(time.RFC3339), a.Reason)
		}
		return nil
	case "approve", "deny":
		if len(rest) != 2 {
			return errors.New("usage: approvals " + rest[0] + " N")
		}
		n, err := strconv.Atoi(rest[1])
		if err != nil {
			return fmt.Errorf("not a request number: %q", rest[1])
		}
		if err := st.Decide(n, rest[0] == "approve"); err != nil {
			return err
		}
		if err := st.Flush(); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s request %d\n", map[string]string{"approve": "approved", "deny": "denied"}[rest[0]], n)
		return nil
	}
	return errors.New("usage: approvals list | approve N | deny N")
}

// readSecret reads a one-line secret file. The value is never logged.
func readSecret(path, flagName string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("-%s is required", flagName)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("-%s: %w", flagName, err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("-%s is empty", flagName)
	}
	return s, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
