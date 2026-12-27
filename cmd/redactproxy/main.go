// Command redactproxy is the redaction proxy around OpenCode: in the proxy
// container it serves the filesystem face, the console and UI face, the
// LLM endpoint, the DNS sinkhole and the gateway; on the host, "launch"
// starts a sandbox and stays in the foreground as its console.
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
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/app"
	"redactproxy/internal/console"
	"redactproxy/internal/firewall"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/launch"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/netutil"
	"redactproxy/internal/selftest"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/store"
	"redactproxy/internal/unpack"
)

func main() {
	if filepath.Base(os.Args[0]) == "git" { // the sandbox's git (gitexec.Shim)
		os.Exit(gitexec.Shim(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(start(os.Args[1:], runtime.GOOS))
}

// start runs the command line on the operating system goos, and returns the
// exit status.
func start(args []string, goos string) int {
	switch {
	case helpAsked(args):
		fmt.Print(usage)
		return 0
	case len(args) > 0 && (args[0] == "-version" || args[0] == "--version"):
		args = []string{"version"}
	case len(args) == 0 && terminal(os.Stdin) && terminal(os.Stdout):
		// The name alone, typed in a project: what everybody wants first.
		args = []string{"launch"}
	case len(args) > 0 && slices.Contains([]string{"-paranoid", "--paranoid", "-proxied", "--proxied"}, args[0]): // no flag of the proxy's
		args = append([]string{"launch"}, args...)
	case len(args) == 0: // the proxy itself never starts without flags
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	if goos == "windows" && hostCommands[args[0]] {
		fmt.Fprintln(os.Stderr, "redactproxy:", onWindows)
		return 1
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	var unknown unknownCommand
	switch err := launch.Full(run(log, args)); {
	case err == nil, errors.Is(err, flag.ErrHelp): // a command's -h: parseFlags has printed its flags
		return 0
	case errors.As(err, &unknown):
		fmt.Fprintf(os.Stderr, "redactproxy: %s\n\n%s", err, usage)
		return 2
	case args[0] == "acp":
		// An editor started this and shows its standard error: the reason
		// in plain words.
		fmt.Fprintln(os.Stderr, "redactproxy acp:", err)
	case plainErrors[args[0]] || terminal(os.Stderr):
		// A person typed it: the reason in plain words, not a log line, nor
		// the name of the package it comes from.
		fmt.Fprintln(screen{os.Stderr}, "redactproxy:", strings.TrimPrefix(err.Error(), "launch: "))
		if slices.ContainsFunc(args, isHold) {
			fmt.Fprint(os.Stderr, "\nPress Enter to close this window. ")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}
	default:
		log.Error("redactproxy failed", "err", err)
	}
	return 1
}

const usage = `redactproxy runs OpenCode in a sandbox that holds stand-ins in place of your secrets.

How to start: open a terminal, go into your project's folder, type redactproxy:

  cd my-project
  redactproxy

It needs Docker, and brings all the rest. "redactproxy doctor" says what is missing.

usage: redactproxy <command> [flags]

  launch      what the name alone does: start the sandbox for this folder, and stay as its console
  tui         open OpenCode on the running sandbox, in another terminal window
  stop        stop the sandbox of this folder, when its window is gone
  reset       remove the sandbox of this folder, with its sessions and settings
  setup       show what you opened for this folder at its start, ask again, or take it back
  key forget  take the model's key out of this computer's keychain, if you let it be kept there
  doctor      check that this computer has what it needs, and say how to fix what's missing
  acp         what an editor starts as its agent: the link to the project's running sandbox (docs/acp.md)
  discover    list the secret values launch would find in a workspace, never the values
  approvals   list or decide the waiting approvals of a sandbox that is stopped
  audit       print what the proxy decided for the project in this directory (-verify checks the file)
  completion  print shell completion (bash, zsh)
  version     print this build's version

"redactproxy <command> -h" lists a command's flags.

"redactproxy -paranoid" hides what is only perhaps a secret too. "redactproxy -proxied"
starts no sandbox and needs no Docker: your own agent runs on this computer, with your
real secrets, and only what it sends to its model is searched for them.
`

// plainErrors are the commands a person types: their failure is printed
// in plain words. The proxy and the commands of the containers log JSON.
var plainErrors = map[string]bool{"launch": true, "discover": true, "stop": true, "reset": true, "setup": true, "approvals": true, "completion": true, "version": true, "doctor": true, "tui": true, "audit": true, "key": true, "reach": true}

// hostCommands are those that need the sandbox, or this machine's Docker.
var hostCommands = map[string]bool{"launch": true, "tui": true, "acp": true, "stop": true, "reset": true, "setup": true, "doctor": true}

// onWindows is what they say there. The proxy's launcher is Linux's: it
// starts containers as the user, and keeps to the paths and modes of Linux.
const onWindows = "on Windows redactproxy runs inside WSL2, the Linux that comes with Windows. Paste this into PowerShell: it says all that is missing, and installs it in there:\n\n" +
	"  irm https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.ps1 | iex\n\n" +
	"Then open Ubuntu from the start menu, and type redactproxy there, in your project's folder"

// unknownCommand is a first word that is no command and no flag.
type unknownCommand string

func (u unknownCommand) Error() string { return fmt.Sprintf("unknown command %q", string(u)) }

// helpAsked reports whether the command line asks for the usage text.
func helpAsked(args []string) bool {
	return len(args) > 0 && slices.Contains([]string{"-h", "-help", "--help", "help"}, args[0])
}

// newFlags is a command's flag set. It prints nothing by itself: parseFlags does.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseFlags parses a command's flags. Asked for help, it prints them and
// returns flag.ErrHelp, which is no failure.
func parseFlags(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		name := "redactproxy " + fs.Name()
		if fs.Name() == "redactproxy" {
			name = "redactproxy (the proxy itself, in its container)"
		}
		fmt.Printf("usage: %s [flags]\n", name)
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
	}
	return err
}

// addrs are the addresses to listen on.
type addrs struct {
	llm, dns, gateway string
	sshAgent          string // a socket file path
	host              string // published on the host's loopback: console and UI face
	git               string // the git shim's endpoint
	ready             string // file written once the proxy serves
}

// run is what the command line says: a command, or the proxy itself, which
// starts with flags only. The test of the shell completion reads this chain.
func run(log *slog.Logger, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return serve(log, args)
	}
	name, args := args[0], args[1:]
	if name == "approvals" {
		return approvalsCmd(args, os.Stdout)
	}
	if name == "unpack" {
		return unpackCmd(args, os.Stdin, os.Stdout)
	}
	if name == "health" {
		return healthCmd(args)
	}
	if name == "launch" {
		return launchCmd(args)
	}
	if name == "acp" {
		return acpCmd(args)
	}
	if name == "acp-bridge" {
		return acpBridgeCmd(args)
	}
	if name == "stop" {
		return stopCmd(args)
	}
	if name == "reset" {
		return resetCmd(args)
	}
	if name == "setup" {
		return setupCmd(args)
	}
	if name == "discover" {
		return discoverCmd(args, os.Stdout, kubectl)
	}
	if name == "completion" {
		return completionCmd(args, os.Stdout)
	}
	if name == "selftest" {
		return selftestCmd(args, os.Getenv, os.Stdout, selftest.Run)
	}
	if name == "databases" { // in the sandbox, by the launcher
		return databasesCmd(args)
	}
	if name == "firewall" {
		return firewallCmd(log, args, runCommand, os.ReadFile)
	}
	if name == "routes" {
		return routesCmd(args, dockerLookup, runCommand)
	}
	if name == "key" {
		return keyCmd(args, screen{os.Stdout}, deps(launch.Exec, os.Stderr).Vault)
	}
	if name == "reach" { // doctor's, in a container
		return reachCmd(args)
	}
	if name == "tui" {
		return tuiCmd(args)
	}
	if name == "audit" {
		return auditCmd(args, os.Stdout)
	}
	if name == "doctor" {
		return doctorCmd(args, screen{os.Stdout}, launch.Exec)
	}
	if name == "version" {
		return versionCmd(os.Stdout)
	}
	return unknownCommand(name)
}

// serve is the proxy.
func serve(log *slog.Logger, args []string) error {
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
	if ls.Gateway, err = listenAt(at.gateway); err != nil {
		return err
	}
	if at.sshAgent != "" {
		if ls.SSHAgent, err = sshagent.Listen(at.sshAgent); err != nil {
			return err
		}
	}
	if ls.Host, err = listenAt(at.host); err != nil {
		return err
	}
	if ls.Git, err = listenAt(at.git); err != nil {
		return err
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

// listenAt listens on a TCP address; "" is none.
func listenAt(addr string) (net.Listener, error) {
	if addr == "" {
		return nil, nil
	}
	return net.Listen("tcp", addr)
}

// gitIn is git with args in real, a repository of the user's, for what it tracks
// and ignores (fsproj). It reads no settings of theirs, and so not whether they
// trust the repository of another user: their own git said yes, or the launcher
// had started nothing (launch.Folder).
func gitIn(ctx context.Context, real string, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", real, "-c", "safe.directory=" + real, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Env = []string{"HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "PATH=/usr/bin:/bin"}
	return cmd
}

// gitOf is gitIn for the projection of real; nil where that is no repository.
func gitOf(real string) func(ctx context.Context, args ...string) ([]byte, error) {
	if fi, err := os.Lstat(filepath.Join(real, ".git")); err != nil || !fi.IsDir() {
		return nil
	}
	return func(ctx context.Context, args ...string) ([]byte, error) {
		out, err := gitIn(ctx, real, args).Output()
		return out, gitexec.Said(err)
	}
}

// parse turns the command line into the app's configuration, reading the
// secret files it names. Secret values are never logged.
func parse(log *slog.Logger, args []string) (cfg app.Config, at addrs, err error) {
	fs := newFlags("redactproxy")
	var (
		listen       = fs.String("listen", "127.0.0.1:8080", "address of the vendor face, the sandbox's LLM traffic")
		dnsListen    = fs.String("dns-listen", "", "address of the DNS sinkhole, UDP and TCP; empty disables it")
		gwListen     = fs.String("gateway-listen", "", "address the firewall redirects the agent's outbound TCP to; empty disables the gateway")
		policyFile   = fs.String("policy-file", "", "JSON gateway policy: mode, allow, passthrough (required with -gateway-listen)")
		caFile       = fs.String("ca-file", "/var/lib/redactproxy/ca.bin", "the proxy CA, encrypted with the store key; created on first start")
		caCertOut    = fs.String("ca-cert-out", "", "where to write the CA certificate (PEM) for the agent's trust stores")
		vendorFile   = fs.String("vendor-keys-file", "", "JSON object of the LLM vendors' real keys by vendor ID")
		vendorUps    stringList
		storePath    = fs.String("store", "/var/lib/redactproxy/store.bin", "marker store file")
		storeKeyFile = fs.String("store-key-file", "", "file holding the store key as 64 hex characters (from the host keychain, via the launcher)")
		containerID  = fs.String("container-id", "", "launcher-assigned ID of the agent container")
		declaredFile = fs.String("declared-file", "", "optional JSON array of declared secrets (exact strings)")
		domains      = fs.String("declared-domains", "", "comma-separated domains whose names are secrets")
		names        = fs.String("project-names", "", "comma-separated names that the project has for itself, which are no secrets")
		sshSocket    = fs.String("ssh-agent-socket", "", "path of the ssh-agent socket file shared with the sandbox; empty disables it")
		sshKeyFiles  stringList
		kubeHosts    stringList
		debugVendor  = fs.Bool("debug-vendor", false, "log what the sandbox sends the vendor face: paths, header and body key names, the model, the credential's kind, and the start of a vendor's error answer, masked; no secret value (testing only)")
		readyFile    = fs.String("ready-file", "", "file written once the proxy serves; the container's health check looks for it")
		upstreamCA   = fs.String("upstream-ca-file", "", "PEM certificates trusted for allowlisted hosts besides the system roots (private CAs)")
		networkProxy = fs.String("network-proxy-file", "", "the proxy the host's network has in front of the internet (JSON, internal/netproxy)")
		networkCA    = fs.String("network-ca-file", "", "PEM certificates of the CAs of the host's network, trusted for every host besides the system roots")
	)
	hostListen := fs.String("host-listen", "", "address of the console and UI face, published on the host's loopback; empty disables it")
	consoleFile := fs.String("console-token-file", "", "file holding the console's token (with -host-listen)")
	uiPwFile := fs.String("ui-password-file", "", "file holding the TUI's password; with -sandbox-url, the host listener serves the UI face")
	sandboxURL := fs.String("sandbox-url", "", "the sandbox's OpenCode server")
	sandboxPwFile := fs.String("sandbox-password-file", "", "file holding the password of the sandbox's server, or of its bridge")
	hostWS := fs.String("host-workspace", "", "the workspace's path on the host, as the TUI or the editor names it")
	acpBridge := fs.String("acp-bridge", "", "the address of the agent's bridge in the sandbox; with it, the host listener serves the ACP face")
	acpPwFile := fs.String("acp-password-file", "", "file holding the password of the host's redactproxy acp (with -acp-bridge)")
	realDir := fs.String("workspace-real", "", "the real workspace; with -projection, the filesystem face projects it")
	projDir := fs.String("projection", "", "the projection the sandbox mounts")
	var dirs, letFiles stringList
	fs.Var(&letFiles, "let-file", "a file of the workspace that git ignores and the user let the sandbox have, by its path from the root (repeatable; the launcher sets it)")
	fs.Var(&dirs, "dir", "real=projection=name: a directory projected beside the workspace, known to the sandbox as name (repeatable; the launcher sets it)")
	gitListen := fs.String("git-listen", "", "address of the git endpoint for the sandbox's git shim; empty disables it (needs -workspace-real)")
	gitWorkTree := fs.String("git-worktree", "", "the path the sandbox knows the workspace by")
	gitName := fs.String("git-user-name", "", "committer name for the sandbox's commits")
	gitEmail := fs.String("git-user-email", "", "committer email for the sandbox's commits")
	gitKnownHosts := fs.String("git-known-hosts", "", "a known_hosts file with the host keys of the repository's SSH remotes")
	databases := fs.String("databases-socket", "", "the launcher's socket to the databases on the host's loopback (internal/database)")
	databasesHost := fs.String("databases-host", "", "the host's name, where Docker runs in a virtual machine and that socket leads nowhere")
	published := fs.Int("published-port", 0, "the host's loopback port of -host-listen")
	fs.Var(&vendorUps, "vendor-upstream", "id=URL: a vendor's base URL in place of the built-in one (repeatable; tests)")
	fs.Var(&kubeHosts, "kube-api-host", "a Kubernetes API server of a mounted kubeconfig, whose watches stream event by event (repeatable; the launcher sets it)")
	fs.Var(&sshKeyFiles, "ssh-key-file", "an unencrypted SSH private key the ssh-agent socket signs with (repeatable)")
	if err := parseFlags(fs, args); err != nil {
		return cfg, at, err
	}
	cfg = app.Config{KubeAPIHosts: kubeHosts, StorePath: *storePath, ContainerID: *containerID, DeclaredDomains: launch.SplitList(*domains), ProjectNames: launch.SplitList(*names), Log: log,
		AuditPath: filepath.Join(filepath.Dir(*storePath), "audit.ndjson"), DatabasesSocket: *databases, DatabasesHost: *databasesHost, HostPort: uint16(*published),
		VendorKeys: map[string]string{}, VendorUpstreams: map[string]string{}, DebugVendor: *debugVendor}
	if *vendorFile != "" {
		s, err := readSecret(*vendorFile, "vendor-keys-file")
		if err != nil {
			return cfg, at, err
		}
		if err := json.Unmarshal([]byte(s), &cfg.VendorKeys); err != nil {
			return cfg, at, errors.New("-vendor-keys-file must hold a JSON object of strings")
		}
	}
	for _, kv := range vendorUps {
		id, u, ok := strings.Cut(kv, "=")
		if pu, err := url.Parse(u); !ok || err != nil || pu.Scheme == "" || pu.Host == "" {
			return cfg, at, fmt.Errorf("-vendor-upstream %q: want id=URL", kv)
		}
		cfg.VendorUpstreams[id] = u
	}
	if cfg.StoreKey, err = readStoreKey(*storeKeyFile); err != nil {
		return cfg, at, err
	}
	if *declaredFile != "" {
		b, err := os.ReadFile(*declaredFile)
		if err != nil {
			return cfg, at, fmt.Errorf("-declared-file: %w", err)
		}
		values, short, err := app.ParseDeclared(b)
		if err != nil {
			return cfg, at, fmt.Errorf("-declared-file: %w", err)
		}
		for _, i := range short {
			log.Warn("short declared secret matches widely", "entry", i)
		}
		cfg.Declared = values
	}
	if (*sshSocket == "") != (len(sshKeyFiles) == 0) {
		return cfg, at, errors.New("-ssh-agent-socket and -ssh-key-file go together")
	}
	for _, f := range sshKeyFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			return cfg, at, fmt.Errorf("-ssh-key-file: %w", err)
		}
		cfg.SSHKeys = append(cfg.SSHKeys, sshagent.File{Name: filepath.Base(f), PEM: b})
	}
	if *hostListen != "" {
		if cfg.ConsoleToken, err = readSecret(*consoleFile, "console-token-file"); err != nil {
			return cfg, at, err
		}
	}
	if *sandboxURL != "" {
		u, err := url.Parse(*sandboxURL)
		if err != nil || u.Host == "" {
			return cfg, at, errors.New("invalid -sandbox-url")
		}
		cfg.UI = &app.UIConfig{Sandbox: u, HostWorkspace: *hostWS}
		if cfg.UI.Password, err = readSecret(*uiPwFile, "ui-password-file"); err != nil {
			return cfg, at, err
		}
		if cfg.UI.SandboxPassword, err = readSecret(*sandboxPwFile, "sandbox-password-file"); err != nil {
			return cfg, at, err
		}
	}
	if *acpBridge != "" {
		cfg.ACP = &app.ACPConfig{Bridge: *acpBridge, HostWorkspace: *hostWS}
		if cfg.ACP.Password, err = readSecret(*acpPwFile, "acp-password-file"); err != nil {
			return cfg, at, err
		}
		if cfg.ACP.BridgePassword, err = readSecret(*sandboxPwFile, "sandbox-password-file"); err != nil {
			return cfg, at, err
		}
	}
	if (*realDir == "") != (*projDir == "") {
		return cfg, at, errors.New("-workspace-real and -projection go together")
	}
	// A repository's file list is git's: what it ignores stays out.
	if *realDir != "" {
		cfg.Files = &fsproj.Config{Real: *realDir, Proj: *projDir, State: filepath.Dir(*storePath), Git: gitOf(*realDir), Let: letFiles}
	}
	for _, d := range dirs {
		v := strings.SplitN(d, "=", 3)
		if len(v) != 3 || v[0] == "" || v[1] == "" || !path.IsAbs(v[2]) || path.Clean(v[2]) != v[2] || v[2] == "/" {
			return cfg, at, fmt.Errorf("-dir %q: want real=projection=name, the name an absolute path", d)
		}
		cfg.Dirs = append(cfg.Dirs, fsproj.Config{Real: v[0], Proj: v[1], Name: v[2], State: filepath.Dir(*storePath), Git: gitOf(v[0])})
	}
	if *gitListen != "" {
		if *realDir == "" || *gitWorkTree == "" {
			return cfg, at, errors.New("-git-listen needs -workspace-real and -git-worktree")
		}
		cfg.Git = &gitexec.Config{WorkTree: *realDir, Sandbox: *gitWorkTree, UserName: *gitName, UserEmail: *gitEmail,
			KnownHosts: *gitKnownHosts}
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	through, networkRoots, err := hostNetwork(*networkProxy, *networkCA, dialer.DialContext)
	if err != nil {
		return cfg, at, err
	}
	cfg.NetworkProxy, cfg.UpstreamRoots = through, networkRoots
	if *gwListen != "" {
		if cfg.Policy, err = readPolicy(*policyFile); err != nil {
			return cfg, at, err
		}
		// The proxy's own lookups and connections aren't redirected: the
		// rules match what arrives from the agent (docs/network.md).
		cfg.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
		cfg.Dial = dialer.DialContext
		cfg.Never = func() []netip.Addr { return ownAddrs(os.ReadFile) }
		cfg.OrigDst = netutil.OriginalDst
		cfg.CAPath, cfg.CACertOut = *caFile, *caCertOut
		self, err := os.Executable()
		if err != nil {
			return cfg, at, err
		}
		cfg.Unpack = unpackProcess(self).Each
		if *upstreamCA != "" {
			if cfg.UpstreamRoots, err = readRoots("-upstream-ca-file", *upstreamCA, *networkCA); err != nil {
				return cfg, at, err
			}
		}
	}
	at = addrs{llm: *listen, dns: *dnsListen, gateway: *gwListen, sshAgent: *sshSocket, host: *hostListen, git: *gitListen, ready: *readyFile}
	cfg.Client = modelClient(cfg.NetworkProxy, networkRoots, dialer.DialContext)
	return cfg, at, nil
}

// modelClient asks the models. It goes the way the sandbox's HTTPS goes, and trusts
// the network's CAs too, but not those of the user's own hosts and clusters.
func modelClient(p *netproxy.Proxy, roots *x509.CertPool, dial netproxy.Dialer) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext:           dial,
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: 10 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
		DialTLSContext:        verifiedDial(p, roots, dial, "h2", "http/1.1"),
	}}
}

// firewallCmd installs the rules of the proxy's network namespace
// (docs/network.md). The image's entrypoint runs it as root with NET_ADMIN,
// before the proxy, which then runs as the launcher's user with no
// capabilities.
func firewallCmd(log *slog.Logger, args []string, run firewall.Runner, readFile func(string) ([]byte, error)) error {
	fs := newFlags("firewall")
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
	fs.Func("host-port", "the port published on the host's loopback (console, UI face)", port(&c.HostPort))
	if err := parseFlags(fs, args); err != nil {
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
	fs := newFlags("routes")
	name := fs.String("proxy", "proxy", "the proxy container's name on the sandbox network")
	if err := parseFlags(fs, args); err != nil {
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

// ownAddrs are the proxy's own addresses and its default gateways (the
// Docker host): the gateway never dials them for the sandbox.
func ownAddrs(readFile func(string) ([]byte, error)) []netip.Addr {
	var out []netip.Addr
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, p.Addr())
			}
		}
	}
	return append(out, defaultGateways(readFile)...)
}

// defaultGateways reads the IPv4 default routes' gateways from
// /proc/net/route (little-endian hex).
func defaultGateways(readFile func(string) ([]byte, error)) []netip.Addr {
	b, err := readFile("/proc/net/route")
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		g, err := hex.DecodeString(f[2])
		if err != nil || len(g) != 4 {
			continue
		}
		out = append(out, netip.AddrFrom4([4]byte{g[3], g[2], g[1], g[0]}))
	}
	return out
}

// readRoots returns the system roots plus the certificates in the files; an
// empty name is no file. flag is the one the first comes from.
func readRoots(flag string, files ...string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	for _, f := range files {
		if f == "" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", flag, err)
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New(flag + " holds no PEM certificate")
		}
	}
	return pool, nil
}

// hostNetwork reads what the launcher found of the network this computer is
// in: its proxy, nil for none, and what is trusted there, nil for the
// system's own CAs.
func hostNetwork(proxyFile, caFile string, dial netproxy.Dialer) (*netproxy.Proxy, *x509.CertPool, error) {
	var roots *x509.CertPool
	if caFile != "" {
		var err error
		if roots, err = readRoots("-network-ca-file", caFile); err != nil {
			return nil, nil, err
		}
	}
	if proxyFile == "" {
		return nil, roots, nil
	}
	b, err := os.ReadFile(proxyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("-network-proxy-file: %w", err)
	}
	var s netproxy.Settings
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, nil, errors.New("-network-proxy-file is malformed") // it may hold a password
	}
	p, err := netproxy.New(s, dial, roots)
	return p, roots, err
}

// verifiedDial opens TLS connections in that network.
func verifiedDial(p *netproxy.Proxy, roots *x509.CertPool, dial netproxy.Dialer, protos ...string) netproxy.Dialer {
	if p != nil {
		dial = p.DialContext
	}
	return netutil.DialTLS(dial, roots, 15*time.Second, protos...)
}

// reachCmd looks out of a container, the way the proxy in one goes.
func reachCmd(args []string) error {
	fs := newFlags("reach")
	proxyFile, caFile := fs.String("network-proxy-file", "", ""), fs.String("network-ca-file", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dial := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	p, roots, err := hostNetwork(*proxyFile, *caFile, dial)
	if err != nil {
		return err
	}
	if why := launch.Reach(context.Background(), fs.Args(), verifiedDial(p, roots, dial)); why != "" {
		return errors.New(why)
	}
	return nil
}

// runCommand runs a tool with stdin (the firewall's iptables and ip commands).
func runCommand(stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.CombinedOutput()
}

// selftestCmd runs inside the agent container: one JSON line per
// check; it fails if an isolation check failed.
func selftestCmd(args []string, getenv func(string) string, out io.Writer,
	run func(context.Context, selftest.Config) []selftest.Result) error {
	fs := newFlags("selftest")
	allowed := fs.String("allowed-url", "", "an allowlisted HTTPS URL, to check which tools trust the proxy CA")
	bridge := fs.String("bridge", "", "the address of the agent's bridge, to check that it refuses a wrong password")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	rs := run(context.Background(), selftest.Config{AllowedURL: *allowed, Bridge: *bridge})
	enc := json.NewEncoder(out)
	for _, r := range rs {
		enc.Encode(r)
	}
	if !selftest.Passed(rs) {
		return errors.New("self-test failed: the sandbox can get around the proxy")
	}
	return nil
}

// versionCmd prints the build's version, as Go recorded it: for a build
// from a checkout, its commit's time and hash.
func versionCmd(out io.Writer) error {
	v := "unknown"
	if bi, ok := debug.ReadBuildInfo(); ok {
		v = bi.Main.Version
	}
	_, err := fmt.Fprintln(out, "redactproxy", v)
	return err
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

// unpackProcess runs the decoders in a child process: this binary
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
// queued, in the console's words. It runs between sessions, when the
// proxy isn't using the store; a "deny" there only takes the request off the
// list. Usage: redactproxy approvals [flags] list | approve N | deny N
func approvalsCmd(args []string, out io.Writer) error {
	fs := newFlags("approvals")
	storePath := fs.String("store", "/var/lib/redactproxy/store.bin", "marker store file")
	storeKeyFile := fs.String("store-key-file", "", "file holding the store key as 64 hex characters")
	containerID := fs.String("container-id", "", "launcher-assigned ID of the agent container")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	key, err := readStoreKey(*storeKeyFile)
	if err != nil {
		return err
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
		for _, a := range st.Pending() {
			console.Explain(st, nil, &a)
			fmt.Fprintf(out, "%s\n  %s, id=%s, field=%s, seen=%d, last=%s\n", console.Brief(a), a.Type, a.ID, a.Position, a.Count, a.Last.Format(time.RFC3339))
		}
		for _, a := range st.Allowed() {
			console.Explain(st, nil, &a)
			fmt.Fprintf(out, "ALLOWED %d: the agent may %s\n  %s, id=%s, field=%s\n", a.N, console.Deed(a), a.Type, a.ID, a.Position)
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
		a, err := st.DecideNumber(n, rest[0] == "approve")
		if err != nil {
			return err
		}
		if err := st.Flush(); err != nil {
			return err
		}
		console.Explain(st, nil, &a)
		if rest[0] == "approve" {
			fmt.Fprintf(out, "Allowed: the agent may %s.\n", console.Deed(a))
		} else {
			fmt.Fprintf(out, "Denied: the agent may not %s. You are asked if it tries again.\n", console.Deed(a))
		}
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

// readStoreKey reads the file of -store-key-file.
func readStoreKey(path string) ([]byte, error) {
	s, err := readSecret(path, "store-key-file")
	if err != nil {
		return nil, err
	}
	key, ok := launch.ParseStoreKey(s)
	if !ok {
		return nil, errors.New("-store-key-file must hold 64 hex characters")
	}
	return key, nil
}
