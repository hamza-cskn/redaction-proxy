// Command redactproxy runs the redaction proxy: the LLM endpoint (design
// §3.2), which Claude Code reaches through ANTHROPIC_BASE_URL, and the DNS
// sinkhole (§3.4).
package main

import (
	"bytes"
	"context"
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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/app"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
	"redactproxy/internal/scrub"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/store"
	"redactproxy/internal/unpack"
)

func main() {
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
}

func run(log *slog.Logger, args []string) error {
	if len(args) > 0 && args[0] == "approvals" {
		return approvalsCmd(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "unpack" {
		return unpackCmd(args[1:], os.Stdin, os.Stdout)
	}
	if len(args) > 0 && args[0] == "scrub" {
		return scrubCmd(args[1:])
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
		gwListen     = fs.String("gateway-listen", "", "address iptables redirects the agent's outbound TCP to; empty disables the gateway")
		policyFile   = fs.String("policy-file", "", "JSON gateway policy: mode, allow, passthrough (required with -gateway-listen)")
		caFile       = fs.String("ca-file", "/var/lib/redactproxy/ca.bin", "the proxy CA, encrypted with the store key; created on first start")
		caCertOut    = fs.String("ca-cert-out", "", "where to write the CA certificate (PEM) for the agent's trust stores")
		upstream     = fs.String("upstream", "https://api.anthropic.com", "Anthropic API base URL")
		apiKeyFile   = fs.String("api-key-file", "", "file holding the real Anthropic API key; empty forwards the client's own credentials (testing only)")
		storePath    = fs.String("store", "/var/lib/redactproxy/store.bin", "marker store file")
		storeKeyFile = fs.String("store-key-file", "", "file holding the store key as 64 hex characters (from the host keychain, via the launcher)")
		containerID  = fs.String("container-id", "", "launcher-assigned ID of the agent container")
		declaredFile = fs.String("declared-file", "", "optional JSON array of declared secrets (exact strings)")
		domains      = fs.String("declared-domains", "", "comma-separated domains whose names are secrets")
		mark         = fs.Int("mark", 0, "packet mark (SO_MARK) for the proxy's own connections; Linux only")
		dumpLimit    = fs.Int("dump-limit", 50, "personal-data values per tool result before it is withheld")
		sshSocket    = fs.String("ssh-agent-socket", "", "path of the ssh-agent socket file shared with the agent container; empty disables it")
		sshKeyFiles  stringList
	)
	fs.Var(&sshKeyFiles, "ssh-key-file", "an unencrypted SSH private key the ssh-agent socket signs with (repeatable)")
	if err := fs.Parse(args); err != nil {
		return app.Config{}, addrs{}, err
	}
	cfg := app.Config{StorePath: *storePath, ContainerID: *containerID, DumpLimit: *dumpLimit,
		DeclaredDomains: splitList(*domains), Log: log}
	if *apiKeyFile != "" {
		k, err := readSecret(*apiKeyFile, "api-key-file")
		if err != nil {
			return app.Config{}, addrs{}, err
		}
		cfg.APIKey = k
	} else {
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
	dialer, err := netutil.Dialer(*mark)
	if err != nil {
		return app.Config{}, addrs{}, err
	}
	if *gwListen != "" {
		if cfg.Policy, err = readPolicy(*policyFile); err != nil {
			return app.Config{}, addrs{}, err
		}
		// The proxy's own lookups and connections carry the mark, so they
		// leave the namespace instead of being redirected to itself (§3.1).
		res := &net.Resolver{PreferGo: true, Dial: dialer.DialContext}
		cfg.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return res.LookupNetIP(ctx, "ip", host)
		}
		cfg.Dial = dialer.DialContext
		cfg.OrigDst = netutil.OriginalDst
		cfg.CAPath, cfg.CACertOut = *caFile, *caCertOut
		self, err := os.Executable()
		if err != nil {
			return app.Config{}, addrs{}, err
		}
		cfg.Unpack = unpackProcess(self).Each
	}
	cfg.Client = &http.Client{Transport: &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 10 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
	}}
	return cfg, addrs{llm: *listen, dns: *dnsListen, gateway: *gwListen, sshAgent: *sshSocket}, nil
}

func readPolicy(path string) (*gateway.Policy, error) {
	if path == "" {
		return nil, errors.New("-policy-file is required with -gateway-listen")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("-policy-file: %w", err)
	}
	var pc gateway.PolicyConfig
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pc); err != nil {
		return nil, fmt.Errorf("-policy-file: %w", err)
	}
	return gateway.ParsePolicy(pc)
}

// stringList is a repeatable flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// scrubCmd is the pre-session scrub (§9), run by the launcher before the
// containers start. It writes scrubbed copies under -overlay (workspace/
// for untracked secret files, mounts/ for credential files to be mounted)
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

	untracked, err := scrub.Untracked(*workspace)
	if err != nil {
		return err
	}
	files, err := scrub.Workspace(*workspace, untracked, eng)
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
		s, err := scrub.File("mount:"+src, b, eng)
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
