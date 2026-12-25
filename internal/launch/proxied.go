package launch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/app"
	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/standin"
	"redactproxy/internal/statedir"
	"redactproxy/internal/store"
	"redactproxy/internal/vendor"
)

// ProxiedNotice is said at each start of proxied mode: it protects less than a
// sandbox does.
const ProxiedNotice = "Proxied mode: there is no sandbox. What the agent runs on this computer has your real secrets and the whole network; only what it sends to its model through this address is searched for secrets."

// ProxiedDeps is what proxied mode needs of the program besides Deps.
type ProxiedDeps struct {
	// Client asks the models, through the network's proxy p if there is one. caFile
	// has the network's own CAs; "": none.
	Client func(p *netproxy.Proxy, caFile string) (*http.Client, error)
	// Git is fsproj.Config.Git for a folder.
	Git func(dir string) func(ctx context.Context, args ...string) ([]byte, error)
}

// ProxiedRun is proxied mode while it runs.
type ProxiedRun struct {
	*Running
	// URL is what the agent's base URLs begin with; the vendor follows (BaseURL).
	URL  string
	stop func() error
}

// BaseURL is the address that an agent takes for a vendor's API.
func (r *ProxiedRun) BaseURL(v vendor.Vendor) string { return r.URL + v.ID + v.BasePath }

// Stop ends it. The agent, if it runs still, reaches its model no longer.
func (r *ProxiedRun) Stop() error { return r.stop() }

// The files of proxied mode, in a directory of its own below the project's state: a
// store has one writer, and a sandbox may run beside it.
const (
	proxiedDir   = "proxied"
	proxiedToken = "token"
	proxiedLock  = "lock"
	proxiedLog   = "proxy.log"
)

// proxiedFlags are the ones of launch that mean something there.
var proxiedFlags = []string{"proxied", "workspace", "state-dir", "port", "declared-file", "declared-domains", "any-folder"}

// proxied checks what the command line says for proxied mode, and takes from
// the project's earlier launches what they know of its secrets. It saves nothing:
// each launch has to ask for the mode anew.
func (cfg *Config) proxied(d Deps) error {
	if cfg.Paranoid {
		return errors.New("launch: -proxied and -paranoid don't go together: paranoid mode is the sandbox's, and proxied mode has none. Choose one")
	}
	for _, f := range slices.Sorted(maps.Keys(cfg.Given)) {
		if cfg.Given[f] && !slices.Contains(proxiedFlags, f) && f != "paranoid" {
			return fmt.Errorf("launch: -%s is for the sandbox, and -proxied starts none", f)
		}
	}
	if fi, err := os.Stat(cfg.Workspace); err != nil || !fi.IsDir() {
		return fmt.Errorf("launch: workspace %s is not a directory", cfg.Workspace)
	}
	var err error
	if cfg.StateDir, err = StateDirOr(cfg.StateDir, cfg.Workspace); err != nil {
		return err
	}
	if why, _ := cfg.unfit(cfg.Workspace, homes(d.Home)); why != "" {
		return Unfit{cfg.Workspace + " " + why, elsewhere}
	}
	if u := somebodyElses(cfg.Workspace); u != nil {
		return *u
	}
	s, err := readSaved(cfg.StateDir)
	if err != nil {
		return err
	}
	if !cfg.Given["declared-file"] {
		cfg.DeclaredFile = s.DeclaredFile
	}
	if !cfg.Given["declared-domains"] {
		cfg.DeclaredDomains = s.DeclaredDomains
	}
	if s.PolicyFile != "" {
		if pc, err := gateway.ReadPolicyConfig(s.PolicyFile); err == nil && pc.Mode == gateway.ModeParanoid {
			fmt.Fprintf(d.Log, "%s asks for paranoid mode, which is the sandbox's: here the default rules search.\n", s.PolicyFile)
		}
	}
	if cfg.DeclaredFile != "" {
		return checkDeclared(cfg.DeclaredFile)
	}
	return nil
}

// Proxied starts proxied mode. Docker isn't asked for.
func Proxied(ctx context.Context, cfg Config, d Deps, p ProxiedDeps) (_ *ProxiedRun, err error) {
	cfg.Workspace = OnDisk(cfg.Workspace)
	if err := cfg.proxied(d); err != nil {
		return nil, err
	}
	dir := filepath.Join(cfg.StateDir, proxiedDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var undo []func()
	defer func() {
		if err != nil {
			for _, f := range slices.Backward(undo) {
				f()
			}
		}
	}()
	held, err := os.OpenFile(filepath.Join(dir, proxiedLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	undo = append(undo, func() { held.Close() })
	if !lock(held) {
		return nil, &Trouble{Cause: "proxied mode runs already for " + cfg.Workspace, Fix: "use the address that its window says, or stop it there with Ctrl-C"}
	}
	key, err := storeKey(d.Getenv, d.Keys)
	if err != nil {
		return nil, err
	}
	id, err := containerID(dir)
	if err != nil {
		return nil, err
	}
	token, err := keptToken(filepath.Join(dir, proxiedToken))
	if err != nil {
		return nil, err
	}
	if err := cfg.learnProxied(d, key, id, token, filepath.Join(dir, storeFile)); err != nil {
		return nil, otherKey(err)
	}
	nw, err := d.hostNetwork(ctx, dir)
	if err != nil {
		return nil, err
	}
	nw.close() // the way for a container
	nw.tell(d.Log)
	caFile := ""
	if nw.CA {
		caFile = filepath.Join(dir, networkCA)
	}
	client, err := p.Client(nw.proxy, caFile)
	if err != nil {
		return nil, err
	}
	var ls app.Listeners
	if ls.LLM, err = cfg.proxiedPort(d); err != nil {
		return nil, err
	}
	undo = append(undo, func() { ls.LLM.Close() })
	if ls.Host, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		return nil, err
	}
	undo = append(undo, func() { ls.Host.Close() })
	logs, err := os.OpenFile(filepath.Join(dir, proxiedLog), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	undo = append(undo, func() { logs.Close() })

	r := &ProxiedRun{URL: fmt.Sprintf("http://%s/%s/v/", ls.LLM.Addr(), token),
		Running: &Running{HostPort: ls.Host.Addr().(*net.TCPAddr).Port, ConsoleToken: randomHex(32), stateDir: dir, workspace: cfg.Workspace, proxied: true}}
	var declared []string
	if cfg.DeclaredFile != "" {
		b, err := os.ReadFile(cfg.DeclaredFile)
		if err != nil {
			return nil, err
		}
		declared, _, _ = app.ParseDeclared(b) // checked
	}
	running, cancel := context.WithCancel(context.WithoutCancel(ctx))
	ready, ended := make(chan struct{}), make(chan error, 1)
	ac := app.Config{StorePath: filepath.Join(dir, storeFile), StoreKey: key, ContainerID: id, Client: client, Declared: declared, VendorUpstreams: cfg.VendorUpstreams,
		DeclaredDomains: SplitList(cfg.DeclaredDomains), ProjectNames: cfg.names, Log: slog.New(slog.NewJSONHandler(logs, nil)),
		ConsoleToken: r.ConsoleToken, Files: &fsproj.Config{Real: cfg.Workspace, Git: p.Git(cfg.Workspace)}, Ready: func() { close(ready) }}
	go func() {
		ended <- app.RunProxied(running, ac, vendor.Proxied{Token: token, Workspace: cfg.Workspace}, filepath.Join(dir, "learning"), ls)
	}()
	r.stop = func() error {
		cancel()
		err := <-ended
		logs.Close()
		held.Close()
		return err
	}
	select {
	case <-ready:
		return r, nil
	case err = <-ended:
	case <-ctx.Done():
		cancel()
		<-ended
		err = ErrStopped
	}
	cancel()
	return nil, cmp.Or(err, errors.New("launch: proxied mode ended at its start"))
}

// learnProxied registers what is known before the files are read: the keys, and
// the values whose place says what they are.
func (cfg *Config) learnProxied(d Deps, key []byte, id, token, file string) error {
	st, err := store.Open(file, key, id)
	if err != nil {
		return err
	}
	if err := standin.Check(st); err != nil {
		return err
	}
	// No sandbox writes here: the files' names for their values are the user's.
	cfg.stopped = st.SandboxGone(time.Unix(1, 0))
	if err := app.HideKey(st, key); err != nil {
		return err
	}
	// Who has the address could have any marker resolved, and the agent's
	// environment has it.
	if _, err := st.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Ref: "the address of proxied mode"}); err != nil {
		return err
	}
	for _, v := range vendor.Vendors {
		if k := strings.TrimSpace(d.Getenv(v.Env)); k != "" {
			if _, err := vendor.BindKey(st, v.ID, k); err != nil {
				return err
			}
		}
	}
	found, err := d.search(cfg.Workspace, "", false)
	if err != nil {
		return err
	}
	var short int
	if cfg.discovered, short = usable(found); len(cfg.discovered) > 0 {
		fmt.Fprintf(d.Log, "Found %s in the project's settings files: the model gets stand-ins.\n", count(len(cfg.discovered), "secret"))
	}
	sayShort(d.Log, short)
	if err := cfg.registerFound(st); err != nil {
		return err
	}
	cfg.names = slices.Sorted(maps.Keys(detect.NewOwnNames(discover.OwnNames(cfg.Workspace))))
	return st.Flush()
}

// proxiedPort listens where the agent is told to go, on this computer's loopback.
func (cfg Config) proxiedPort(d Deps) (net.Listener, error) {
	port := cmp.Or(cfg.HostPort, 7100)
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err == nil {
		return l, nil
	}
	next := freePortAfter(port)
	if cfg.Given["port"] || next == 0 {
		return nil, &Trouble{Cause: fmt.Sprintf("port %d is in use by another program or project", port), Fix: "leave -port out: a free one is taken then"}
	}
	fmt.Fprintf(d.Log, "Port %d is in use: it is %d this time.\n", port, next)
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", next))
}

var tokenRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// keptToken is the project's token, made at the first start: an agent has the
// address in its settings, and it holds from one start to the next.
func keptToken(file string) (string, error) {
	if b, err := os.ReadFile(file); err == nil && tokenRE.MatchString(string(b)) {
		return string(b), nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	token := randomHex(32)
	return token, statedir.Write(file, []byte(token), 0o600)
}
