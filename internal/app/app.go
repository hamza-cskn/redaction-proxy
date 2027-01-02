// Package app wires the proxy's parts together: the marker store, the
// detection engine, the alarm bus, the filesystem face (projection), the
// host-facing listener (console, UI face or ACP face), the LLM endpoint, the DNS
// sinkhole and the gateway. It takes ready listeners, so tests run the
// whole proxy on ephemeral ports.
package app

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/acpface"
	"redactproxy/internal/acplink"
	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/ca"
	"redactproxy/internal/console"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/egress"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/marker"
	"redactproxy/internal/mysql"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/netutil"
	"redactproxy/internal/postgres"
	"redactproxy/internal/redis"
	"redactproxy/internal/scrub"
	"redactproxy/internal/sinkhole"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/uiface"
	"redactproxy/internal/unpack"
	"redactproxy/internal/vendor"
)

// Config holds everything the proxy needs, already read and validated.
type Config struct {
	// VendorKeys are the LLM vendors' real keys by vendor ID; the vendor
	// face serves on Listeners.LLM.
	VendorKeys      map[string]string
	VendorUpstreams map[string]string // vendor ID → base URL, overriding the table (tests)
	DebugVendor     bool              // log what the sandbox sends the vendor face, never a secret value
	Client          *http.Client      // for upstream requests
	StorePath       string
	StoreKey        []byte // 32 bytes, from the host keychain via the launcher
	ContainerID     string // launcher-assigned
	Declared        []string
	DeclaredDomains []string
	ProjectNames    []string // what the project calls itself (detect.OwnNames)
	Log             *slog.Logger
	// AuditPath, if set, is the audit trail's file (internal/audit).
	AuditPath string

	// The egress gateway, used when Listeners.Gateway is set.
	Policy  *gateway.Policy
	OrigDst func(net.Conn) (netip.AddrPort, error)                       // SO_ORIGINAL_DST in the container
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error) // real DNS, not the sinkhole
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// NetworkProxy is the proxy of the host's network, or nil; Client goes
	// through it of its own.
	NetworkProxy *netproxy.Proxy
	Never        func() []netip.Addr // addresses never dialed: the proxy's own, its gateway
	CAPath       string              // the proxy CA, encrypted with a key derived from StoreKey
	// DatabasesSocket leads to the databases on the user's computer (database.Relay), and
	// DatabasesHost is a name for that computer where the socket leads nowhere; "": none.
	// HostPort is where the console is there: no database.
	DatabasesSocket, DatabasesHost string
	HostPort                       uint16
	// CACertOut, if set, receives the CA certificate (PEM) for the agent
	// container's trust stores.
	CACertOut     string
	UpstreamRoots *x509.CertPool // nil: the system roots
	// KubeAPIHosts are the Kubernetes API servers of the kubeconfigs the
	// user mounted, read on the real side by the launcher: their watches
	// go on event by event, their large bodies are read whole.
	KubeAPIHosts []string
	// Unpack decodes git packs and archives, in a separate process in the
	// binary; nil decodes in this process.
	Unpack func(ctx context.Context, kind string, input []byte, fn func(unpack.Chunk) error) error

	// SSHKeys are served on Listeners.SSHAgent.
	SSHKeys []sshagent.File

	// Files, if set, is the filesystem face: the projection of the real
	// workspace the sandbox mounts. Its Engine, Store, Alarms
	// and Log are filled in here.
	Files *fsproj.Config
	// Dirs are directories projected beside the workspace, each as the
	// workspace is (launch -mount); the same fields are filled in.
	Dirs []fsproj.Config

	// Git runs the sandbox's git commands on the real repository, served
	// on Listeners.Git. It needs Files: its Sync and Log are filled in here.
	Git *gitexec.Config

	// UI, if set, is the UI face on Listeners.Host.
	UI *UIConfig
	// ACP, if set, is the ACP face on Listeners.Host: an editor on the host
	// talks to the agent in the sandbox (internal/acplink).
	ACP *ACPConfig
	// ConsoleToken guards the console on Listeners.Host.
	ConsoleToken string
	// Alarms, if set, is the bus; Run makes one otherwise.
	Alarms *alarm.Bus

	// Ready, if set, is called once every listener is served.
	Ready func()
}

// UIConfig is what the UI face needs besides the store and the engine.
type UIConfig struct {
	Sandbox         *url.URL // the sandbox's OpenCode server
	SandboxPassword string
	Password        string // the TUI's
	HostWorkspace   string
}

// ACPConfig is what the ACP face needs besides the store and the engine.
type ACPConfig struct {
	Bridge         string // the address of the agent's bridge in the sandbox
	BridgePassword string
	Password       string // the host's "redactproxy acp"
	HostWorkspace  string
}

// Listeners are the sockets the proxy serves. All but LLM are optional.
type Listeners struct {
	LLM      net.Listener
	DNSUDP   net.PacketConn
	DNSTCP   net.Listener
	Gateway  net.Listener
	SSHAgent net.Listener // a socket file shared with the sandbox
	Git      net.Listener // the git shim's endpoint
	Host     net.Listener // published on the host's loopback: console, and UI face or ACP face
}

// Run serves until ctx is done, then shuts down and writes the store.
func Run(ctx context.Context, cfg Config, ls Listeners) error {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if ls.Gateway != nil && (cfg.Policy == nil || cfg.OrigDst == nil || cfg.Resolve == nil || cfg.Dial == nil || cfg.CAPath == "") {
		return errors.New("app: the gateway needs a policy, a CA path, OrigDst, Resolve and Dial")
	}
	if ls.Host != nil && cfg.ConsoleToken == "" {
		return errors.New("app: the host listener needs a console token")
	}
	if ls.Git != nil && (cfg.Git == nil || cfg.Files == nil) {
		return errors.New("app: the git endpoint needs its configuration and the filesystem face")
	}
	var keys *sshagent.Agent
	if ls.SSHAgent != nil {
		var err error
		if keys, err = sshagent.New(cfg.SSHKeys); err != nil {
			return err
		}
	}
	bus := cfg.Alarms
	if bus == nil {
		bus = alarm.New(alarm.Config{Log: cfg.Log})
	}
	st, err := store.Open(cfg.StorePath, cfg.StoreKey, cfg.ContainerID)
	if err != nil {
		return err
	}
	if err := standin.Check(st); err != nil {
		return err
	}
	var aud *audit.Log
	if cfg.AuditPath != "" {
		if aud, err = audit.Open(cfg.AuditPath, cfg.Log); err != nil {
			return err
		}
		defer aud.Close()
	}
	announceApprovals(st, bus, cfg.Log, aud)
	if err := HideKey(st, cfg.StoreKey); err != nil {
		return err
	}
	if err := registerDeclared(cfg.Log, st, cfg.Declared); err != nil {
		return err
	}
	paranoid := cfg.Policy != nil && cfg.Policy.Mode == gateway.ModeParanoid
	shown, err := unredacted(cfg, paranoid)
	if err != nil {
		return err
	}
	// The ignored settings files that the user let the sandbox have, and that are code.
	var code []string
	if cfg.Files != nil {
		for _, f := range cfg.Files.Let {
			if fsproj.LetAsCode(f) {
				code = append(code, f)
			}
		}
	}
	eng := detect.New(st, detect.Config{DeclaredDomains: cfg.DeclaredDomains, ProjectNames: cfg.ProjectNames, Paranoid: paranoid, Unredacted: shown, SecretCode: code})
	unlearned := 0
	if shown != nil {
		// Before any file is read: what the files outside the tests have is found again.
		unlearned = st.Unlearn(func(ref string) bool { return shownAsIs(eng, ref) })
	}
	if aud != nil {
		aud.Hide = hideKnown(eng)
		aud.Record(audit.Event{Event: audit.SessionStart})
		defer aud.Record(audit.Event{Event: audit.SessionStop})
	}
	var open []string
	if cfg.Policy != nil {
		open = cfg.Policy.Databases()
	}
	book := database.NewBook(database.Config{Open: open, Closed: []uint16{cfg.HostPort},
		Never: func(a netip.Addr) bool { return gateway.NoDatabase(a, cfg.Never) },
		Dial:  database.Computer{Socket: cfg.DatabasesSocket, Name: cfg.DatabasesHost, Net: cfg.Dial}.Dial})
	// The sandbox starts once the proxy is healthy: the projections are
	// complete before anything in the sandbox reads them.
	project := func(fc fsproj.Config) (*fsproj.Projector, error) {
		fc.Engine, fc.Store, fc.Alarms, fc.Log = eng, st, bus, cfg.Log
		p, err := fsproj.New(fc)
		if err != nil {
			return nil, err
		}
		if err := p.Initial(ctx); err != nil {
			p.Close()
			return nil, err
		}
		return p, nil
	}
	var files *fsproj.Projector
	if cfg.Files != nil {
		fc := *cfg.Files
		fc.Databases = book.Names
		if files, err = project(fc); err != nil {
			return err
		}
		defer files.Close()
	}
	var trees []*fsproj.Projector
	for _, fc := range cfg.Dirs {
		dir, err := project(fc)
		if err != nil {
			return err
		}
		defer dir.Close()
		trees = append(trees, dir)
	}
	h, err := vendor.New(vendor.Config{Keys: cfg.VendorKeys, Upstreams: cfg.VendorUpstreams, Engine: eng, Store: st,
		Alarms: bus, Client: cfg.Client, Log: cfg.Log, Debug: cfg.DebugVendor})
	if err != nil {
		return err
	}
	// The trees share what is known, and a vendor's key is known only now:
	// nothing of it is in clear in what was projected before.
	if files != nil {
		trees = append(trees, files)
	}
	if err := fsproj.CatchUp(trees...); err != nil {
		return err
	}
	tellShown(cfg, bus, aud, trees, shown != nil, unlearned)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}

	errc := make(chan error, 8)
	go func() { errc <- srv.Serve(ls.LLM) }()
	cfg.Log.Info("vendor face listening", "addr", ls.LLM.Addr().String(), "vendors", h.IDs(), "container", cfg.ContainerID)
	find := func(s string) []marker.Match { return standin.FindAll(st, s) }
	// A dictionary value in clear in a name the sandbox looks up or dials.
	known := func(s string) (string, string, bool) {
		if hits := eng.SentHits(standin.Blank(st, s)); len(hits) > 0 {
			return hits[0].ID, string(hits[0].Type), true
		}
		return "", "", false
	}
	names := sinkhole.New(sinkhole.Config{Log: cfg.Log, MarkerKnown: func(m marker.Match) bool {
		e, ok := st.InScope(m.ID)
		return ok && e.Type == m.Type
	}, Find: find, Known: known, Alarm: bus.Raise})
	if ls.DNSUDP != nil {
		go func() { errc <- names.ServeUDP(ls.DNSUDP) }()
	}
	if ls.DNSTCP != nil {
		go func() { errc <- names.ServeTCP(ls.DNSTCP) }()
	}
	var host, git *http.Server
	var acp *acplink.Route
	var gerr error
	var gw *gateway.Gateway
	if ls.Gateway != nil {
		if gw, gerr = startGateway(cfg, st, eng, names, bus, known, aud, book); gerr == nil {
			go func() { errc <- gw.Serve(ls.Gateway) }()
			cfg.Log.Info("gateway listening", "addr", ls.Gateway.Addr().String(), "mode", string(cfg.Policy.Mode))
		}
	}
	if gerr != nil {
		// The LLM endpoint and the sinkhole serve already: they are shut
		// down below, as when a part stops.
		err = gerr
	} else {
		if keys != nil {
			go func() { errc <- keys.Serve(ls.SSHAgent) }()
			cfg.Log.Info("ssh-agent socket listening", "path", ls.SSHAgent.Addr().String(), "keys", len(cfg.SSHKeys))
		}
		for _, tree := range trees {
			go tree.Run(ctx)
		}
		if ls.Git != nil {
			gitSrv := gitexec.New(gitConfig(cfg, st, files, gw), eng)
			defer gitSrv.Close()
			// Before the sandbox starts, and only where git answers there: "go build"
			// asks the repository that it finds for its commit, and stops if every
			// command is refused, as with a submodule.
			if gitSrv.Answers(ctx) {
				if err := files.GitDir(); err != nil {
					cfg.Log.Warn("the sandbox has no .git", "err", err)
				}
			}
			git = &http.Server{Handler: gitSrv, ReadHeaderTimeout: 10 * time.Second}
			go func() { errc <- git.Serve(ls.Git) }()
			cfg.Log.Info("git endpoint listening", "addr", ls.Git.Addr().String())
		}
		if ls.Host != nil {
			cons := &console.Handler{Token: cfg.ConsoleToken, Alarms: bus, Approvals: st, Find: find, Declared: cfg.Declared,
				Standin: func(id string) (string, bool) { return standin.OfKey(st, id) }, Audit: aud}
			if cfg.Files != nil {
				cons.File = workspaceFile(cfg.Files.Real)
			}
			if gw != nil {
				cons.Allow, cons.Databases = cfg.Policy.Allow, book
			}
			if len(trees) > 0 {
				cons.Unwritten = func(ctx context.Context) fsproj.Unwritten {
					all := fsproj.Unwritten{Files: map[string]string{}, Kept: true}
					for _, tree := range trees {
						u := tree.Unwritten(ctx)
						maps.Copy(all.Files, u.Files)
						all.Kept = all.Kept && u.Kept
					}
					return all
				}
			}
			mux := http.NewServeMux()
			mux.Handle(console.Prefix, cons)
			acp = userFace(mux, cfg, st, eng, bus)
			host = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
			go func() { errc <- host.Serve(ls.Host) }()
			cfg.Log.Info("host listener serving", "addr", ls.Host.Addr().String())
		}
		go book.Watch(ctx)
		if cfg.Ready != nil {
			cfg.Ready()
		}
		select {
		case err = <-errc:
		case <-ctx.Done():
		}
		// The sandbox has stopped: it depends on the proxy, so compose stops it
		// first. What it wrote last is taken before compose loses its patience,
		// after ten seconds.
		last, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		for _, tree := range trees {
			tree.Last(last)
		}
		cancel()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
	// Shutdown closes only the listener Serve has begun with: when a
	// part stops right away, Serve may not have, and Run would return
	// with the LLM endpoint still open.
	for _, l := range []io.Closer{ls.LLM, ls.DNSUDP, ls.DNSTCP, ls.Gateway, ls.SSHAgent} {
		if l != nil {
			l.Close()
		}
	}
	if host != nil {
		host.Close() // event streams never go idle
	}
	if acp != nil {
		acp.Close() // an editor's link is no longer the server's to close
	}
	if git != nil {
		git.Shutdown(shutdown) // a running git ends first, and removes its locks
	}
	if ls.Git != nil {
		ls.Git.Close()
	}
	if ferr := st.Flush(); err == nil {
		err = ferr
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// gitConfig is the git endpoint's configuration, with files, the projection of
// the repository that it runs in. gw may be nil: then it has no remotes.
func gitConfig(cfg Config, st *store.Store, files *fsproj.Projector, gw *gateway.Gateway) gitexec.Config {
	gc := *cfg.Git
	gc.Log, gc.Store = cfg.Log, st
	gc.Sync, gc.WhileGit, gc.Secret, gc.Ref, gc.Reads = files.Sync, files.WhileGit, files.Secret, files.Ref, files.Reads
	gc.Barred, gc.Stays, gc.CleanOwn = files.Own, files.Stays, files.CleanOwn
	if gw == nil {
		return gc
	}
	// Its remotes are reached as the sandbox's destinations are: hosts of the
	// allowlist, through the gateway's connection.
	gc.Allowed, gc.Roots = cfg.Policy.Allowed, cfg.UpstreamRoots
	gc.Dial = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return gw.DialDestination(ctx, gateway.Destination{Host: host, Port: port})
	}
	gc.DialVerified = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return gw.DialVerified(ctx, gateway.Destination{Host: host, Port: port})
	}
	for _, k := range cfg.SSHKeys { // the ssh-agent's keys; sshagent.New has parsed them
		if signer, err := ssh.ParsePrivateKey(k.PEM); err == nil {
			gc.SSHKeys = append(gc.SSHKeys, signer)
		}
	}
	return gc
}

// userFace adds to mux what the user's side talks to the agent by: the ACP face,
// whose route it returns, or the UI face.
func userFace(mux *http.ServeMux, cfg Config, st *store.Store, eng *detect.Engine, bus *alarm.Bus) (acp *acplink.Route) {
	// A value inside a URL is shown toward a host it is bound to, in
	// whatever position: the host as bindings hold it.
	bound := func(id, host string) bool { return st.BoundHost(id, netutil.NormHost(host)) }
	if cfg.ACP != nil {
		face := acpface.New(acpface.Config{Workspace: cfg.ACP.HostWorkspace, Engine: eng, Store: st, Alarms: bus, Bound: bound})
		acp = acplink.NewRoute(cfg.ACP.Password, cfg.ACP.Bridge, cfg.ACP.BridgePassword, face.Relay, cfg.Log)
		mux.Handle(acplink.Path, acp)
	}
	if cfg.UI != nil {
		mux.Handle("/", uiface.New(uiface.Config{Sandbox: cfg.UI.Sandbox, SandboxPassword: cfg.UI.SandboxPassword,
			Password: cfg.UI.Password, HostWorkspace: cfg.UI.HostWorkspace, Engine: eng, Store: st, Alarms: bus,
			Bound: bound,
			Log:   cfg.Log, Client: &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 10 * time.Minute}}}))
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "redaction proxy: the UI face is not available", http.StatusServiceUnavailable)
		})
	}
	return acp
}

// workspaceFile reads files of the user's workspace for the console, none
// larger than a settings file.
func workspaceFile(dir string) console.File {
	return func(name string) (text []byte, changed store.Changed, err error) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, changed, err
		}
		defer root.Close()
		fi, err := root.Stat(name)
		if err == nil && (!fi.Mode().IsRegular() || fi.Size() > 1<<20) {
			err = errors.New("no settings file")
		}
		if err != nil {
			return nil, changed, err
		}
		if text, err = root.ReadFile(name); err != nil {
			return nil, changed, err
		}
		// Asked once more, now that it is read: a change in between counts.
		if fi, err = root.Stat(name); err != nil {
			return nil, changed, err
		}
		return text, store.ChangedOf(fi), nil
	}
}

// hideKnown is how the audit trail writes a host or an entry: a value of
// the store's in it as its marker.
func hideKnown(eng *detect.Engine) func(string) string {
	return func(s string) string {
		s, _ = eng.MaskKnown(s)
		return s
	}
}

// announceApprovals tells the console of every new request for approval,
// whichever part queued it: none waits unseen. The log gets the host
// hashed, as everywhere; the audit trail gets it as aud's Hide does.
func announceApprovals(st *store.Store, bus *alarm.Bus, log *slog.Logger, aud *audit.Log) {
	st.OnQueue = func(a store.Approval) {
		log.Info("approval queued", "number", a.N, "marker_id", a.ID, "type", string(a.Type), "position", a.Position, "host_sha256", netutil.Hashed(a.Host))
		aud.Record(audit.Event{Event: audit.ApprovalAsked, Host: a.Host, MarkerID: a.ID, Type: string(a.Type), Position: a.Position, Reason: a.Reason})
		bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "approval", Kind: "a request waits for your approval",
			MarkerID: a.ID, Type: string(a.Type), Dest: a.Host, Approval: &a, ConsoleOnly: true})
	}
}

// startGateway builds the egress gateway and its HTTP/TLS inspector.
func startGateway(cfg Config, st *store.Store, eng *detect.Engine, names *sinkhole.Server, bus *alarm.Bus,
	known func(string) (string, string, bool), aud *audit.Log, book *database.Book) (*gateway.Gateway, error) {
	authority, err := ca.LoadOrCreate(cfg.CAPath, cfg.StoreKey)
	if err != nil {
		return nil, err
	}
	if cfg.CACertOut != "" {
		if err := os.WriteFile(cfg.CACertOut, authority.CertPEM(), 0o644); err != nil {
			return nil, fmt.Errorf("app: writing the CA certificate: %w", err)
		}
	}
	var gw *gateway.Gateway
	dial := func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialDestination(ctx, d) }
	pg := postgres.New(postgres.Config{CA: authority, Engine: eng, Store: st, Dial: dial, UpstreamRoots: cfg.UpstreamRoots,
		Alarms: bus, Log: cfg.Log, Audit: aud})
	// A MySQL server greets first: the gateway has reached it by then.
	my := mysql.New(mysql.Config{CA: authority, Engine: eng, Store: st, UpstreamRoots: cfg.UpstreamRoots, Alarms: bus, Log: cfg.Log, Audit: aud})
	// A Redis client in clear comes from the gateway; one over TLS from
	// egress, which ends the sandbox's TLS.
	rd := redis.New(redis.Config{Engine: eng, Store: st, Dial: dial, UpstreamRoots: cfg.UpstreamRoots, Alarms: bus, Log: cfg.Log, Audit: aud})
	eg := egress.New(egress.Config{Policy: cfg.Policy, CA: authority, Engine: eng, Store: st,
		UpstreamRoots: cfg.UpstreamRoots, Log: cfg.Log, Unpack: cfg.Unpack, Strict: true, Alarms: bus, Audit: aud,
		KubeAPI: func(host string) bool { return slices.Contains(cfg.KubeAPIHosts, strings.ToLower(host)) },
		Dial:    dial, Redis: rd.ServeTLS,
		DialVerified: func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialVerified(ctx, d) },
		DialPublic:   func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialPublic(ctx, d) },
		Unreached:    func(d gateway.Destination, err error) string { return gw.Unreached(d, err) },
		Public:       func(ctx context.Context, d gateway.Destination) bool { return gw.Public(ctx, d) },
		HeldBack:     func(d gateway.Destination) { gw.HeldBack(d) },
		NotADownload: func(d gateway.Destination) { gw.NotADownload(d) }})
	gw = gateway.New(gateway.Config{Policy: cfg.Policy, OrigDst: cfg.OrigDst, Names: names, Store: st,
		Resolve: cfg.Resolve, Dial: cfg.Dial, Proxy: cfg.NetworkProxy, Inspect: eg.Inspect, Postgres: pg.Serve, Redis: rd.Serve, MySQL: my.Serve, Log: cfg.Log, Strict: true, Known: known, Alarm: bus.Raise,
		Hides: func(name string) bool { return len(eng.Scan(name, detect.ProfileDefault)) > 0 },
		Never: cfg.Never, Databases: book, Audit: aud})
	return gw, nil
}

// ParseDeclared parses the declared-secrets file: a JSON array of
// strings, the legacy proxy's user_defined_secrets.json format. It returns
// the deduplicated values and the indexes of entries short enough to match
// widely. Errors never contain an entry.
func ParseDeclared(b []byte) (values []string, short []int, err error) {
	var raw []string
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, nil, errors.New("declared secrets must be a JSON array of strings")
	}
	return detect.ValidateDeclared(raw)
}

// HideKey makes the key that opens the store a value it hides, like any
// other: a copy of it in the workspace, in the repository's history or in a
// mounted file shows its marker.
func HideKey(st *store.Store, key []byte) error {
	_, err := st.Register(hex.EncodeToString(key), marker.Declared, store.Origin{Source: store.SourceFile, Ref: "the store's own key", Rule: store.KeyRule})
	return err
}

func registerDeclared(log *slog.Logger, st *store.Store, values []string) error {
	for _, v := range values {
		if _, err := st.Register(v, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
			return err
		}
	}
	if len(values) > 0 {
		log.Info("declared secrets loaded", "count", len(values))
	}
	return st.Flush()
}

// unredacted returns which files of the workspace show their values as they are: the
// project's tests and what the policy names, for a sandbox in default mode. In paranoid
// mode, and where no workspace is projected, it is nil: nothing is left anywhere.
func unredacted(cfg Config, paranoid bool) (*detect.Unredacted, error) {
	if cfg.Files == nil || paranoid {
		return nil, nil
	}
	var paths []string
	if cfg.Policy != nil {
		paths = cfg.Policy.Unredacted()
	}
	u, err := detect.NewUnredacted(paths)
	if err != nil {
		return nil, fmt.Errorf("policy: unredacted: %w", err)
	}
	return u, nil
}

// shownAsIs reports whether ref, where the store says a value was found, is a file that
// eng reads as it is.
func shownAsIs(eng *detect.Engine, ref string) bool {
	ref = strings.TrimSuffix(ref, gitexec.InAVersion)
	p := detect.ProfileDefault
	if scrub.SecretFile(ref) {
		p = detect.ProfileSecretHeavy
	}
	return eng.AsIs(ref, p, false) != store.AsIsNothing
}

// tellShown says once at the start how many files the agent reads as they are, on the
// console and in the audit trail: nothing else would show the user that it happens. In
// paranoid mode it says that the policy's paths count for nothing.
func tellShown(cfg Config, bus *alarm.Bus, aud *audit.Log, trees []*fsproj.Projector, on bool, unlearned int) {
	if !on {
		if cfg.Policy != nil && len(cfg.Policy.Unredacted()) > 0 {
			bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "files", Kind: "paranoid mode shows no file as it is: the paths approved for that count for nothing"})
		}
		return
	}
	tests, approved := 0, 0
	for _, t := range trees {
		a, b := t.ShownAsIs()
		tests, approved = tests+a, approved+b
	}
	if unlearned > 0 {
		cfg.Log.Info("values that earlier runs hid in files now shown as they are: matched nowhere unless another file has them", "values", unlearned)
	}
	if tests+approved == 0 {
		return
	}
	detail := fmt.Sprintf("%d test files", tests)
	if approved > 0 {
		detail += fmt.Sprintf(", %d files by your approval", approved)
	}
	bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "files", Detail: detail,
		Kind: "values in test files are shown to the agent as they are; what your settings hold stays hidden there"})
	aud.Record(audit.Event{Event: audit.ShownAsIs, Face: "files", Entry: fmt.Sprintf("tests:%d/approved:%d", tests, approved)})
}
