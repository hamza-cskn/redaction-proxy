package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/app"
	"redactproxy/internal/ca"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/launch"
	"redactproxy/internal/testkit"
)

// The tests' program is the sandbox's git too, and the child that unpacks
// archives, as the real one is.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "git" {
		os.Exit(gitexec.Shim(os.Args[1:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "unpack" {
		os.Exit(start(os.Args[1:], runtime.GOOS))
	}
	os.Exit(m.Run())
}

// played is a user with a project in its sandbox, without Docker. The launcher does
// all that it does, and where it has Docker start the proxy's container, the proxy
// starts in this process, with the command line, the files and the secrets that the
// launcher wrote for it. Only what the containers' network does is played: where a
// connection was going to (internal/firewall tests that), and the internet.
//
//	p := newPlayed(t, map[string]string{".env": "API_TOKEN=" + token + "\n"}, token)
//	p.launch()                                    // "redactproxy", typed in the project's folder
//	p.sees("after the start", nil)                // each file, as the sandbox has it
//	out, code := p.git("status")                  // the agent's git
//	resp, err := p.client().Get("https://…")      // a program of the agent's
//	p.run.Command("allow api.partner.example")    // typed at the console
//	p.end()                                       // Ctrl-C there
//
// What the sandbox gets, from its files and its environment to each answer, is kept,
// and end looks for the secrets in it.
type played struct {
	t       *testing.T
	ws      string   // the user's project
	state   string   // the launcher's directory for it
	home    string   // the user's
	view    string   // the project as the sandbox has it
	secrets []string // what the sandbox must never see

	// What the user does, set before launch.
	env    map[string]string    // their environment
	change func(*launch.Config) // their flags
	yes    bool                 // the answer to each question that is answered with yes or no
	line   string               // what they type at the others; empty: Enter alone
	server string               // where the test plays the sandbox's OpenCode, "http://…"; "": nowhere

	// What they see.
	asked  []string // the launcher's questions
	said   said     // its other words
	screen said     // the console
	log    said     // the proxy's log
	run    *launch.Running

	// What the sandbox has.
	inside map[string]string // its environment
	caPEM  []byte            // the certificate that its image trusts

	watch   context.CancelFunc
	keys    map[string]string // the computer's keychain
	console net.Listener      // the console's port, taken until the proxy has it
	upCA    *ca.CA            // of the servers out there
	caFile  string
	forms   map[string]string // a secret → what stood for it first

	mu      sync.Mutex
	up      *container
	volumes map[string]string // Docker's, by name → the folder
	filled  bool              // a sandbox has used them
	hosts   map[string]netip.Addr
	serves  map[string]string         // "address:port" out there → where the test serves it
	bound   map[string]netip.AddrPort // a connection to the gateway → where it was going to
	got     map[string]string         // a text that the sandbox got → from where
	hears   map[*said]string          // one that it gets piece by piece → from where
}

// container is the proxy while it runs.
type container struct {
	stop                   context.CancelFunc
	done                   chan error
	llm, dns, gateway, git string
}

// said is what somebody said; many write it at a time.
type said struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *said) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(b)
}

func (s *said) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// newPlayed is a user with a project of these files (putFiles); nothing runs yet.
// secrets are the values that the sandbox must not see, as they stand in the files.
func newPlayed(t *testing.T, files map[string]string, secrets ...string) *played {
	t.Helper()
	real := func(dir string) string { // macOS's temporary folder is behind a link
		dir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
	p := &played{t: t, ws: filepath.Join(real(t.TempDir()), "shop"), state: real(testkit.ShortDir(t)), home: real(t.TempDir()), secrets: secrets,
		env: map[string]string{}, keys: map[string]string{}, forms: map[string]string{}, volumes: map[string]string{}, hosts: map[string]netip.Addr{},
		serves: map[string]string{}, bound: map[string]netip.AddrPort{}, got: map[string]string{}, hears: map[*said]string{}}
	p.view = p.volume("projection")
	putFiles(t, p.ws, files)
	var err error
	if p.upCA, err = ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatal(err)
	}
	p.caFile = filepath.Join(t.TempDir(), "company-ca.pem")
	if err := os.WriteFile(p.caFile, p.upCA.CertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	if p.console, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.console.Close()
		if t.Failed() {
			t.Logf("the launcher said:\n%s\nthe console said:\n%s\nthe proxy's log:\n%s", &p.said, &p.screen, &p.log)
		}
	})
	return p
}

// putFiles writes files to dir, by name. A name that ends in "/" is an empty folder, a
// text "-> x" a link to x, and a text that begins with "#!" a script that can be run.
func putFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		at := filepath.Join(dir, name)
		err := os.MkdirAll(filepath.Dir(at), 0o755)
		if to, link := strings.CutPrefix(text, "-> "); err != nil {
		} else if strings.HasSuffix(name, "/") {
			err = os.MkdirAll(at, 0o755)
		} else if link {
			err = os.Symlink(to, at)
		} else {
			mode := os.FileMode(0o644)
			if strings.HasPrefix(text, "#!") {
				mode = 0o755
			}
			err = os.WriteFile(at, []byte(text), mode)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The computer's keychain.
func (p *played) Get(account string) (string, error) {
	if v, ok := p.keys[account]; ok {
		return v, nil
	}
	return "", launch.ErrNotFound
}
func (p *played) Set(account, value string) error { p.keys[account] = value; return nil }

// launch is "redactproxy", typed in the project's folder.
func (p *played) launch() {
	p.t.Helper()
	cfg := launch.Config{Workspace: p.ws, StateDir: p.state, ProxyImage: "proxy:test", SandboxBase: "base:test",
		HostPort: p.console.Addr().(*net.TCPAddr).Port, UpstreamCA: p.caFile, NoTools: true}
	if p.change != nil {
		p.change(&cfg)
	}
	r, err := launch.Launch(context.Background(), cfg, p.deps())
	if err != nil {
		p.t.Fatalf("the start: %v", err)
	}
	p.run = r
	p.t.Cleanup(p.end) // before the volumes that the start made go away
	ctx, cancel := context.WithCancel(context.Background())
	p.watch = cancel
	go r.Watch(ctx, &p.screen, func(alarm.Event) {})
}

// deps is the user's computer, as the launcher finds it.
func (p *played) deps() launch.Deps {
	return launch.Deps{Run: p.docker, Log: &p.said, Getenv: func(k string) string { return p.env[k] }, Keys: p, Home: p.home,
		Ask:     func(q string) bool { p.asked = append(p.asked, q); return p.yes },
		Line:    func(_ context.Context, q string) string { p.asked = append(p.asked, q); return p.line },
		Machine: launch.Machine{OS: "linux", Distro: "ubuntu", Name: "Ubuntu 24.04"}}
}

// end is Ctrl-C at the console. Nothing that the sandbox got until then may show a
// secret.
func (p *played) end() {
	p.t.Helper()
	if p.run == nil {
		return
	}
	p.watch()
	if err := p.run.Down(); err != nil {
		p.t.Errorf("the stop: %v", err)
	}
	p.run = nil
	p.noSecretGot()
}

// docker does for the launcher what Docker does.
func (p *played) docker(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
	has := func(words ...string) bool {
		return !slices.ContainsFunc(words, func(w string) bool { return !slices.Contains(args, w) })
	}
	p.mu.Lock()
	up := p.up
	p.mu.Unlock()
	switch {
	case name != "docker":
		return launch.Exec(ctx, in, env, name, args...) // the user's own git, for their name
	case has("build"):
		image := args[len(args)-1]
		p.givenFiles("the sandbox's image", image)
		if b, err := os.ReadFile(filepath.Join(image, "redactproxy-ca.crt")); err == nil {
			p.caPEM = b
		}
	case has("volume", "ls") && p.filled:
		return []byte("projection\n"), nil
	case has("compose", "ps") && up != nil:
		return []byte("0123456789ab\n"), nil
	case has("compose", "up"):
		return nil, p.start(env)
	case has("compose", "down"):
		var err error
		if up != nil {
			err = p.stop(up)
		}
		if has("-v") {
			p.filled = false
			for _, dir := range p.volumes {
				err = errors.Join(err, empty(dir))
			}
		}
		return nil, err
	case has("selftest"):
		return []byte(`{"check":"dns-synthetic","ok":true,"required":true}`), nil
	}
	return nil, nil
}

// volume is the folder of the Docker volume name.
func (p *played) volume(name string) string {
	if _, ok := p.volumes[name]; !ok {
		p.volumes[name] = testkit.Volume(p.t)
	}
	return p.volumes[name]
}

func empty(dir string) error {
	entries, err := os.ReadDir(dir)
	for _, e := range entries {
		err = errors.Join(err, os.RemoveAll(filepath.Join(dir, e.Name())))
	}
	return err
}

// start is the proxy's container: what the compose file says of it, in this process.
func (p *played) start(env []string) error {
	type mount struct{ Type, Source, Target string }
	var file struct {
		Services map[string]struct {
			Command     []string
			Environment map[string]string
			Volumes     []mount
			Secrets     []struct{ Source, Target string }
		}
		Secrets map[string]struct{ Environment, File string }
	}
	b, err := os.ReadFile(filepath.Join(p.state, "compose.json"))
	if err == nil {
		err = json.Unmarshal(bytes.ReplaceAll(b, []byte("$$"), []byte("$")), &file)
	}
	if err != nil {
		return err
	}
	proxy, sandbox, tmp := file.Services["proxy"], file.Services["sandbox"], p.t.TempDir()
	p.inside = sandbox.Environment
	p.filled = true
	p.given("the sandbox's container", fmt.Sprint(sandbox))
	for _, v := range sandbox.Volumes {
		if v.Type == "bind" {
			p.givenFiles("the sandbox's "+v.Target, v.Source)
		}
	}

	at := map[string]string{"/run/redactproxy": tmp, "/workspace": p.view} // a path in there → here
	for _, v := range proxy.Volumes {
		at[v.Target] = v.Source
		if v.Type != "bind" {
			at[v.Target] = p.volume(v.Source)
		}
	}
	for _, s := range proxy.Secrets {
		from := file.Secrets[s.Source]
		text, err := []byte(nil), error(nil)
		if from.File != "" {
			text, err = os.ReadFile(from.File)
		} else if i := slices.IndexFunc(env, func(kv string) bool { return strings.HasPrefix(kv, from.Environment+"=") }); i >= 0 {
			text = []byte(env[i][len(from.Environment)+1:])
		} else {
			err = fmt.Errorf("the secret %s: %s is not set", s.Source, from.Environment)
		}
		if err == nil {
			at["/run/secrets/"+s.Target] = filepath.Join(tmp, s.Target)
			err = os.WriteFile(filepath.Join(tmp, s.Target), text, 0o600)
		}
		if err != nil {
			return err
		}
	}
	here := func(path string) string {
		for dir := path; dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			if to, ok := at[dir]; ok {
				return to + path[len(dir):]
			}
		}
		return path
	}
	args := slices.Clone(proxy.Command)
	for i, a := range args {
		flag, value, _ := strings.Cut(a, "=")
		if flag == "-dir" {
			v := strings.SplitN(value, "=", 3)
			args[i] = flag + "=" + here(v[0]) + "=" + here(v[1]) + "=" + v[2]
		} else if strings.HasPrefix(value, "/") && flag != "-host-workspace" {
			args[i] = flag + "=" + here(value)
		} else if flag == "-sandbox-url" && p.server != "" {
			args[i] = flag + "=" + p.server
		}
	}
	cfg, _, err := parse(slog.New(slog.NewTextHandler(&p.log, nil)), args)
	if err != nil {
		return err
	}
	cfg.OrigDst, cfg.Resolve, cfg.Dial = p.origDst, p.resolve, p.reach
	const often = 20 * time.Millisecond
	cfg.Files.Every = often
	for i := range cfg.Dirs {
		cfg.Dirs[i].Every = often
	}
	ready := make(chan struct{})
	cfg.Ready = func() { close(ready) }

	c := &container{done: make(chan error, 1)}
	ls := app.Listeners{Host: p.console}
	listen := func(to *net.Listener) string {
		if err != nil {
			return ""
		}
		if *to, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return ""
		}
		return (*to).Addr().String()
	}
	c.llm, c.gateway = listen(&ls.LLM), listen(&ls.Gateway)
	listen(&ls.DNSTCP)
	if cfg.Git != nil {
		c.git = listen(&ls.Git)
	}
	if err == nil {
		ls.DNSUDP, err = net.ListenPacket("udp", "127.0.0.1:0")
	}
	if err != nil {
		return err
	}
	c.dns = ls.DNSUDP.LocalAddr().String()
	ctx, stop := context.WithCancel(context.Background())
	c.stop = stop
	go func() { c.done <- app.Run(ctx, cfg, ls) }()
	select {
	case <-ready:
	case err := <-c.done:
		stop()
		return cmp.Or(err, errors.New("the proxy ended"))
	case <-time.After(time.Minute):
		stop()
		return errors.New("the proxy doesn't get ready")
	}
	p.mu.Lock()
	p.up = c
	p.mu.Unlock()
	return nil
}

// stop ends the proxy's container, and takes the console's port for the next one.
func (p *played) stop(c *container) error {
	c.stop()
	err := <-c.done
	p.mu.Lock()
	p.up = nil
	p.mu.Unlock()
	l, again := net.Listen("tcp", p.console.Addr().String())
	if again != nil { // somebody else was faster
		l, again = net.Listen("tcp", "127.0.0.1:0")
	}
	if again == nil {
		p.console = l
	}
	return errors.Join(err, again)
}

// The internet.

// address is where out there host is.
func (p *played) address(host string) netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.hosts[host]; !ok {
		p.hosts[host] = netip.AddrFrom4([4]byte{5, 45, 100, byte(len(p.hosts) + 1)})
	}
	return p.hosts[host]
}

// serve is a server out there, on HTTPS, with a certificate that the user's computer
// trusts.
func (p *played) serve(host string, h http.Handler) {
	p.t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{GetCertificate: func(c *tls.ClientHelloInfo) (*tls.Certificate, error) { return p.upCA.Leaf(c.ServerName) }}
	srv.StartTLS()
	p.t.Cleanup(srv.Close)
	to := p.address(host).String() + ":443"
	p.mu.Lock()
	defer p.mu.Unlock()
	p.serves[to] = srv.Listener.Addr().String()
}

func (p *played) resolve(_ context.Context, host string) ([]netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a, ok := p.hosts[strings.TrimSuffix(host, ".")]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (p *played) reach(ctx context.Context, network, addr string) (net.Conn, error) {
	p.mu.Lock()
	to, ok := p.serves[addr]
	p.mu.Unlock()
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

// origDst is where a connection to the gateway was going to before the firewall
// turned it there: what dial wrote down, maybe a moment after the gateway asks.
func (p *played) origDst(c net.Conn) (netip.AddrPort, error) {
	for range 5000 {
		p.mu.Lock()
		to, ok := p.bound[c.RemoteAddr().String()]
		delete(p.bound, c.RemoteAddr().String())
		p.mu.Unlock()
		if ok {
			return to, nil
		}
		time.Sleep(time.Millisecond)
	}
	return netip.AddrPort{}, io.EOF
}

// The sandbox.

// dial is a connection of a program in there: a name goes to the proxy's DNS, and
// whatever isn't the proxy's own to its gateway.
func (p *played) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	to, ip := p.up.gateway, netip.Addr{}
	switch addr {
	case launch.ServiceAddr + ":8080":
		to = p.up.llm
	case launch.ServiceAddr + ":8081":
		to = p.up.git
	default:
		if ip, err = netip.ParseAddr(host); err == nil {
			break
		}
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "udp", p.up.dns) }}
		found, err := res.LookupNetIP(ctx, "ip4", strings.TrimSuffix(host, ".")+".")
		if err != nil {
			return nil, err
		}
		ip = found[0]
	}
	c, err := d.DialContext(ctx, "tcp", to)
	if err != nil {
		return nil, err
	}
	if ip.IsValid() {
		p.mu.Lock()
		p.bound[c.LocalAddr().String()] = netip.AddrPortFrom(ip.Unmap(), uint16(n))
		p.mu.Unlock()
	}
	return &heard{Conn: c, text: p.listen("a connection to " + addr)}, nil
}

// heard is a connection of the sandbox's. What comes in on it is kept, unless it is TLS,
// which begins with a record of its own kinds.
type heard struct {
	net.Conn
	text  *said
	first sync.Once
	tls   bool
}

func (h *heard) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	if n > 0 {
		h.first.Do(func() { h.tls = b[0] == 0x15 || b[0] == 0x16 })
		if !h.tls {
			h.text.Write(b[:n])
		}
	}
	return n, err
}

// client is how a program in there does HTTP: with the names, the connections and the
// certificates that it has.
func (p *played) client() *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p.caPEM)
	return &http.Client{Timeout: time.Minute, Transport: hearing{p, &http.Transport{DialContext: p.dial, TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}}
}

// hearing keeps a transport's answers as the program reads them.
type hearing struct {
	p *played
	http.RoundTripper
}

func (h hearing) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := h.RoundTripper.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	head, _ := httputil.DumpResponse(resp, false)
	text := h.p.listen("an answer of " + r.URL.Host)
	text.Write(head)
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.TeeReader(resp.Body, text), resp.Body}
	return resp, nil
}

// git runs git in the sandbox, in the project's folder, and returns what it prints and
// how it ends.
func (p *played) git(args ...string) (string, int) {
	p.t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		p.t.Skip("git not installed")
	}
	self, _ := os.Executable()
	bin := filepath.Join(filepath.Dir(p.caFile), "bin")
	os.MkdirAll(bin, 0o755)
	if err := os.Symlink(self, filepath.Join(bin, "git")); err != nil && !errors.Is(err, fs.ErrExist) {
		p.t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(bin, "git"), args...)
	cmd.Dir = p.view
	cmd.Env = []string{"PATH=" + bin + ":" + filepath.Dir(real), "HOME=" + bin, gitexec.WorkTreeEnv + "=" + p.view, gitexec.URLEnv + "=http://" + p.up.git}
	out, code := output(p.t, cmd)
	p.given("git "+strings.Join(args, " "), out)
	return out, code
}

// The user's side, where there is no proxy.

// twin copies the project. A test does in the copy by hand what the agent does in the
// sandbox, and compares: that is how things would be without the proxy.
func (p *played) twin() string {
	p.t.Helper()
	to := filepath.Join(filepath.Dir(p.ws), "twin")
	if out, err := exec.Command("cp", "-a", p.ws, to).CombinedOutput(); err != nil {
		p.t.Fatalf("%v: %s", err, out)
	}
	return to
}

// both runs git in the sandbox and in the project's twin: it prints the same and ends
// the same.
func (p *played) both(twin string, args ...string) {
	p.t.Helper()
	want, code := users(p.t, twin, args...)
	got, exit := p.git(args...)
	if exit != code {
		p.t.Errorf("git %q ends with %d, and with %d on the user's computer: %s", args, exit, code, got)
	}
	p.same("git "+strings.Join(args, " "), want, got)
}

// users runs the user's own git in dir.
func users(t *testing.T, dir string, args ...string) (string, int) {
	t.Helper()
	return output(t, userGit(dir, args...))
}

func userGit(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1"}
	return cmd
}

func output(t *testing.T, cmd *exec.Cmd) (string, int) {
	t.Helper()
	b, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(b), cmd.ProcessState.ExitCode()
}

// eventually waits for what takes the proxy a moment.
func (p *played) eventually(what string, ok func() bool) {
	p.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	p.t.Fatalf("%s: not after 20 seconds", what)
}
