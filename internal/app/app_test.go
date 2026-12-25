package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"redactproxy/internal/alarm"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/sshagent"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
	"redactproxy/internal/vendor"
)

// running is the whole proxy started on ephemeral ports, as the binary
// would start it, with a fake LLM vendor upstream.
type running struct {
	llm, dnsUDP string
	gateway     string
	cancel      func()
	done        chan error
	mu          sync.Mutex
	upstream    [][]byte
	cfg         Config
}

func (r *running) bodies() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(bytes.Join(r.upstream, []byte("\n")))
}

// startApp runs the proxy for container c1. seed, if set, prepares the
// store file first.
func startApp(t *testing.T, declared []string, seed func(path string, key []byte)) *running {
	t.Helper()
	return startAppWith(t, func(cfg *Config, _ *Listeners) {
		cfg.Declared = declared
		if seed != nil {
			seed(cfg.StorePath, cfg.StoreKey)
		}
	})
}

// startAppWith runs the proxy for container c1; adjust may change the
// config and add listeners before it starts.
func startAppWith(t *testing.T, adjust func(*Config, *Listeners)) *running {
	t.Helper()
	r := &running{done: make(chan error, 1)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.upstream = append(r.upstream, b)
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"type":"message","role":"assistant","content":[{"type":"text","text":"ok"}]}`)
	}))
	t.Cleanup(up.Close)
	r.cfg = Config{
		VendorKeys: map[string]string{"anthropic": "real-key"}, VendorUpstreams: map[string]string{"anthropic": up.URL}, Client: up.Client(),
		StorePath: filepath.Join(t.TempDir(), "store.bin"), StoreKey: bytes.Repeat([]byte{3}, 32), ContainerID: "c1",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	llm, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsU, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsT, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.llm, r.dnsUDP = "http://"+llm.Addr().String(), dnsU.LocalAddr().String()
	ls := Listeners{LLM: llm, DNSUDP: dnsU, DNSTCP: dnsT}
	adjust(&r.cfg, &ls)
	if ls.Gateway != nil {
		r.gateway = ls.Gateway.Addr().String()
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.done <- Run(ctx, r.cfg, ls) }()
	t.Cleanup(func() { r.stop(t) })
	return r
}

func (r *running) stop(t *testing.T) {
	if r.cancel == nil {
		return
	}
	r.cancel()
	r.cancel = nil
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

// ask sends text to the vendor face as the sandbox's OpenCode would, with
// the key's marker, and returns the status.
func (r *running) ask(t *testing.T, key, text string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"model": "m", "max_tokens": 8,
		"messages": []any{map[string]any{"role": "user", "content": text}}})
	req, _ := http.NewRequest(http.MethodPost, r.llm+"/v/anthropic/v1/messages", bytes.NewReader(body))
	req.Header.Set("X-Api-Key", key)
	var resp *http.Response
	var err error
	for range 50 { // Run may not serve yet
		if resp, err = http.DefaultClient.Do(req); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (r *running) resolve(t *testing.T, name string) ([]netip.Addr, error) {
	t.Helper()
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", r.dnsUDP)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return res.LookupNetIP(ctx, "ip4", name+".")
}

func TestRunEndToEnd(t *testing.T) {
	declared := "project-" + "nightingale"
	// Another container's marker, in the same store file.
	var foreign, keyMarker, ipMarker string
	r := startApp(t, []string{declared}, func(path string, key []byte) {
		st, err := store.Open(path, key, "c0")
		if err != nil {
			t.Fatal(err)
		}
		foreign, _ = st.Register("10.99.99.99", marker.IP, store.Origin{Source: store.SourceSandbox})
		st.Flush()
		mine, err := store.Open(path, key, "c1")
		if err != nil {
			t.Fatal(err)
		}
		keyMarker, _ = vendor.BindKey(mine, "anthropic", "real-key")
		ipMarker, _ = mine.Register("10.20.30.40", marker.IP, store.Origin{Source: store.SourceFile})
		mine.Flush()
	})
	// Markers only: the request goes out, with the real key.
	if code := r.ask(t, keyMarker, "database at "+ipMarker); code != 200 {
		t.Fatalf("status %d", code)
	}
	// The declared value in clear: sent as its marker (invariant 3).
	if code := r.ask(t, keyMarker, "codename "+declared); code != 200 {
		t.Fatalf("a declared value in clear: status %d", code)
	}
	sent := r.bodies()
	testkit.AssertNoLeak(t, sent, "upstream", declared)
	if !strings.Contains(sent, "codename __redacted_") {
		t.Fatalf("the declared value isn't a marker upstream: %s", sent)
	}
	if !strings.Contains(sent, ipMarker) {
		t.Fatalf("the marker is missing upstream: %s", sent)
	}

	// The model may use the IP marker as a connection target (§3.4).
	addrs, err := r.resolve(t, ipMarker)
	if err != nil || len(addrs) != 1 || !netip.MustParsePrefix("198.18.0.0/15").Contains(addrs[0]) {
		t.Fatalf("marker resolved to %v, %v", addrs, err)
	}
	if _, err := r.resolve(t, marker.Format(marker.IP, strings.Repeat("0", 32))); err == nil {
		t.Fatal("an unregistered marker resolved")
	}
	// Markers are resolved only in the container they were issued in (§4.1).
	if _, err := r.resolve(t, foreign); err == nil {
		t.Fatal("another container's marker resolved")
	}
	// A registered ID under another type is not that value's marker.
	if _, err := r.resolve(t, marker.Format(marker.Hostname, marker.FindAll(ipMarker)[0].ID)); err == nil {
		t.Fatal("an IP's ID resolved as a hostname marker")
	}

	// The values are on disk after shutdown.
	r.stop(t)
	st, err := store.Open(r.cfg.StorePath, r.cfg.StoreKey, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.InScope(marker.FindAll(ipMarker)[0].ID); !ok {
		t.Fatal("store not flushed on shutdown")
	}
}

func TestParseDeclared(t *testing.T) {
	values, short, err := ParseDeclared([]byte(`["alpha-codename", "ab", "alpha-codename"]`))
	if err != nil || len(values) != 2 || len(short) != 1 || short[0] != 1 {
		t.Fatalf("got %q %v %v", values, short, err)
	}
	for _, bad := range []string{`{"a":1}`, `["x"]`, `not json`, `[1, 2]`} {
		if _, _, err := ParseDeclared([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		} else if strings.Contains(err.Error(), "alpha") {
			t.Errorf("error echoes an entry: %v", err)
		}
	}
}

// A connection the agent makes by name goes through the app's sinkhole and
// gateway to an allowed upstream; other names are refused.
func TestGatewayThroughApp(t *testing.T) {
	// The gateway never dials loopback; the echo server listens on another
	// address of this machine.
	var local netip.Addr
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
				local = p.Addr()
				break
			}
		}
	}
	if !local.IsValid() {
		t.Skip("no non-loopback IPv4 address")
	}
	echo, err := net.Listen("tcp", net.JoinHostPort(local.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	port := uint16(echo.Addr().(*net.TCPAddr).Port)

	var mu sync.Mutex
	var caOut string
	orig := map[string]netip.AddrPort{}
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		pol, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{"echo.test:*"}, Uninspected: []string{"echo.test"}})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Policy = pol
		cfg.OrigDst = func(c net.Conn) (netip.AddrPort, error) {
			for range 2000 {
				mu.Lock()
				d, ok := orig[c.RemoteAddr().String()]
				delete(orig, c.RemoteAddr().String()) // the next connection from this port goes elsewhere
				mu.Unlock()
				if ok {
					return d, nil
				}
				time.Sleep(time.Millisecond)
			}
			return netip.AddrPort{}, io.EOF
		}
		cfg.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{local}, nil
		}
		cfg.Dial = (&net.Dialer{}).DialContext
		cfg.CAPath = filepath.Join(t.TempDir(), "ca.bin")
		cfg.CACertOut = filepath.Join(t.TempDir(), "ca.pem")
		caOut = cfg.CACertOut
		gl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ls.Gateway = gl
	})
	dial := func(name string) net.Conn {
		as, err := r.resolve(t, name)
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", r.gateway)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		orig[c.LocalAddr().String()] = netip.AddrPortFrom(as[0], port)
		mu.Unlock()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		return c
	}
	c := dial("echo.test")
	io.WriteString(c, "hi\n")
	if b, err := io.ReadAll(io.LimitReader(c, 3)); err != nil || string(b) != "hi\n" {
		t.Fatalf("echo through the gateway: %q %v", b, err)
	}
	c.Close()
	blocked := dial("elsewhere.test")
	io.WriteString(blocked, "data")
	if n, _ := blocked.Read(make([]byte, 8)); n != 0 {
		t.Fatal("a connection to an unlisted host got data")
	}

	// HTTP is inspected: the response reaches the agent redacted.
	token := testkit.GitHub(7)
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "issued "+token)
	}))
	if web.Listener, err = net.Listen("tcp", net.JoinHostPort(local.String(), "0")); err != nil {
		t.Fatal(err)
	}
	web.Start()
	t.Cleanup(web.Close)
	port = uint16(web.Listener.Addr().(*net.TCPAddr).Port)
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return dial("echo.test"), nil }}}
	resp, err := client.Get("http://echo.test:" + strconv.Itoa(int(port)) + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	testkit.AssertNoLeak(t, string(body), "HTTP response through the app", token)
	if !strings.HasPrefix(string(body), "issued __redacted_token_") {
		t.Fatalf("body %q", body)
	}
	// The CA certificate is written for the agent's trust stores.
	pemBytes, err := os.ReadFile(caOut)
	if err != nil || !bytes.HasPrefix(pemBytes, []byte("-----BEGIN CERTIFICATE-----")) {
		t.Fatalf("CA certificate not written: %v", err)
	}
}

// What the sandbox wrote just before the end reaches the user's disk: the files
// were looked at a while after a change, and not at all once the proxy was told
// to stop.
func TestRunTakesTheLastWrites(t *testing.T) {
	dir := t.TempDir()
	at := func(d, f string) string { return filepath.Join(dir, d, f) }
	for _, d := range []string{"real", "proj", "state", "lib", "libproj"} {
		if err := os.Mkdir(at(d, ""), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ready := make(chan struct{})
	var console string
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		cfg.Files = &fsproj.Config{Real: at("real", ""), Proj: at("proj", ""), State: at("state", "")}
		cfg.Dirs = []fsproj.Config{{Real: at("lib", ""), Proj: at("libproj", ""), State: at("state", ""), Name: "lib"}}
		cfg.Ready = func() { close(ready) }
		cfg.ConsoleToken = "tok"
		var err error
		if ls.Host, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		console = "http://" + ls.Host.Addr().String() + "/__redactproxy/unwritten"
	})
	<-ready
	unwritten := func() string {
		req, _ := http.NewRequest(http.MethodGet, console, nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.TrimSpace(string(b))
	}
	if got := unwritten(); got != `{"files":{},"kept":true}` {
		t.Errorf("at first: %s", got)
	}
	// One that can't be written, in the mounted directory: something is in the way
	// of its temporary file.
	sum := sha256.Sum256([]byte("stuck.txt"))
	if err := os.MkdirAll(at("lib", fmt.Sprintf(".redactproxy-%x.tmp/x", sum[:6])), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at("libproj", "stuck.txt"), []byte("not yet\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := ""
	for range 200 { // it isn't tried before it is finished
		if got = unwritten(); got != `{"files":{},"kept":true}` {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got != `{"files":{"lib/stuck.txt":"is a directory"},"kept":true}` {
		t.Errorf("with one that can't be written: %s", got)
	}
	// One more there, and the list of these can't be written: not over the old one, nor
	// beside it. That the project's own list can doesn't make up for it.
	list := at("state", "left/lib/list.json")
	sum = sha256.Sum256([]byte("more.txt"))
	if err := errors.Join(os.MkdirAll(at("lib", fmt.Sprintf(".redactproxy-%x.tmp/x", sum[:6])), 0o755), os.Remove(list), os.Mkdir(list, 0o700),
		os.Mkdir(list+".tmp", 0o700), os.WriteFile(at("libproj", "more.txt"), []byte("not yet\n"), 0o644)); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if got = unwritten(); strings.Contains(got, "more.txt") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got != `{"files":{"lib/more.txt":"is a directory","lib/stuck.txt":"is a directory"},"kept":false}` {
		t.Errorf("with a list that can't be written: %s", got)
	}
	for _, d := range []string{"proj", "libproj"} {
		if err := os.WriteFile(at(d, "last.txt"), []byte("just now\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.stop(t)
	for _, d := range []string{"real", "lib"} {
		if b, err := os.ReadFile(at(d, "last.txt")); string(b) != "just now\n" {
			t.Errorf("%s: the user has %q, %v", d, b, err)
		}
	}
}

func TestRunRejectsGatewayWithoutPolicy(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	g, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	defer g.Close()
	err := Run(context.Background(), Config{StorePath: filepath.Join(t.TempDir(), "s"),
		StoreKey: bytes.Repeat([]byte{1}, 32), ContainerID: "c1"}, Listeners{LLM: l, Gateway: g})
	if err == nil {
		t.Fatal("a gateway without a policy started")
	}
}

// Ready is called once every listener is served.
func TestRunCallsReady(t *testing.T) {
	ready := make(chan struct{})
	r := startAppWith(t, func(cfg *Config, _ *Listeners) { cfg.Ready = func() { close(ready) } })
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		t.Fatal("Ready not called")
	}
	// Served: an unknown vendor is refused, not unreachable.
	if code := r.ask(t, "", "hello"); code != http.StatusUnauthorized {
		t.Fatalf("status %d", code)
	}
}

// The ssh-agent socket (§3.3) is served with the configured keys; a key
// that can't be loaded stops the proxy before it serves anything.
func TestRunServesSSHAgent(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(k, "")
	dir, err := os.MkdirTemp("", "app")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	startAppWith(t, func(cfg *Config, ls *Listeners) {
		cfg.SSHKeys = []sshagent.File{{Name: "id_ed25519", PEM: pem.EncodeToMemory(blk)}}
		if ls.SSHAgent, err = sshagent.Listen(sock); err != nil {
			t.Fatal(err)
		}
	})
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	keys, err := agent.NewClient(c).List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "ssh_key_1" {
		t.Fatalf("agent lists %v, %v", keys, err)
	}

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	bad, _ := sshagent.Listen(filepath.Join(dir, "bad.sock"))
	err = Run(context.Background(), Config{StorePath: filepath.Join(t.TempDir(), "s"),
		StoreKey: bytes.Repeat([]byte{1}, 32), ContainerID: "c1",
		SSHKeys: []sshagent.File{{Name: "id_bad", PEM: []byte("not a key")}}}, Listeners{LLM: l, SSHAgent: bad})
	if err == nil || !strings.Contains(err.Error(), "id_bad") {
		t.Fatalf("bad key: %v", err)
	}
	quick := &http.Client{Timeout: 300 * time.Millisecond}
	if _, err := quick.Get("http://" + l.Addr().String()); err == nil {
		t.Fatal("the LLM endpoint served although the proxy failed to start")
	}
}

// The policy's mode reaches detection: a plain word found as a password in
// a workspace file is an ordinary word in what goes to the vendor, and a
// known value there in paranoid mode.
func TestPolicyModeReachesDetection(t *testing.T) {
	for _, mode := range []gateway.Mode{gateway.ModeDefault, gateway.ModeParanoid} {
		var keyMarker string
		r := startAppWith(t, func(cfg *Config, _ *Listeners) {
			pol, err := gateway.ParsePolicy(gateway.PolicyConfig{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Policy = pol
			dir := t.TempDir()
			fc := &fsproj.Config{Real: filepath.Join(dir, "real"), Proj: filepath.Join(dir, "proj"), State: filepath.Join(dir, "state")}
			for _, d := range []string{fc.Real, fc.Proj, fc.State} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(fc.Real, "app.yaml"), []byte("db:\n  password: sunshine\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg.Files = fc
			st, err := store.Open(cfg.StorePath, cfg.StoreKey, "c1")
			if err != nil {
				t.Fatal(err)
			}
			keyMarker, _ = vendor.BindKey(st, "anthropic", "real-key")
			st.Flush()
		})
		if code := r.ask(t, keyMarker, "a day of sunshine"); code != 200 {
			t.Fatalf("%s: status %d", mode, code)
		}
		if sent := r.bodies(); strings.Contains(sent, "a day of sunshine") != (mode == gateway.ModeDefault) {
			t.Errorf("%s: sent upstream: %s", mode, sent)
		}
		r.stop(t)
	}
}

// Every new request for approval reaches the console, whichever part
// queued it (a database login, a git push), with its number; the log has
// the host hashed only.
func TestApprovalsAnnounced(t *testing.T) {
	var logged bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logged, nil))
	bus := alarm.New(alarm.Config{Log: log})
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	announceApprovals(st, bus, log, nil)
	mk, _ := st.Register("S3cretPassw0rd!", marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "assignment"})
	id := marker.FindAll(mk)[0].ID
	for range 2 {
		st.Queue(store.Approval{ID: id, Host: "db.internal", Position: "db-password", Reason: "a database password that is not bound to this host"})
	}
	st.Queue(store.Approval{ID: id, Host: "git.internal", Position: "git-push", Reason: "a secret the remote does not hold yet, in a git push"})
	got := bus.Recent(0)
	if len(got) != 2 || got[0].Severity != alarm.Notice || got[0].Approval == nil || got[0].Approval.N != 0 || got[0].Approval.Host != "db.internal" ||
		got[0].Approval.Type != marker.Password || got[1].Approval.N != 1 || got[1].Approval.Position != "git-push" {
		t.Fatalf("announced: %+v", got)
	}
	if s := logged.String(); strings.Contains(s, "db.internal") || strings.Contains(s, "git.internal") || strings.Count(s, "approval queued") != 2 {
		t.Errorf("log: %s", s)
	}
}
