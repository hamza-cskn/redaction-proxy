package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/ca"
	"redactproxy/internal/firewall"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/marker"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/selftest"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The projection's git opens a repository of another user, which the user's own git
// was asked about before the launch, and no other one. If it can't work, what it
// says is in the error, not its exit status alone.
func TestProjectionsGit(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real, other := filepath.Join(dir, "real"), filepath.Join(dir, "other")
	for _, d := range []string{real, other} {
		if out, err := exec.Command("/usr/bin/git", "init", "-q", d).CombinedOutput(); err != nil {
			t.Skipf("no git here: %v: %s", err, out)
		}
		write(t, d, "main.go", "package main\n")
	}
	ctx, list := context.Background(), []string{"ls-files", "--others"}
	for args, want := range map[string]string{"": "main.go\n", other: ""} {
		cmd := gitexec.ListCommand(ctx, real, list)
		if args != "" {
			cmd = gitexec.ListCommand(ctx, real, append([]string{"-C", args}, list...))
		}
		// So git's own tests have it take a repository for somebody else's.
		cmd.Env = append(cmd.Env, "GIT_TEST_ASSUME_DIFFERENT_OWNER=1")
		if out, err := cmd.Output(); string(out) != want || (err == nil) != (want != "") {
			t.Errorf("git -C %q in another user's: %q, %v", args, out, gitexec.Said(err))
		}
	}
	cfg, _, err := parse(slog.New(slog.DiscardHandler), []string{"-store-key-file", write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n"),
		"-workspace-real", real, "-projection", filepath.Join(dir, "proj")})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 { // really another user's
		for _, p := range []string{real, filepath.Join(real, ".git")} {
			if err := os.Chown(p, 54321, 54321); err != nil {
				t.Fatal(err)
			}
		}
	}
	if out, err := cfg.Files.Git(ctx, list...); err != nil || string(out) != "main.go\n" {
		t.Errorf("%q, %v", out, err)
	}
	write(t, filepath.Join(real, ".git"), "HEAD", "")
	var exit *exec.ExitError
	if _, err := cfg.Files.Git(ctx, list...); err == nil || !strings.HasPrefix(err.Error(), "exit status 128: fatal: not a git repository") || !errors.As(err, &exit) {
		t.Errorf("a broken repository: %v", err)
	}
}

// The vendors' keys come as one JSON object; a malformed file is refused.
func TestParseVendorKeys(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n")
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, _, err := parse(quiet, []string{"-store-key-file", key, "-vendor-keys-file", write(t, dir, "v.json", `{"anthropic":"k1"}`),
		"-vendor-upstream", "anthropic=http://fake:9999"})
	if err != nil || cfg.VendorKeys["anthropic"] != "k1" || cfg.VendorUpstreams["anthropic"] != "http://fake:9999" {
		t.Fatalf("%v %v %v", err, cfg.VendorKeys, cfg.VendorUpstreams)
	}
	for name, args := range map[string][]string{
		"not JSON":         {"-vendor-keys-file", write(t, dir, "bad.json", "anthropic=k1")},
		"absent file":      {"-vendor-keys-file", filepath.Join(dir, "absent")},
		"upstream no URL":  {"-vendor-upstream", "anthropic"},
		"upstream no host": {"-vendor-upstream", "anthropic=fake"},
	} {
		if _, _, err := parse(quiet, append([]string{"-store-key-file", key}, args...)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n")
	api := write(t, dir, "vendors.json", `{"anthropic":"real-api-key"}`)
	declared := write(t, dir, "declared.json", `["codename-orion", "ab"]`)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	cfg, at, err := parse(log, []string{"-store-key-file", key, "-vendor-keys-file", api, "-declared-file", declared,
		"-container-id", "c1", "-dns-listen", "127.0.0.1:5353", "-declared-domains", "corp.example, ,lab.example"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VendorKeys["anthropic"] != "real-api-key" || len(cfg.StoreKey) != 32 || cfg.ContainerID != "c1" {
		t.Fatalf("config wrong: %+v", cfg)
	}
	if len(cfg.Declared) != 2 || len(cfg.DeclaredDomains) != 2 || at.dns != "127.0.0.1:5353" || at.llm != "127.0.0.1:8080" {
		t.Fatalf("lists wrong: %q %q %+v", cfg.Declared, cfg.DeclaredDomains, at)
	}
	if strings.Contains(logs.String(), "codename") || strings.Contains(logs.String(), "real-api-key") {
		t.Fatalf("a secret was logged: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "short declared secret") {
		t.Fatal("short declared entry not warned about")
	}
}

func TestParseRejects(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, args := range map[string][]string{
		"no store key":         {},
		"empty store key":      {"-store-key-file", write(t, dir, "empty", "\n")},
		"short store key":      {"-store-key-file", write(t, dir, "short", "abcd")},
		"non-hex store key":    {"-store-key-file", write(t, dir, "nonhex", strings.Repeat("zz", 32))},
		"missing api key":      {"-store-key-file", key, "-api-key-file", filepath.Join(dir, "absent")},
		"bad declared file":    {"-store-key-file", key, "-declared-file", write(t, dir, "bad.json", `{"a":"secret-entry"}`)},
		"bad upstream":         {"-store-key-file", key, "-upstream", "not a url"},
		"unknown flag":         {"-store-key-file", key, "-nope"},
		"declared single char": {"-store-key-file", key, "-declared-file", write(t, dir, "one.json", `["x"]`)},
	} {
		if _, _, err := parse(quiet, args); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret-entry") {
			t.Errorf("%s: error echoes a declared entry: %v", name, err)
		}
	}
}

func TestParseGateway(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	pol := write(t, dir, "policy.json", `{"mode":"paranoid","allow":["github.com","db.internal:5432"]}`)
	cfg, at, err := parse(quiet, []string{"-store-key-file", key, "-gateway-listen", "127.0.0.1:15001", "-policy-file", pol})
	if err != nil {
		t.Fatal(err)
	}
	if at.gateway != "127.0.0.1:15001" || cfg.Policy == nil || cfg.Policy.Mode != "paranoid" || !cfg.Policy.Allowed("db.internal", 5432) {
		t.Fatalf("gateway config wrong: %+v %+v", at, cfg.Policy)
	}
	if cfg.OrigDst == nil || cfg.Resolve == nil || cfg.Dial == nil || cfg.CAPath == "" || cfg.Unpack == nil {
		t.Fatal("gateway functions, CA path or unpack process not set")
	}
	for name, file := range map[string]string{
		"missing policy": "",
		"unknown field":  write(t, dir, "unknown.json", `{"allow":["a.com"],"alow":["b.com"]}`),
		"bad entry":      write(t, dir, "bad.json", `{"allow":["*"]}`),
		"not json":       write(t, dir, "notjson.json", `allow: a.com`),
		"absent file":    filepath.Join(dir, "absent.json"),
	} {
		args := []string{"-store-key-file", key, "-gateway-listen", "127.0.0.1:15001"}
		if file != "" {
			args = append(args, "-policy-file", file)
		}
		if _, _, err := parse(quiet, args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Between sessions, the user lists and decides queued de-redactions (§8).
func TestApprovalsCommand(t *testing.T) {
	dir := t.TempDir()
	keyHex := strings.Repeat("cd", 32)
	keyFile := write(t, dir, "store.key", keyHex)
	storePath := filepath.Join(dir, "store.bin")
	key, _ := hex.DecodeString(keyHex)
	st, err := store.Open(storePath, key, "c1")
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := st.Register("S3cretPassw0rd!", marker.Password, store.Origin{Source: store.SourceFile, Rule: "assignment"})
	id := marker.FindAll(mk)[0].ID
	st.Queue(store.Approval{ID: id, Host: "db.internal", Position: "auth", Reason: "not bound"})
	st.Queue(store.Approval{ID: id, Host: "db.internal", Position: "body", Reason: "not bound"})
	st.Flush()

	common := []string{"-store", storePath, "-store-key-file", keyFile, "-container-id", "c1"}
	var out bytes.Buffer
	if err := approvalsCmd(append(common, "list"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "db.internal") || !strings.Contains(out.String(), id) ||
		!strings.Contains(out.String(), "password") || strings.Contains(out.String(), "S3cretPassw0rd!") {
		t.Fatalf("list output:\n%s", out.String())
	}
	out.Reset()
	if err := approvalsCmd(append(common, "approve", "0"), &out); err != nil || out.String() != "Allowed: the agent may send a password to db.internal.\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	out.Reset()
	if err := approvalsCmd(append(common, "deny", "1"), &out); err != nil || out.String() != "Denied: the agent may not send a password to db.internal in the text of its request. You are asked if it tries again.\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	for _, bad := range [][]string{{"approve", "5"}, {"approve", "x"}, {"approve"}, {"frobnicate"}, {}} {
		if err := approvalsCmd(append(common, bad...), io.Discard); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	st2, _ := store.Open(storePath, key, "c1")
	if !st2.Approved(id, "db.internal", "auth") || st2.Approved(id, "db.internal", "body") || len(st2.Pending()) != 0 {
		t.Fatal("decisions not saved")
	}
	// What was allowed is listed, and can be taken back.
	out.Reset()
	if err := approvalsCmd(append(common, "list"), &out); err != nil || !strings.HasPrefix(out.String(), "ALLOWED 0: the agent may send a password to db.internal\n") {
		t.Fatalf("%q %v", out.String(), err)
	}
	if err := approvalsCmd(append(common, "deny", "0"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if st3, _ := store.Open(storePath, key, "c1"); st3.Approved(id, "db.internal", "auth") {
		t.Fatal("an approval that was taken back holds")
	}
}

// The binary is its own unpack child: decoded content comes out in frames
// ending with the end frame.
func TestUnpackCommand(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("decoded content"))
	zw.Close()
	var out bytes.Buffer
	if err := unpackCmd([]string{"gzip"}, &gz, &out); err != nil {
		t.Fatal(err)
	}
	b := out.Bytes()
	if !bytes.Contains(b, []byte("decoded content")) || !bytes.HasSuffix(b, []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0}) {
		t.Fatalf("output %x", b)
	}
	for _, bad := range [][]string{{}, {"tar"}, {"gzip", "extra"}} {
		if err := unpackCmd(bad, bytes.NewReader(nil), io.Discard); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := unpackCmd([]string{"zip"}, strings.NewReader("not a zip"), io.Discard); err == nil {
		t.Error("garbage accepted")
	}
}

// The firewall subcommand: the rules name the interface that faces the
// agent, and are never installed with forwarding on.
func TestFirewallCmd(t *testing.T) {
	const routes = "default via 172.26.0.1 dev eth0 \n172.25.0.0/16 dev eth1 scope link  src 172.25.0.3 \n172.26.0.0/16 dev eth0 scope link  src 172.26.0.2 \n"
	args := []string{"-service=192.0.2.1", "-port=8080", "-port=8081", "-dns-port=5353", "-gateway-port=15001"}
	// tools answers like ip and the iptables tools: what was restored is
	// what is saved.
	tools := func(routes string) (firewall.Runner, map[string]string) {
		restored := map[string]string{}
		return func(stdin, name string, _ ...string) ([]byte, error) {
			switch name {
			case "ip":
				return []byte(routes), nil
			case "iptables-restore", "ip6tables-restore":
				restored[name] = stdin
			case "iptables-save", "ip6tables-save":
				in := restored[strings.Replace(name, "save", "restore", 1)]
				return []byte(strings.NewReplacer("-I ", "-A ", " 1 -j ", " -j ").Replace(in)), nil
			}
			return nil, nil
		}, restored
	}
	forwarding := func(v string) func(string) ([]byte, error) {
		return func(path string) ([]byte, error) {
			if path != "/proc/sys/net/ipv4/ip_forward" {
				return nil, os.ErrNotExist
			}
			return []byte(v), nil
		}
	}
	var logged bytes.Buffer
	run, restored := tools(routes)
	if err := firewallCmd(slog.New(slog.NewTextHandler(&logged, nil)), args, run, forwarding("0\n")); err != nil {
		t.Fatal(err)
	}
	want := firewall.Config{Interface: "eth1", Service: netip.MustParseAddr("192.0.2.1"), Ports: []uint16{8080, 8081}, DNSPort: 5353, GatewayPort: 15001}
	if restored["iptables-restore"] != want.IPv4() || restored["ip6tables-restore"] != want.IPv6() {
		t.Fatalf("restored:\n%s", restored["iptables-restore"])
	}
	if !strings.Contains(logged.String(), "firewall rules in force") {
		t.Fatalf("log: %s", logged.String())
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, c := range map[string]struct {
		args            []string
		routes, forward string
	}{
		"forwarding on":   {args, routes, "1\n"},
		"one network":     {args, "default via 172.26.0.1 dev eth0 \n172.26.0.0/16 dev eth0 scope link \n", "0\n"},
		"no service":      {args[1:], routes, "0\n"},
		"no gateway port": {args[:4], routes, "0\n"},
		"bad port":        {append([]string{"-port=70000"}, args...), routes, "0\n"},
		"unknown flag":    {append([]string{"-mark=679"}, args...), routes, "0\n"},
	} {
		run, restored := tools(c.routes)
		if err := firewallCmd(quiet, c.args, run, forwarding(c.forward)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(restored) != 0 {
			t.Errorf("%s: rules installed", name)
		}
	}
}

// The routes subcommand: the agent's routes go through the one address the
// proxy has on the agent's network.
func TestRoutesCmd(t *testing.T) {
	lookup := func(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(_ context.Context, name string) ([]netip.Addr, error) {
			if name != "proxy" {
				return nil, errors.New("no such host")
			}
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	var calls []string
	shows := []string{"172.26.0.0/16 dev eth0 scope link  src 172.26.0.3 \n", "default via 172.26.0.2 dev eth0 \n172.26.0.2 dev eth0 scope link \n"}
	run := func(_, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		if args[2] == "show" {
			out := shows[0]
			shows = shows[1:]
			return []byte(out), nil
		}
		return nil, nil
	}
	if err := routesCmd(nil, lookup("172.26.0.2"), run); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(calls, "ip -4 route del 172.26.0.0/16 dev eth0") || !slices.Contains(calls, "ip -4 route add default via 172.26.0.2 dev eth0") {
		t.Fatalf("calls: %q", calls)
	}
	calls = nil
	for name, c := range map[string]struct {
		args []string
		look func(context.Context, string) ([]netip.Addr, error)
	}{
		"unknown name":  {[]string{"-proxy=other"}, lookup("172.26.0.2")},
		"two addresses": {nil, lookup("172.26.0.2", "172.27.0.2")},
		"no address":    {nil, lookup()},
	} {
		if err := routesCmd(c.args, c.look, run); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("routes changed without the proxy's address: %q", calls)
	}
}

// -upstream-ca-file adds roots for hosts with a private CA.
func TestParseUpstreamCA(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	pol := write(t, dir, "policy.json", `{"allow":["db.internal"]}`)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cfg, _, err := parse(quiet, []string{"-store-key-file", key, "-gateway-listen", "127.0.0.1:0", "-policy-file", pol,
		"-upstream-ca-file", write(t, dir, "ca.pem", string(caPEM))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Certificate().Verify(x509.VerifyOptions{Roots: cfg.UpstreamRoots}); err != nil {
		t.Fatalf("private CA not trusted: %v", err)
	}
	for name, file := range map[string]string{"no certificate": write(t, dir, "empty.pem", "nothing"), "absent": filepath.Join(dir, "absent")} {
		if _, _, err := parse(quiet, []string{"-store-key-file", key, "-gateway-listen", "127.0.0.1:0", "-policy-file", pol, "-upstream-ca-file", file}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The model is asked through the network's proxy, over HTTP/2, and the CA of
// that network counts for it as for every host. The CA of one of the user's
// own hosts or clusters counts for those hosts, never for the model.
func TestParseNetworkProxy(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Proto) }))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	login := "me:" + testkit.Entropy(12, 6)
	np := testkit.StartNetProxy(t, map[string]string{"example.com": srv.Listener.Addr().String()}, login)
	settings := func(url string) string {
		b, _ := json.Marshal(netproxy.Settings{URL: url})
		return write(t, dir, "proxy.json", string(b))
	}
	through := strings.Replace(np.URL, "http://", "http://"+login+"@", 1)
	netCA := write(t, dir, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	other, err := ca.LoadOrCreate(filepath.Join(dir, "other.bin"), bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"-store-key-file", write(t, dir, "store.key", strings.Repeat("ab", 32)), "-gateway-listen", "127.0.0.1:0",
		"-policy-file", write(t, dir, "policy.json", `{"allow":["example.com"]}`)}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, c := range []struct {
		name    string
		flags   []string
		ok      bool
		gateway bool // the CA counts for the sandbox's hosts
	}{
		{"the network's CA", []string{"-network-proxy-file", settings(through), "-network-ca-file", netCA}, true, true},
		{"a host's CA", []string{"-network-proxy-file", settings(through), "-upstream-ca-file", netCA}, false, true},
		{"both", []string{"-network-proxy-file", settings(through), "-network-ca-file", netCA, "-upstream-ca-file", write(t, dir, "other.pem", string(other.CertPEM()))}, true, true},
	} {
		cfg, _, err := parse(quiet, append(slices.Clone(base), c.flags...))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		asked := len(np.Asked())
		resp, err := cfg.Client.Get("https://example.com/v1/messages")
		if (err == nil) != c.ok {
			t.Errorf("%s: asking the model: %v", c.name, err)
		}
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) != "HTTP/2.0" {
				t.Errorf("%s: spoke %s", c.name, b)
			}
		}
		if got := np.Asked()[asked:]; len(got) != 1 || got[0] != "example.com:443" {
			t.Errorf("%s: the proxy was asked for %q", c.name, got)
		}
		if _, err := srv.Certificate().Verify(x509.VerifyOptions{Roots: cfg.UpstreamRoots}); (err == nil) != c.gateway {
			t.Errorf("%s: for the sandbox's hosts: %v", c.name, err)
		}
		if cfg.NetworkProxy == nil {
			t.Errorf("%s: the gateway has no network proxy", c.name)
		}
	}
	for name, file := range map[string]string{"not JSON": write(t, dir, "bad.json", through), "another kind of proxy": settings("socks5://" + login + "@proxy.example:1080")} {
		if _, _, err := parse(quiet, append(slices.Clone(base), "-network-proxy-file", file)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), login) {
			t.Errorf("%s: the error shows the password: %v", name, err)
		}
	}
}

func TestHealthCommand(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	if run(slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"health", ready}) == nil {
		t.Fatal("healthy before the ready file exists")
	}
	os.WriteFile(ready, nil, 0o644)
	if err := run(slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"health", ready}); err != nil {
		t.Fatal(err)
	}
}

func TestSelftestCommand(t *testing.T) {
	var got selftest.Config
	results := []selftest.Result{{Check: "dns-synthetic", OK: true, Required: true}, {Check: "tls-curl", OK: false, Detail: "untrusted"}}
	fake := func(_ context.Context, c selftest.Config) []selftest.Result { got = c; return results }
	env := func(k string) string { return map[string]string{"ANTHROPIC_BASE_URL": "http://127.0.0.1:8080"}[k] }
	var out bytes.Buffer
	if err := selftestCmd([]string{"-allowed-url", "https://github.com/"}, env, &out, fake); err != nil {
		t.Fatal(err)
	}
	if got.AllowedURL != "https://github.com/" {
		t.Fatalf("config %+v", got)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var r selftest.Result
	if len(lines) != 2 || json.Unmarshal([]byte(lines[1]), &r) != nil || r.Check != "tls-curl" || r.Detail != "untrusted" {
		t.Fatalf("output %q", out.String())
	}
	results[0].OK = false
	if err := selftestCmd(nil, env, io.Discard, fake); err == nil {
		t.Fatal("a failed isolation check returned success")
	}
}

func TestDefaultGateways(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\n" +
		"eth1\t00000000\t010014AC\t0003\n" + // default via the gateway, little-endian
		"eth1\t000014AC\t00000000\t0001\n"
	got := defaultGateways(func(string) ([]byte, error) { return []byte(route), nil })
	if len(got) != 1 || got[0] != netip.AddrFrom4([4]byte{172, 20, 0, 1}) {
		t.Fatalf("got %v", got)
	}
}

func TestParseSSHAgent(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	k1 := write(t, dir, "id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nk1\n")
	k2 := write(t, dir, "deploy_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nk2\n")
	cfg, at, err := parse(quiet, []string{"-store-key-file", key, "-ssh-agent-socket", "/run/redactproxy/ssh-agent.sock",
		"-ssh-key-file", k1, "-ssh-key-file", k2})
	if err != nil {
		t.Fatal(err)
	}
	if at.sshAgent != "/run/redactproxy/ssh-agent.sock" || len(cfg.SSHKeys) != 2 ||
		cfg.SSHKeys[0].Name != "id_ed25519" || !strings.Contains(string(cfg.SSHKeys[1].PEM), "k2") {
		t.Fatalf("ssh-agent config wrong: %+v %+v", at, cfg.SSHKeys)
	}
	for name, args := range map[string][]string{
		"socket without keys": {"-ssh-agent-socket", "/run/a.sock"},
		"keys without socket": {"-ssh-key-file", k1},
		"absent key file":     {"-ssh-agent-socket", "/run/a.sock", "-ssh-key-file", filepath.Join(dir, "absent")},
	} {
		if _, _, err := parse(quiet, append([]string{"-store-key-file", key}, args...)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseDebugVendor(t *testing.T) {
	key := write(t, t.TempDir(), "store.key", strings.Repeat("ab", 32))
	cfg, _, err := parse(slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"-store-key-file", key, "-debug-vendor"})
	if err != nil || !cfg.DebugVendor {
		t.Fatalf("debug-vendor: %v %v", cfg.DebugVendor, err)
	}
}

// -kube-api-host names a Kubernetes API server, repeatable.
func TestParseKubeAPIHosts(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n")
	api := write(t, dir, "vendors.json", `{"anthropic":"k"}`)
	cfg, _, err := parse(slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"-store-key-file", key, "-vendor-keys-file", api,
		"-container-id", "c1", "-kube-api-host", "a.example", "-kube-api-host", "b.example"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.KubeAPIHosts, []string{"a.example", "b.example"}) {
		t.Errorf("hosts %q", cfg.KubeAPIHosts)
	}
}

// The git endpoint runs git on the real workspace and names it as the
// sandbox does.
func TestParseGit(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, at, err := parse(quiet, []string{"-store-key-file", key, "-workspace-real", dir, "-projection", dir,
		"-git-listen", ":8081", "-git-worktree", "/workspace", "-git-user-name", "Ada Lovelace", "-git-user-email", "ada@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if at.git != ":8081" || cfg.Git == nil || cfg.Git.WorkTree != dir || cfg.Git.Sandbox != "/workspace" ||
		cfg.Git.UserName != "Ada Lovelace" || cfg.Git.UserEmail != "ada@example.com" {
		t.Fatalf("git config wrong: %+v %+v", at, cfg.Git)
	}
	if cfg, at, err := parse(quiet, []string{"-store-key-file", key}); err != nil || cfg.Git != nil || at.git != "" {
		t.Fatalf("git without -git-listen: %+v %+v %v", at, cfg.Git, err)
	}
	for name, args := range map[string][]string{
		"no workspace":      {"-git-listen", ":8081", "-git-worktree", "/workspace"},
		"no sandbox's path": {"-git-listen", ":8081", "-workspace-real", dir, "-projection", dir},
	} {
		if _, _, err := parse(quiet, append([]string{"-store-key-file", key}, args...)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Help that was asked for is a usage text, not an error: for the command
// itself and, from the flag package, for each subcommand.
func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}, {"-help"}} {
		if !helpAsked(args) {
			t.Errorf("%v is not taken as a request for help", args)
		}
	}
	for _, args := range [][]string{nil, {"launch"}, {"launch", "-h"}, {"-listen=127.0.0.1:0"}} {
		if helpAsked(args) {
			t.Errorf("%v is taken as a request for help", args)
		}
	}
	for _, cmd := range []string{"launch", "reset", "discover", "approvals", "completion"} {
		if !strings.Contains(usage, "  "+cmd+" ") {
			t.Errorf("the usage text doesn't name %s", cmd)
		}
	}
	for _, args := range [][]string{{"launch", "-h"}, {"reset", "--help"}, {"discover", "-h"}, {"approvals", "-h"}, {"-listen=x", "-h"}} {
		if err := run(slog.New(slog.NewTextHandler(io.Discard, nil)), args); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// A word that is no command is said to be one, for main to print the
// usage: it never reaches the proxy's flags. version says the build.
func TestUnknownCommand(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, w := range []string{"lanch", "start", "versoin"} {
		var u unknownCommand
		if err := run(log, []string{w, "-x"}); !errors.As(err, &u) || string(u) != w || strings.Contains(err.Error(), "store-key-file") {
			t.Errorf("%s: %v", w, err)
		}
	}
	if err := run(log, []string{"-listen=127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "store-key-file") {
		t.Errorf("the proxy's own flags: %v", err)
	}
	var b strings.Builder
	if err := versionCmd(&b); err != nil || !strings.HasPrefix(b.String(), "redactproxy ") {
		t.Errorf("version: %q, %v", b.String(), err)
	}
	if !strings.Contains(usage, "  version ") {
		t.Error("the usage text doesn't name version")
	}
}

// A desktop notification gets its text as one argument: nothing in it is
// read as a script or an option.
func TestNotifyArgs(t *testing.T) {
	text := `12:00:00 ALARM x"; do shell script "id" --`
	mac := notifyArgs("darwin", text)
	if mac[0] != "osascript" || mac[len(mac)-1] != text || strings.Contains(strings.Join(mac[:len(mac)-1], " "), "shell") {
		t.Errorf("darwin: %q", mac)
	}
	linux := notifyArgs("linux", text)
	if linux[0] != "notify-send" || linux[len(linux)-1] != text {
		t.Errorf("linux: %q", linux)
	}
}

// A directory beside the workspace is a projection of its own, named as
// the sandbox knows it, with the same state directory.
func TestParseDir(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, _, err := parse(quiet, []string{"-store-key-file", key, "-store", filepath.Join(dir, "store.bin"),
		"-workspace-real", dir, "-projection", dir, "-dir", "/real-1=/projection-1=/mnt/a=b", "-dir", "/real-2=/projection-2=/src/lib"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Dirs) != 2 || cfg.Dirs[0].Real != "/real-1" || cfg.Dirs[0].Proj != "/projection-1" || cfg.Dirs[0].Name != "/mnt/a=b" ||
		cfg.Dirs[1].Name != "/src/lib" || cfg.Dirs[1].State != dir || cfg.Files == nil || cfg.Files.Name != "" {
		t.Fatalf("dirs: %+v", cfg.Dirs)
	}
	// The ignored settings files that the user let in are the workspace's alone.
	cfg, _, err = parse(quiet, []string{"-store-key-file", key, "-store", filepath.Join(dir, "store.bin"),
		"-workspace-real", dir, "-projection", dir, "-let-file", "paperless.conf", "-let-file", "conf/a=b, c.ini", "-dir", "/real-1=/projection-1=/mnt/a"})
	if err != nil || !slices.Equal(cfg.Files.Let, []string{"paperless.conf", "conf/a=b, c.ini"}) || cfg.Dirs[0].Let != nil {
		t.Fatalf("let: %v, %+v", err, cfg.Files)
	}
	for _, bad := range []string{"/real-1=/projection-1", "/real-1=/projection-1=lib", "/real-1=/projection-1=/", "=/projection-1=/mnt/a", "/real-1=/projection-1=/mnt/../a"} {
		if _, _, err := parse(quiet, []string{"-store-key-file", key, "-dir", bad}); err == nil {
			t.Errorf("-dir %s: accepted", bad)
		}
	}
}

// The doctor's look out of a container goes the proxy's way: through the
// network's proxy, trusting the network's CA.
func TestReachBehindAProxy(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	login := "me:" + testkit.Entropy(12, 7)
	np := testkit.StartNetProxy(t, map[string]string{"example.com": srv.Listener.Addr().String()}, login)
	dir := t.TempDir()
	proxy := write(t, dir, "proxy.json", `{"https_proxy":"`+strings.Replace(np.URL, "http://", "http://"+login+"@", 1)+`"}`)
	netCA := write(t, dir, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	for _, c := range []struct {
		args []string
		want string // in the error; "": none
	}{
		{[]string{"-network-proxy-file", proxy, "-network-ca-file", netCA, "example.com:443"}, ""},
		{[]string{"-network-proxy-file", proxy, "example.com:443"}, "can't reach example.com: its certificate isn't trusted"},
		{[]string{"-network-proxy-file", proxy, "-network-ca-file", netCA, "forbidden.example.com:443"}, "can't reach forbidden.example.com: the network's proxy (HTTPS_PROXY) refused it: 403 Forbidden"},
	} {
		err := reachCmd(c.args)
		if (err == nil) != (c.want == "") || err != nil && (!strings.HasPrefix(err.Error(), c.want) || strings.Contains(err.Error(), login)) {
			t.Errorf("%q: %v, want %q", c.args, err, c.want)
		}
	}
}
