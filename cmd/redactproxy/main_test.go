package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"redactproxy/internal/firewall"
	"redactproxy/internal/launch"
	"redactproxy/internal/marker"
	"redactproxy/internal/selftest"
	"redactproxy/internal/store"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n")
	api := write(t, dir, "api.key", "real-api-key\n")
	declared := write(t, dir, "declared.json", `["codename-orion", "ab"]`)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	cfg, at, err := parse(log, []string{"-store-key-file", key, "-api-key-file", api, "-declared-file", declared,
		"-container-id", "c1", "-dns-listen", "127.0.0.1:5353", "-declared-domains", "corp.example, ,lab.example"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIKey != "real-api-key" || len(cfg.StoreKey) != 32 || cfg.ContainerID != "c1" || cfg.Upstream.Host != "api.anthropic.com" {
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
	if err := approvalsCmd(append(common, "approve", "0"), &out); err != nil || out.String() != "approved request 0\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	out.Reset()
	if err := approvalsCmd(append(common, "deny", "0"), &out); err != nil || out.String() != "denied request 0\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	for _, bad := range [][]string{{"approve", "5"}, {"approve", "x"}, {"frobnicate"}, {}} {
		if err := approvalsCmd(append(common, bad...), io.Discard); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	st2, _ := store.Open(storePath, key, "c1")
	if !st2.Approved(id, "db.internal", "auth") || st2.Approved(id, "db.internal", "body") || len(st2.Pending()) != 0 {
		t.Fatal("decisions not saved")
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

// The launcher runs "redactproxy scrub" before a session (§9): scrubbed
// copies go to the overlay, the manifest says where they belong, and the
// store holds the values.
func TestScrubCommand(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	os.MkdirAll(ws, 0o755)
	token := "ghp_" + strings.Repeat("Ab3", 12)
	os.WriteFile(filepath.Join(ws, ".env"), []byte("GITHUB_TOKEN="+token+"\n"), 0o600)
	os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n"), 0o644)
	awsSecret := "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYzQ9xK3vT1pLm" // shaped like a real one: 40 random characters
	creds := write(t, dir, "aws-credentials", "[default]\naws_secret_access_key = "+awsSecret+"\n")
	envIn := write(t, dir, "agent.env", "GITHUB_TOKEN="+token+"\nPATH=/usr/bin\n")
	keyFile := write(t, dir, "store.key", strings.Repeat("ef", 32))
	overlay, manifest, envOut := filepath.Join(dir, "overlay"), filepath.Join(dir, "manifest.json"), filepath.Join(dir, "agent.scrubbed.env")
	err := scrubCmd([]string{"-store", filepath.Join(dir, "store.bin"), "-store-key-file", keyFile, "-container-id", "c1",
		"-workspace", ws, "-overlay", overlay, "-env-file", envIn, "-env-out", envOut, "-mount", creds, "-manifest", manifest})
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Workspace []string          `json:"workspace"`
		Mounts    map[string]string `json:"mounts"`
	}
	b, _ := os.ReadFile(manifest)
	if err := json.Unmarshal(b, &m); err != nil || len(m.Workspace) != 1 || m.Workspace[0] != ".env" || len(m.Mounts) != 1 {
		t.Fatalf("manifest %s: %v", b, err)
	}
	scrubbedEnv, _ := os.ReadFile(filepath.Join(overlay, "workspace", ".env"))
	scrubbedCreds, _ := os.ReadFile(m.Mounts[creds])
	agentEnv, _ := os.ReadFile(envOut)
	for name, b := range map[string][]byte{"workspace .env": scrubbedEnv, "mounted credentials": scrubbedCreds, "agent env": agentEnv} {
		if len(b) == 0 || strings.Contains(string(b), token) || strings.Contains(string(b), awsSecret) || !strings.Contains(string(b), "__redacted_") {
			t.Errorf("%s: %q", name, b)
		}
	}
	if !strings.Contains(string(agentEnv), "PATH=/usr/bin") {
		t.Errorf("agent env lost PATH: %q", agentEnv)
	}
	if orig, _ := os.ReadFile(filepath.Join(ws, ".env")); !strings.Contains(string(orig), token) {
		t.Fatal("the workspace was changed in place")
	}
	key, _ := hex.DecodeString(strings.Repeat("ef", 32))
	st, _ := store.Open(filepath.Join(dir, "store.bin"), key, "c1")
	if len(st.Entries()) < 2 {
		t.Fatalf("store holds %d values", len(st.Entries()))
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

// -firewall needs the mark and the loopback ports the rules redirect to.
func TestFirewallConfig(t *testing.T) {
	fw, err := firewallConfig(679, "127.0.0.1:5353", "127.0.0.1:15001")
	if err != nil || fw != (firewall.Config{Mark: 679, DNSPort: 5353, GatewayPort: 15001}) {
		t.Fatalf("%+v %v", fw, err)
	}
	for name, c := range map[string]struct {
		mark    uint32
		dns, gw string
	}{
		"no mark":            {0, "127.0.0.1:5353", "127.0.0.1:15001"},
		"no dns":             {679, "", "127.0.0.1:15001"},
		"no gateway":         {679, "127.0.0.1:5353", ""},
		"dns on all addrs":   {679, "0.0.0.0:5353", "127.0.0.1:15001"},
		"gateway not local":  {679, "127.0.0.1:5353", "10.0.0.1:15001"},
		"dns without a port": {679, "127.0.0.1", "127.0.0.1:15001"},
		"port zero":          {679, "127.0.0.1:0", "127.0.0.1:15001"},
	} {
		if _, err := firewallConfig(c.mark, c.dns, c.gw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseFirewall(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_MARK needs Linux; run the suite in a Linux container (make test-linux)")
	}
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	pol := write(t, dir, "policy.json", `{"allow":["github.com"]}`)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, at, err := parse(quiet, []string{"-store-key-file", key, "-policy-file", pol, "-firewall", "-mark", "679",
		"-dns-listen", "127.0.0.1:5353", "-gateway-listen", "127.0.0.1:15001", "-ready-file", "/run/redactproxy/ready"})
	if err != nil {
		t.Fatal(err)
	}
	if at.firewall == nil || *at.firewall != (firewall.Config{Mark: 679, DNSPort: 5353, GatewayPort: 15001}) || at.ready != "/run/redactproxy/ready" {
		t.Fatalf("firewall config wrong: %+v %q", at.firewall, at.ready)
	}
	if _, at, _ := parse(quiet, []string{"-store-key-file", key}); at.firewall != nil {
		t.Fatal("firewall on without -firewall")
	}
	if _, _, err := parse(quiet, []string{"-store-key-file", key, "-firewall", "-mark", "679", "-dns-listen", "0.0.0.0:53"}); err == nil {
		t.Fatal("bad firewall flags accepted")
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
	if got.LLMBase != "http://127.0.0.1:8080" || got.AllowedURL != "https://github.com/" {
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

func TestLaunchCommand(t *testing.T) {
	dir := t.TempDir()
	var got launch.Config
	start := func(_ context.Context, c launch.Config) error { got = c; return nil }
	err := launchCmd([]string{"-workspace", dir, "-policy-file", "/p/policy.json", "-ssh-key", "/k/id_a", "-ssh-key", "/k/id_b",
		"-env-file", "/p/agent.env", "-allowed-url", "https://github.com/", "-upstream-ca-file", "/p/ca.pem",
		"-mount", "/Users/me/.aws/credentials:/home/node/.aws/credentials"}, start)
	if err != nil {
		t.Fatal(err)
	}
	want := launch.Config{Workspace: dir, PolicyFile: "/p/policy.json", ProxyImage: "redactproxy-proxy:latest",
		AgentBase: "redactproxy-agent-base:latest", EnvFile: "/p/agent.env", SSHKeys: []string{"/k/id_a", "/k/id_b"},
		UpstreamCA: "/p/ca.pem", AllowedURL: "https://github.com/",
		Mounts: map[string]string{"/home/node/.aws/credentials": "/Users/me/.aws/credentials"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("config\n got %+v\nwant %+v", got, want)
	}
	// Relative paths are made absolute against the working directory.
	wd, _ := os.Getwd()
	if err := launchCmd([]string{"-workspace", ".", "-policy-file", "policy.json"}, start); err != nil {
		t.Fatal(err)
	}
	if got.Workspace != wd || got.PolicyFile != filepath.Join(wd, "policy.json") {
		t.Fatalf("paths %q %q", got.Workspace, got.PolicyFile)
	}
	if err := launchCmd([]string{"-workspace", dir}, start); err == nil {
		t.Fatal("launched without a policy")
	}
	if err := launchCmd([]string{"-workspace", dir, "-policy-file", "p.json", "-mount", "/no/agent/path"}, start); err == nil {
		t.Fatal("a mount without an agent path accepted")
	}
}
