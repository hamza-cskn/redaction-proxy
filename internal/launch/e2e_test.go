package launch

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/selftest"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The Docker end-to-end test: the real images, the generated compose file,
// the firewall in a real network namespace. It builds images, so it only
// runs when asked (make e2e).

const fakeAnthropic = `
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        print('BODY ' + b.decode(errors='replace'), flush=True)
        print('KEY ' + str(self.headers.get('x-api-key')), flush=True)
        out = b'{"input_tokens": 1}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(('0.0.0.0', 9999), H).serve_forever()
`

// echoServer answers with what it received, and prints it.
const echoServer = `
import http.server, ssl, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply(b'')
    def do_POST(self):
        self.reply(self.rfile.read(int(self.headers.get('Content-Length', 0))))
    def reply(self, body):
        seen = 'PATH ' + self.path + '\n' + ''.join(k + ': ' + v + '\n' for k, v in self.headers.items()) + 'BODY ' + body.decode(errors='replace')
        print('SEEN ' + json.dumps(seen), flush=True)
        out = seen.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(('0.0.0.0', 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/certs/echo.crt', '/certs/echo.key')
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
`

type e2e struct {
	t       *testing.T
	ctx     context.Context
	dir     string
	files   []string // compose files
	env     []string // the launcher's environment for compose
	project string
}

func (e *e2e) run(stdin []byte, name string, args ...string) (string, error) {
	return e.runCtx(e.ctx, stdin, name, args...)
}

func (e *e2e) runCtx(ctx context.Context, stdin []byte, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), e.env...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *e2e) must(name string, args ...string) string {
	e.t.Helper()
	out, err := e.run(nil, name, args...)
	if err != nil {
		e.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func (e *e2e) compose(args ...string) (string, error) {
	return e.composeCtx(e.ctx, args...)
}

// composeCtx runs docker compose for the project; cleanup passes its own
// context, since the test's is cancelled by then.
func (e *e2e) composeCtx(ctx context.Context, args ...string) (string, error) {
	full := []string{"compose", "-p", e.project}
	for _, f := range e.files {
		full = append(full, "-f", f)
	}
	return e.runCtx(ctx, nil, "docker", append(full, args...)...)
}

// agent runs a command in the agent container.
func (e *e2e) agent(args ...string) (string, error) {
	return e.compose(append([]string{"exec", "-T", "agent"}, args...)...)
}

func (e *e2e) logs(service string) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, _ := e.composeCtx(ctx, "logs", "--no-color", service)
	return out
}

// testCA writes a CA and a certificate for echo.test.
func testCA(t *testing.T, dir string) (caPath string) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e private CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "echo.test"}, DNSNames: []string{"echo.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certs := filepath.Join(dir, "certs")
	os.MkdirAll(certs, 0o755)
	write := func(name, typ string, b []byte) {
		if err := os.WriteFile(filepath.Join(certs, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("echo.crt", "CERTIFICATE", der)
	write("echo.key", "PRIVATE KEY", keyDER)
	write("ca.pem", "CERTIFICATE", caDER)
	return filepath.Join(certs, "ca.pem")
}

func TestEndToEnd(t *testing.T) {
	if os.Getenv("REDACTPROXY_E2E") == "" {
		t.Skip("set REDACTPROXY_E2E=1 to run the Docker end-to-end test (make e2e)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	_, here, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(here), "..", "..")
	e := &e2e{t: t, ctx: ctx, dir: t.TempDir(), project: "rpe2e-" + strings.ToLower(testkit.Entropy(6, uint64(time.Now().UnixNano())))}

	const proxyImage, agentBase, agentImage = "redactproxy-proxy:e2e", "redactproxy-e2e-agent-base", "redactproxy-agent:e2e"
	e.must("docker", "build", "-q", "-t", proxyImage, root)
	e.must("docker", "build", "-q", "-t", agentBase, "-f", filepath.Join(root, "deploy", "e2e-agent.Dockerfile"), filepath.Join(root, "deploy"))

	// The launcher's part: key, CA, scrub, agent image.
	key := make([]byte, 32)
	rand.Read(key)
	const containerID = "e2e-c1"
	state := filepath.Join(e.dir, "state")
	os.MkdirAll(state, 0o700)
	authority, err := ca.LoadOrCreate(filepath.Join(state, "ca.bin"), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := BuildAgent(ctx, Exec, agentImage, agentBase, proxyImage, authority.CertPEM()); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(e.dir, "workspace")
	token := testkit.GitHub(4242)
	os.MkdirAll(ws, 0o755)
	os.WriteFile(filepath.Join(ws, ".env"), []byte("GITHUB_TOKEN="+token+"\n"), 0o644)
	os.WriteFile(filepath.Join(ws, "README.md"), []byte("hello\n"), 0o644)
	st, err := store.Open(filepath.Join(state, "store.bin"), key, containerID)
	if err != nil {
		t.Fatal(err)
	}
	untracked, err := scrub.Untracked(ws)
	if err != nil {
		t.Fatal(err)
	}
	scrubbed, err := scrub.Workspace(ws, untracked, detect.New(st, detect.Config{}))
	if err != nil || len(scrubbed) != 1 {
		t.Fatalf("scrub: %v %v", scrubbed, err)
	}
	overlayDir := filepath.Join(e.dir, "overlay")
	if err := scrub.WriteOverlay(overlayDir, scrubbed); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	tokenMarker := marker.FindAll(string(scrubbed[".env"]))[0]

	_, sshKey, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(sshKey, "")
	sshKeyFile := filepath.Join(e.dir, "id_e2e")
	os.WriteFile(sshKeyFile, pem.EncodeToMemory(blk), 0o600)
	policy := filepath.Join(e.dir, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":["echo.test"]}`), 0o644)
	upstreamCA := testCA(t, e.dir)

	p := Project{
		Name: e.project, ContainerID: containerID, ProxyImage: proxyImage, AgentImage: agentImage,
		StateDir: state, PolicyFile: policy, Workspace: ws,
		Overlay:  map[string]string{".env": filepath.Join(overlayDir, ".env")},
		AgentEnv: []string{"E2E=1"}, SSHKeys: []string{sshKeyFile},
		Upstream: "http://anthropic.test:9999", UpstreamCA: upstreamCA,
	}
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(e.dir, "compose.json")
	os.WriteFile(main, b, 0o644)
	alias := func(a string) map[string]any {
		return map[string]any{"default": map[string]any{"aliases": []string{a}}}
	}
	extra, _ := json.Marshal(map[string]any{"services": map[string]any{
		"anthropic": map[string]any{"image": "python:3.13-slim", "command": []string{"python3", "-u", "-c", fakeAnthropic}, "networks": alias("anthropic.test")},
		"echo": map[string]any{"image": "python:3.13-slim", "command": []string{"python3", "-u", "-c", echoServer}, "networks": alias("echo.test"),
			"volumes": []string{filepath.Dir(upstreamCA) + ":/certs:ro"}},
		"blocked": map[string]any{"image": "python:3.13-slim", "command": []string{"python3", "-m", "http.server", "80"}, "networks": alias("blocked.test")},
	}})
	extraFile := filepath.Join(e.dir, "e2e.json")
	os.WriteFile(extraFile, extra, 0o644)
	e.files = []string{main, extraFile}
	e.env = []string{StoreKeyEnv + "=" + hex.EncodeToString(key), APIKeyEnv + "=e2e-real-api-key"}

	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("proxy log:\n%s", e.logs("proxy"))
		}
		if os.Getenv("REDACTPROXY_E2E_KEEP") != "" {
			t.Logf("kept: docker compose -p %s -f %s -f %s", e.project, main, extraFile)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		e.composeCtx(ctx, "down", "-v", "--remove-orphans", "-t", "1")
	})
	if out, err := e.compose("up", "-d", "--wait", "--wait-timeout", "120"); err != nil {
		t.Fatalf("compose up: %v\n%s\n%s", err, out, e.logs("proxy"))
	}

	t.Run("selftest", func(t *testing.T) {
		out, err := e.agent("redactproxy-selftest", "selftest", "-allowed-url", "https://echo.test/")
		var canary string
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			var r selftest.Result
			if json.Unmarshal([]byte(line), &r) != nil {
				continue
			}
			if !r.OK {
				t.Errorf("%s failed: %s", r.Check, r.Detail)
			}
			if r.Check == "llm-endpoint" {
				canary = strings.TrimPrefix(r.Detail, "canary=")
			}
		}
		if err != nil {
			t.Fatalf("self-test: %v\n%s", err, out)
		}
		// The canary reached the fake Anthropic as a marker, with the real
		// API key the proxy holds.
		up := e.logs("anthropic")
		if canary == "" || strings.Contains(up, canary) || !strings.Contains(up, "__redacted_token_") || !strings.Contains(up, "KEY e2e-real-api-key") {
			t.Fatalf("canary %q; upstream saw:\n%s", canary, up)
		}
	})

	t.Run("overlay", func(t *testing.T) {
		out, err := e.agent("cat", "/workspace/.env")
		if err != nil || strings.Contains(out, token) || !strings.Contains(out, tokenMarker.ID) {
			t.Fatalf("agent sees .env as %q (%v)", out, err)
		}
		if b, _ := os.ReadFile(filepath.Join(ws, ".env")); !strings.Contains(string(b), token) {
			t.Fatal("the workspace file was changed")
		}
		if out, err := e.agent("sh", "-c", "echo x > /workspace/.env"); err == nil {
			t.Fatalf("the scrubbed copy is writable: %s", out)
		}
	})

	t.Run("de-redaction", func(t *testing.T) {
		// The agent uses the marker it sees; the allowlisted host gets the
		// real token, and the agent gets the echo back redacted.
		out, err := e.agent("sh", "-c", `. /workspace/.env && curl -sS --max-time 20 https://echo.test/api -H "Authorization: Bearer $GITHUB_TOKEN"`)
		if err != nil {
			t.Fatalf("request: %v\n%s", err, out)
		}
		if strings.Contains(out, token) || !strings.Contains(out, "Bearer "+marker.Format(tokenMarker.Type, tokenMarker.ID)) {
			t.Fatalf("agent got back %q", out)
		}
		if seen := e.logs("echo"); !strings.Contains(seen, "Bearer "+token) {
			t.Fatalf("echo.test didn't get the real token:\n%s", seen)
		}
	})

	t.Run("blocked", func(t *testing.T) {
		for _, u := range []string{"http://blocked.test/", "https://blocked.test/", "https://api.anthropic.com/"} {
			if out, err := e.agent("curl", "-sS", "--max-time", "10", u); err == nil {
				t.Errorf("%s reachable: %s", u, out)
			}
		}
		if seen := e.logs("blocked"); strings.Contains(seen, "GET /") {
			t.Fatalf("blocked.test got a request:\n%s", seen)
		}
	})

	t.Run("ssh-agent", func(t *testing.T) {
		out, err := e.agent("ssh-add", "-L")
		if err != nil || !strings.Contains(out, "ssh-ed25519 ") || !strings.Contains(out, "id_e2e") {
			t.Fatalf("ssh-add -L: %v\n%s", err, out)
		}
		if out, err := e.agent("ssh-add", "-D"); err == nil {
			t.Fatalf("ssh-add -D succeeded: %s", out)
		}
	})

	t.Run("no privileges", func(t *testing.T) {
		out, err := e.agent("grep", "CapEff", "/proc/self/status")
		if err != nil || !strings.Contains(out, "0000000000000000") {
			t.Fatalf("agent capabilities: %v %s", err, out)
		}
	})

	t.Run("logs hold no values", func(t *testing.T) {
		all := e.logs("proxy")
		for _, want := range []string{"firewall rules in force", "llm request", "gateway listening"} {
			if !strings.Contains(all, want) {
				t.Fatalf("proxy log lacks %q:\n%s", want, all)
			}
		}
		testkit.AssertNoLeak(t, all, "proxy log", token, "e2e-real-api-key")
	})

	// Without the proxy, the same self-test fails: it notices a sandbox
	// that can get around the gateway.
	t.Run("selftest without proxy", func(t *testing.T) {
		out, err := e.run(nil, "docker", "run", "--rm", "--network", e.project+"_default", agentImage,
			"redactproxy-selftest", "selftest")
		if err == nil {
			t.Fatalf("self-test passed without the proxy:\n%s", out)
		}
		if !strings.Contains(out, `"check":"dns-synthetic","ok":false`) {
			t.Fatalf("unexpected output:\n%s", out)
		}
	})
}
