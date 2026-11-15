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
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// The Docker end-to-end test: the real images, the generated compose file,
// the firewall and the routes in real network namespaces. It builds images, so it only
// runs when asked (make e2e).

// fakeAnthropic records what reaches "Anthropic" and answers like the
// Messages API: token counts, or a short message, streamed when asked.
const fakeAnthropic = `
import http.server, json
EVENTS = [
    ('message_start', {'type': 'message_start', 'message': {'id': 'msg_e2e', 'type': 'message', 'role': 'assistant', 'model': 'claude-e2e',
        'content': [], 'stop_reason': None, 'stop_sequence': None, 'usage': {'input_tokens': 10, 'output_tokens': 1}}}),
    ('content_block_start', {'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': ''}}),
    ('content_block_delta', {'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': 'hello from the fake model'}}),
    ('content_block_stop', {'type': 'content_block_stop', 'index': 0}),
    ('message_delta', {'type': 'message_delta', 'delta': {'stop_reason': 'end_turn', 'stop_sequence': None}, 'usage': {'output_tokens': 5}}),
    ('message_stop', {'type': 'message_stop'}),
]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        print('PATH ' + self.path, flush=True)
        print('BODY ' + b.decode(errors='replace'), flush=True)
        print('KEY ' + str(self.headers.get('x-api-key')), flush=True)
        print('AUTH ' + str(self.headers.get('authorization')), flush=True)
        print('BETA ' + str(self.headers.get('anthropic-beta')), flush=True)
        try:
            req = json.loads(b)
        except Exception:
            req = {}
        if self.path.startswith('/v1/messages/count_tokens'):
            self.send(200, 'application/json', json.dumps({'input_tokens': 1}).encode())
        elif req.get('stream'):
            out = ''.join('event: %s\ndata: %s\n\n' % (n, json.dumps(d)) for n, d in EVENTS).encode()
            self.send(200, 'text/event-stream', out)
        else:
            msg = dict(EVENTS[0][1]['message'], content=[{'type': 'text', 'text': 'hello from the fake model'}], stop_reason='end_turn')
            self.send(200, 'application/json', json.dumps(msg).encode())
    def do_GET(self):
        print('GET ' + self.path, flush=True)
        self.send(404, 'application/json', b'{}')
    def send(self, code, ctype, out):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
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
	e := &e2e{t: t, ctx: ctx, dir: t.TempDir()}

	// An image built beforehand (offline, for example) skips the build.
	proxyImage := os.Getenv("REDACTPROXY_E2E_PROXY_IMAGE")
	if proxyImage == "" {
		proxyImage = "redactproxy-proxy:e2e"
		e.must("docker", "build", "-q", "-t", proxyImage, root)
	}
	// The agent's base image: a small one, or the Claude Code image from
	// make images (REDACTPROXY_E2E_AGENT_BASE=redactproxy-agent-base:latest).
	agentBase := os.Getenv("REDACTPROXY_E2E_AGENT_BASE")
	if agentBase == "" {
		agentBase = "redactproxy-e2e-agent-base"
		e.must("docker", "build", "-q", "-t", agentBase, "-f", filepath.Join(root, "deploy", "e2e-agent.Dockerfile"), filepath.Join(root, "deploy"))
	}

	ws := filepath.Join(e.dir, "workspace")
	token := testkit.GitHub(4242)
	os.MkdirAll(ws, 0o755)
	os.WriteFile(filepath.Join(ws, ".env"), []byte("GITHUB_TOKEN="+token+"\n"), 0o644)
	os.WriteFile(filepath.Join(ws, "README.md"), []byte("hello\n"), 0o644)
	// A repository with a tracked secret file: the agent gets no .git, and
	// its git runs in the proxy.
	tracked := testkit.GitHub(4345)
	os.MkdirAll(filepath.Join(ws, "config"), 0o755)
	os.WriteFile(filepath.Join(ws, "config", "secrets.yaml"), []byte("token: "+tracked+"\n"), 0o644)
	// A Go program: go build stamps it with the revision, through git.
	os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module e2e\n\ngo 1.22\n"), 0o644)
	os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"config", "user.name", "E2E Host"}, {"config", "user.email", "host@example.com"},
		{"add", "README.md", "config", "go.mod", "main.go"}, {"commit", "-q", "-m", "init"}} {
		e.must("git", append([]string{"-C", ws}, args...)...)
	}
	_, sshKey, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(sshKey, "")
	sshKeyFile := filepath.Join(e.dir, "id_e2e")
	os.WriteFile(sshKeyFile, pem.EncodeToMemory(blk), 0o600)
	policy := filepath.Join(e.dir, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":["echo.test"]}`), 0o644)
	envFile := filepath.Join(e.dir, "agent.env")
	os.WriteFile(envFile, []byte("E2E=1\n"), 0o600)
	upstreamCA := testCA(t, e.dir)
	awsSecret := testkit.Entropy(40, 4444)
	creds := filepath.Join(e.dir, "aws-credentials")
	os.WriteFile(creds, []byte("[default]\naws_secret_access_key = "+awsSecret+"\n"), 0o600)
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

	cfg := Config{Workspace: ws, PolicyFile: policy, StateDir: filepath.Join(e.dir, "state"), ProxyImage: proxyImage,
		AgentBase: agentBase, EnvFile: envFile, SSHKeys: []string{sshKeyFile}, Upstream: "http://anthropic.test:9999",
		UpstreamCA: upstreamCA, AllowedURL: "https://echo.test/", Extra: []string{extraFile},
		Mounts: map[string]string{"/home/agent/.aws/credentials": creds}}
	e.project = projectName(ws)
	e.files = []string{filepath.Join(cfg.StateDir, "compose.json"), extraFile}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("proxy log:\n%s", e.logs("proxy"))
		}
		if os.Getenv("REDACTPROXY_E2E_KEEP") != "" {
			t.Logf("kept: docker compose -p %s -f %s -f %s", e.project, e.files[0], e.files[1])
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		e.composeCtx(ctx, "down", "-v", "--remove-orphans", "-t", "1")
		// The agent image the launcher built for this run's container ID.
		if id, err := os.ReadFile(filepath.Join(cfg.StateDir, "container-id")); err == nil {
			e.runCtx(ctx, nil, "docker", "image", "rm", "redactproxy-agent:"+strings.TrimSpace(string(id)))
		}
	})

	// The launcher, for real: only the keychain is in memory. With
	// REDACTPROXY_E2E_SUBSCRIPTION it holds a subscription's token and no
	// API key.
	const realKey, realToken = "e2e-real-api-key", "e2e-real-oauth-token"
	keys := &memKeychain{items: map[string]string{APIKeyAccount: realKey}}
	sent, secretFile := "KEY "+realKey, "/run/secrets/api_key"
	if os.Getenv("REDACTPROXY_E2E_SUBSCRIPTION") != "" {
		keys = &memKeychain{items: map[string]string{OAuthAccount: realToken}}
		sent, secretFile = "AUTH Bearer "+realToken, "/run/secrets/oauth_token"
	}
	var progress bytes.Buffer
	running, err := Launch(ctx, cfg, Deps{Keychain: keys, Run: Exec, Log: &progress})
	if err != nil {
		t.Fatalf("launch: %v\n%s", err, progress.String())
	}
	t.Logf("launcher output:\n%s", progress.String())
	scrubbed, _ := os.ReadFile(filepath.Join(cfg.StateDir, "overlay", ".env"))
	tokenMarker := marker.FindAll(string(scrubbed))[0]

	t.Run("selftest", func(t *testing.T) {
		var canary string
		for _, r := range running.Results {
			if !r.OK {
				t.Errorf("%s failed: %s", r.Check, r.Detail)
			}
			if r.Check == "llm-endpoint" {
				canary = strings.TrimPrefix(r.Detail, "canary=")
			}
		}
		if len(running.Results) < 12 {
			t.Fatalf("only %d checks ran: %+v", len(running.Results), running.Results)
		}
		// The canary reached the fake Anthropic as a marker, with the real
		// credential the proxy holds.
		up := e.logs("anthropic")
		if canary == "" || strings.Contains(up, canary) || !strings.Contains(up, "__redacted_token_") || !strings.Contains(up, sent) {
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
		out, err = e.agent("cat", "/home/agent/.aws/credentials")
		if err != nil || strings.Contains(out, awsSecret) || !marker.Pattern.MatchString(out) {
			t.Fatalf("agent sees the credential file as %q (%v)", out, err)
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

	t.Run("git over ssh goes over https", func(t *testing.T) {
		// Outside the workspace git is the container's own. echo.test is no
		// git server; the request is what counts.
		e.agent("sh", "-c", "cd /tmp && git ls-remote git@echo.test:team/repo.git")
		if seen := e.logs("echo"); !strings.Contains(seen, "PATH /team/repo.git/info/refs?service=git-upload-pack") {
			t.Fatalf("git didn't go to echo.test over HTTPS:\n%s", seen)
		}
	})

	t.Run("git", func(t *testing.T) {
		if out, err := e.agent("ls", "-A", "/workspace/.git"); err != nil || out != "" {
			t.Fatalf("the agent sees .git: %q (%v)", out, err)
		}
		// The tracked secret file is a marker copy, and git shows the same.
		file, err := e.agent("cat", "/workspace/config/secrets.yaml")
		if err != nil || strings.Contains(file, tracked) || !marker.Pattern.MatchString(file) {
			t.Fatalf("agent sees the tracked secret file as %q (%v)", file, err)
		}
		for _, args := range [][]string{{"show", "HEAD:config/secrets.yaml"}, {"log", "-p"}} {
			out, err := e.agent(append([]string{"git"}, args...)...)
			if err != nil || strings.Contains(out, tracked) || !strings.Contains(out, strings.TrimSpace(strings.TrimPrefix(file, "token: "))) {
				t.Fatalf("git %v: %q (%v)", args, out, err)
			}
		}
		// For git the file is unchanged: it runs on the real one.
		if out, err := e.agent("git", "status", "--porcelain", "--untracked-files=no"); err != nil || out != "" {
			t.Fatalf("git status: %q (%v)", out, err)
		}
		// go build asks git for the revision (VCS stamping), in the
		// spelling git -c log.showsignature=false log -1.
		if _, err := e.agent("sh", "-c", "command -v go"); err == nil {
			head := strings.TrimSpace(e.must("git", "-C", ws, "rev-parse", "HEAD"))
			out, err := e.agent("sh", "-c", "cd /workspace && GOTOOLCHAIN=local GOFLAGS= go build -o /tmp/e2e . && go version -m /tmp/e2e")
			if err != nil || !strings.Contains(out, "vcs.revision="+head) {
				t.Fatalf("go build in the workspace: %v\n%s", err, out)
			}
		}
		if out, err := e.agent("sh", "-c", "echo more >> README.md && git add README.md && git commit -q -m 'from the agent' && git log -1 --format='%an|%s'"); err != nil || strings.TrimSpace(out) != "E2E Host|from the agent" {
			t.Fatalf("commit: %q (%v)", out, err)
		}
		if got := strings.TrimSpace(e.must("git", "-C", ws, "log", "-1", "--format=%s")); got != "from the agent" {
			t.Fatalf("the host's repository has %q", got)
		}
		if b, _ := os.ReadFile(filepath.Join(ws, "config", "secrets.yaml")); !strings.Contains(string(b), tracked) {
			t.Fatal("the tracked secret file was changed")
		}
		// Nothing that runs a program, reads the proxy's files, writes the
		// working tree or reaches a remote.
		for _, cmd := range []string{"git -c core.pager=id log", "git diff " + secretFile + " /dev/null", "git commit -F " + secretFile,
			"git checkout HEAD -- config/secrets.yaml", "git mv config/secrets.yaml notes.txt", "git stash", "git push"} {
			out, err := e.agent("sh", "-c", cmd)
			if err == nil || !strings.Contains(out, "fatal: ") || strings.Contains(out, realKey) || strings.Contains(out, realToken) || strings.Contains(out, tracked) {
				t.Errorf("%s: %q (%v)", cmd, out, err)
			}
		}
		if out, err := e.agent("sh", "-c", "cd /tmp && git init -q scratch && git -C scratch status --short"); err != nil {
			t.Fatalf("git outside the workspace: %q (%v)", out, err)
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

	t.Run("network", func(t *testing.T) {
		// The agent's routes: the proxy on the link, everything else
		// through it (/proc/net/route: interface, destination, gateway,
		// flags, …, mask in column 8; addresses in hex).
		table, err := e.agent("cat", "/proc/net/route")
		if err != nil {
			t.Fatalf("routes: %v\n%s", err, table)
		}
		var routes [][]string
		for _, line := range strings.Split(strings.TrimSpace(table), "\n")[1:] {
			routes = append(routes, strings.Fields(line))
		}
		if len(routes) != 2 {
			t.Fatalf("the agent's routes:\n%s", table)
		}
		def, link := routes[0], routes[1]
		if def[1] != "00000000" {
			def, link = link, def
		}
		if def[1] != "00000000" || def[2] == "00000000" || link[1] != def[2] || link[7] != "FFFFFFFF" || link[0] != def[0] {
			t.Fatalf("the agent's routes:\n%s", table)
		}
		// The proxy's ports are the agent's own to use: its DNS still
		// answers while the agent holds the sinkhole's port, and its own
		// server on the LLM endpoint's port is the one it reaches locally.
		out, err := e.agent("python3", "-c", `
import socket, threading
held = []
for port in (8080, 8081, 5353, 15001):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(socket.AF_INET, kind)
        s.bind(("0.0.0.0", port))
        held.append(s)
srv = held[0]
srv.listen()
def serve():
    c, _ = srv.accept()
    c.sendall(b"the agent's own")
    c.close()
threading.Thread(target=serve, daemon=True).start()
c = socket.create_connection(("127.0.0.1", 8080), 5)
print(c.recv(64).decode())
print(socket.getaddrinfo("echo.test", 443, socket.AF_INET)[0][4][0])
`)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if err != nil || len(lines) != 2 || lines[0] != "the agent's own" || !strings.HasPrefix(lines[1], "198.1") {
			t.Fatalf("the proxy's ports in the agent: %v\n%s", err, out)
		}
		// The proxy's own address is no way to its endpoints, from the
		// agent or from the proxy's other network.
		addr := strings.TrimSpace(e.must("docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "`+e.project+`_sandbox").IPAddress}}`, e.project+"-proxy-1"))
		for _, port := range []string{"8080", "8081", "15001"} {
			if out, err := e.agent("curl", "-sS", "--max-time", "5", "http://"+addr+":"+port+"/"); err == nil {
				t.Errorf("the agent reached %s:%s: %s", addr, port, out)
			}
		}
		id, _ := os.ReadFile(filepath.Join(cfg.StateDir, "container-id"))
		for _, port := range []string{"8080", "8081", "15001"} {
			if out, err := e.run(nil, "docker", "run", "--rm", "--network", e.project+"_default", "redactproxy-agent:"+strings.TrimSpace(string(id)),
				"curl", "-sS", "--max-time", "3", "http://proxy:"+port+"/"); err == nil {
				t.Errorf("the proxy's other network reached port %s: %s", port, out)
			}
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

	// Claude Code's first-run screens are done: they would test the
	// connection to Anthropic directly and stop.
	t.Run("claude code starts without onboarding", func(t *testing.T) {
		out, err := e.agent("sh", "-c", "cat ~/.claude.json")
		if err != nil || !strings.Contains(out, `"hasCompletedOnboarding":true`) {
			t.Fatalf("~/.claude.json: %q (%v)", out, err)
		}
	})

	t.Run("no privileges", func(t *testing.T) {
		out, err := e.agent("grep", "CapEff", "/proc/self/status")
		if err != nil || !strings.Contains(out, "0000000000000000") {
			t.Fatalf("agent capabilities: %v %s", err, out)
		}
		// The proxy: the entrypoint installed the rules as root, and the
		// proxy itself runs as the launcher's user and holds nothing.
		status, err := e.compose("exec", "-T", "proxy", "cat", "/proc/1/status")
		if err != nil {
			t.Fatalf("proxy status: %v %s", err, status)
		}
		fields := map[string][]string{}
		for _, line := range strings.Split(status, "\n") {
			if f := strings.Fields(line); len(f) > 1 {
				fields[strings.TrimSuffix(f[0], ":")] = f[1:]
			}
		}
		for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
			if len(fields[set]) != 1 || fields[set][0] != "0000000000000000" {
				t.Errorf("the proxy's %s: %v", set, fields[set])
			}
		}
		if len(fields["Name"]) != 1 || fields["Name"][0] != "redactproxy" || len(fields["Uid"]) != 4 || fields["Uid"][1] != strconv.Itoa(os.Getuid()) {
			t.Errorf("the proxy runs as %v %v", fields["Name"], fields["Uid"])
		}
	})

	t.Run("logs hold no values", func(t *testing.T) {
		all := e.logs("proxy")
		for _, want := range []string{"firewall rules in force", "llm request", "gateway listening"} {
			if !strings.Contains(all, want) {
				t.Fatalf("proxy log lacks %q:\n%s", want, all)
			}
		}
		testkit.AssertNoLeak(t, all, "proxy log", token, tracked, realKey, realToken)
	})

	// Claude Code itself, when the agent image has it: a prompt with a token
	// goes through the proxy, and the fake model's answer comes back.
	t.Run("claude code", func(t *testing.T) {
		if _, err := e.agent("sh", "-c", "command -v claude"); err != nil {
			t.Skip("the agent image has no Claude Code (REDACTPROXY_E2E_AGENT_BASE=redactproxy-agent-base:latest)")
		}
		secret := testkit.GitHub(4343)
		out, err := e.agent("claude", "-p", "my token is "+secret+", say hi")
		if err != nil || !strings.Contains(out, "hello from the fake model") {
			t.Fatalf("claude -p: %v\n%s\nupstream:\n%s", err, out, e.logs("anthropic"))
		}
		up := e.logs("anthropic")
		if strings.Contains(up, secret) || !strings.Contains(up, "__redacted_token_") || !strings.Contains(up, "PATH /v1/messages") {
			t.Fatalf("upstream saw:\n%s", up)
		}
		// Every request carried the proxy's credential, never the agent's
		// dummy.
		if strings.Contains(up, "redactproxy-dummy") || strings.Count(up, sent+"\n") != strings.Count(up, "PATH ") {
			t.Fatalf("credentials upstream:\n%s", up)
		}
	})

	// Without the proxy, the same self-test fails: it notices a sandbox
	// that can get around the gateway.
	t.Run("selftest without proxy", func(t *testing.T) {
		id, _ := os.ReadFile(filepath.Join(cfg.StateDir, "container-id"))
		out, err := e.run(nil, "docker", "run", "--rm", "--network", e.project+"_default", "redactproxy-agent:"+strings.TrimSpace(string(id)),
			"redactproxy-selftest", "selftest")
		if err == nil {
			t.Fatalf("self-test passed without the proxy:\n%s", out)
		}
		if !strings.Contains(out, `"check":"dns-synthetic","ok":false`) {
			t.Fatalf("unexpected output:\n%s", out)
		}
	})
}
