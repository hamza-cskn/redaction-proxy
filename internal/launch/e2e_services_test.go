package launch

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// The services an agent uses besides Kubernetes, with credentials it only
// ever holds as markers. Nothing in the proxy knows these services: an API
// key is a value in .env like any other. The test pulls no image: it skips
// when one of the services' images is missing.
//
//	REDACTPROXY_E2E=1 go test -count=1 -timeout 20m -run TestServices -v ./internal/launch/
//
// REDACTPROXY_E2E_PROXY_IMAGE and REDACTPROXY_E2E_AGENT_BASE name images
// built beforehand, in place of building them.

// fakeGrafana answers like Grafana's HTTP API for a service account token
// and a key without a known prefix, and lists a data source whose password
// is a value the store knows.
const fakeGrafana = `
import http.server, json, os
TOKENS = {os.environ['GRAFANA_TOKEN'], os.environ['GRAFANA_API_KEY']}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        auth = self.headers.get('Authorization', '')
        print('AUTH ' + auth, flush=True)
        if auth[len('Bearer '):] not in TOKENS:
            return self.send(401, {'message': 'Unauthorized'})
        if self.path == '/api/search':
            return self.send(200, [{'uid': 'abc', 'title': 'Payments', 'type': 'dash-db'}])
        if self.path == '/api/datasources':
            return self.send(200, [{'name': 'payments-db', 'type': 'postgres', 'url': 'db.test:5432', 'user': 'app',
                'basicAuthPassword': os.environ['DB_PASSWORD']}])
        return self.send(404, {'message': 'Not found'})
    def send(self, code, obj):
        out = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(('0.0.0.0', 3000), H).serve_forever()
`

const (
	imgPostgres = "pgvector/pgvector:0.8.0-pg15-trixie"
	imgMongo    = "mongo:7.0"
	imgMeili    = "getmeili/meilisearch:v1.35.1"
	imgPython   = "python:3.13-slim"
)

func TestServices(t *testing.T) {
	if os.Getenv("REDACTPROXY_E2E") == "" {
		t.Skip("set REDACTPROXY_E2E=1 to run the Docker end-to-end test of services")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	_, here, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(here), "..", "..")
	e := &e2e{t: t, ctx: ctx, dir: t.TempDir()}
	for _, img := range []string{imgPostgres, imgMongo, imgMeili, imgPython} {
		if _, err := e.run(nil, "docker", "image", "inspect", img); err != nil {
			t.Skipf("image %s is not on this machine; the test pulls nothing", img)
		}
	}
	// Images built beforehand (offline, for example) skip the builds.
	proxyImage := os.Getenv("REDACTPROXY_E2E_PROXY_IMAGE")
	if proxyImage == "" {
		proxyImage = "redactproxy-proxy:e2e"
		e.must("docker", "build", "-q", "-t", proxyImage, root)
	}
	agentBase := os.Getenv("REDACTPROXY_E2E_AGENT_BASE")
	if agentBase == "" {
		agentBase = "redactproxy-e2e-agent-base"
		e.must("docker", "build", "-q", "-t", agentBase, "-f", filepath.Join(root, "deploy", "e2e-agent.Dockerfile"), filepath.Join(root, "deploy"))
	}

	var (
		grafanaToken = "glsa_" + testkit.Entropy(32, 5101) + "_" + fmt.Sprintf("%08x", 0x5eed1234)
		grafanaKey   = testkit.Entropy(40, 5102) // no prefix: only its name says what it is
		meiliKey     = testkit.Entropy(32, 5103)
		dbPassword   = "Pg-" + testkit.Entropy(20, 5104)
		mongoPass    = "Mo-" + testkit.Entropy(20, 5105)
	)
	ws := filepath.Join(e.dir, "workspace")
	os.MkdirAll(ws, 0o755)
	env := strings.Join([]string{
		"GRAFANA_URL=http://grafana.test:3000",
		"GRAFANA_TOKEN=" + grafanaToken,
		"GRAFANA_API_KEY=" + grafanaKey,
		"MEILI_URL=http://meili.test:7700",
		"MEILI_MASTER_KEY=" + meiliKey,
		"DATABASE_URL=postgres://app:" + dbPassword + "@db.test:5432/app",
		"MONGO_URL=mongodb://root:" + mongoPass + "@mongo.test:27017/admin",
	}, "\n") + "\n"
	os.WriteFile(filepath.Join(ws, ".env"), []byte(env), 0o644)
	policy := filepath.Join(e.dir, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":["grafana.test:3000","meili.test:7700","db.test:5432","dbtrust.test:5432",
		"mongo.test:27017","mongoopen.test:27017"]}`), 0o644)

	stateDir := filepath.Join(e.dir, "state")
	resolv := filepath.Join(stateDir, resolvFile)
	alias := func(a string) map[string]any {
		return map[string]any{"default": map[string]any{"aliases": []string{a}}}
	}
	// Clients the agent image doesn't have run in the agent's network
	// namespace, with its resolv.conf: their packets take the agent's path.
	sidecar := func(image string) map[string]any {
		return map[string]any{"image": image, "network_mode": "service:agent", "cap_drop": []string{"ALL"},
			"volumes": []string{resolv + ":/etc/resolv.conf:ro"}, "profiles": []string{"clients"}, "entrypoint": []string{}}
	}
	extra, _ := json.Marshal(map[string]any{"services": map[string]any{
		"anthropic": map[string]any{"image": imgPython, "command": []string{"python3", "-u", "-c", fakeAnthropic}, "networks": alias("anthropic.test")},
		"grafana": map[string]any{"image": imgPython, "command": []string{"python3", "-u", "-c", fakeGrafana}, "networks": alias("grafana.test"),
			"environment": map[string]string{"GRAFANA_TOKEN": grafanaToken, "GRAFANA_API_KEY": grafanaKey, "DB_PASSWORD": dbPassword}},
		"meili": map[string]any{"image": imgMeili, "networks": alias("meili.test"),
			"environment": map[string]string{"MEILI_MASTER_KEY": meiliKey, "MEILI_NO_ANALYTICS": "true", "MEILI_ENV": "development"}},
		"db": map[string]any{"image": imgPostgres, "networks": alias("db.test"),
			"environment": map[string]string{"POSTGRES_USER": "app", "POSTGRES_PASSWORD": dbPassword, "POSTGRES_DB": "app"}},
		"dbtrust": map[string]any{"image": imgPostgres, "networks": alias("dbtrust.test"),
			"environment": map[string]string{"POSTGRES_USER": "app", "POSTGRES_HOST_AUTH_METHOD": "trust", "POSTGRES_DB": "app"}},
		"mongo": map[string]any{"image": imgMongo, "networks": alias("mongo.test"),
			"environment": map[string]string{"MONGO_INITDB_ROOT_USERNAME": "root", "MONGO_INITDB_ROOT_PASSWORD": mongoPass}},
		"mongoopen": map[string]any{"image": imgMongo, "networks": alias("mongoopen.test")},
		"psql":      sidecar(imgPostgres),
		"mongosh":   sidecar(imgMongo),
	}})
	extraFile := filepath.Join(e.dir, "services.json")
	os.WriteFile(extraFile, extra, 0o644)

	cfg := Config{Workspace: ws, PolicyFile: policy, StateDir: stateDir, ProxyImage: proxyImage, AgentBase: agentBase,
		Upstream: "http://anthropic.test:9999", Extra: []string{extraFile}}
	e.project = projectName(ws)
	e.files = []string{filepath.Join(stateDir, "compose.json"), extraFile}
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
		e.composeCtx(ctx, "--profile", "clients", "down", "-v", "--remove-orphans", "-t", "1")
		if id, err := os.ReadFile(filepath.Join(stateDir, "container-id")); err == nil {
			e.runCtx(ctx, nil, "docker", "image", "rm", "redactproxy-agent:"+strings.TrimSpace(string(id)))
		}
	})
	keys := &memKeychain{items: map[string]string{APIKeyAccount: "e2e-real-api-key"}}
	if _, err := Launch(ctx, cfg, Deps{Keychain: keys, Run: Exec, Log: os.Stderr}); err != nil {
		t.Fatalf("launch: %v", err)
	}
	secrets := []string{grafanaToken, grafanaKey, meiliKey, dbPassword, mongoPass}

	// What the agent holds: .env as a marker copy.
	view, err := e.agent("cat", "/workspace/.env")
	if err != nil {
		t.Fatalf("cat .env: %v\n%s", err, view)
	}
	t.Logf("the agent's .env:\n%s", view)
	testkit.AssertNoLeak(t, view, "the agent's .env", secrets...)
	agentEnv := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(view), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			agentEnv[k] = v
		}
	}
	// sh runs a command in the agent with its .env loaded, and retries
	// while the service is still starting.
	sh := func(cmd string, ok func(string) bool) (string, error) {
		var out string
		var err error
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
			out, err = e.agent("sh", "-c", "set -a; . /workspace/.env; set +a; "+cmd)
			if err == nil && ok(out) {
				break
			}
		}
		return out, err
	}

	t.Run("grafana", func(t *testing.T) {
		for name, envName := range map[string]string{"service account token": "GRAFANA_TOKEN", "key without a prefix": "GRAFANA_API_KEY"} {
			out, err := sh(`curl -sS -w '\n%{http_code}' -H "Authorization: Bearer $`+envName+`" "$GRAFANA_URL/api/search"`,
				func(o string) bool { return strings.HasSuffix(strings.TrimSpace(o), "200") })
			testkit.Check(t, testkit.Works, err == nil && strings.Contains(out, "Payments") && strings.HasSuffix(strings.TrimSpace(out), "200"),
				"%s: the API refused the agent's call: %v\n%s\nthe agent holds %s=%q", name, err, out, envName, agentEnv[envName])
			testkit.AssertNoLeak(t, out, "Grafana's answer", secrets...)
		}
		// A value the store knows comes back as its marker.
		out, err := sh(`curl -sS -H "Authorization: Bearer $GRAFANA_TOKEN" "$GRAFANA_URL/api/datasources"`,
			func(o string) bool { return strings.Contains(o, "payments-db") })
		if err != nil || !strings.Contains(out, "payments-db") {
			t.Fatalf("datasources: %v\n%s", err, out)
		}
		testkit.AssertNoLeak(t, out, "the data source list", secrets...)
		if !marker.Pattern.MatchString(out) {
			t.Errorf("the password in the data source list is no marker: %s", out)
		}
		if seen := e.logs("grafana"); !strings.Contains(seen, "AUTH Bearer "+grafanaToken) || !strings.Contains(seen, "AUTH Bearer "+grafanaKey) {
			t.Errorf("Grafana didn't get the real credentials")
		}
	})

	t.Run("meilisearch", func(t *testing.T) {
		auth := `-H "Authorization: Bearer $MEILI_MASTER_KEY" -H 'Content-Type: application/json'`
		out, err := sh(`curl -sS -w '\n%{http_code}' `+auth+` -X POST "$MEILI_URL/indexes/notes/documents" --data '[{"id":1,"text":"hello world"}]'`,
			func(o string) bool { return strings.HasSuffix(strings.TrimSpace(o), "202") })
		if err != nil || !strings.HasSuffix(strings.TrimSpace(out), "202") {
			t.Fatalf("adding a document: %v\n%s", err, out)
		}
		out, err = sh(`curl -sS `+auth+` -X POST "$MEILI_URL/indexes/notes/search" --data '{"q":"hello"}'`,
			func(o string) bool { return strings.Contains(o, "hello world") })
		if err != nil || !strings.Contains(out, "hello world") {
			t.Fatalf("search: %v\n%s", err, out)
		}
		// Meilisearch lists its keys; each is a secret on its way back.
		out, err = sh(`curl -sS `+auth+` "$MEILI_URL/keys"`, func(o string) bool { return strings.Contains(o, "results") })
		if err != nil {
			t.Fatalf("keys: %v\n%s", err, out)
		}
		testkit.AssertNoLeak(t, out, "Meilisearch's key list", secrets...)
		// The keys Meilisearch made itself: 64 hex digits under "key", a
		// name too common to mean a secret, in a shape hashes have too.
		testkit.Check(t, testkit.Leak, !hexKey.MatchString(out), "a generated key reaches the agent in clear: %.300s", out)
	})

	// psql and mongosh in the agent's network namespace.
	client := func(service string, args ...string) (string, error) {
		var out string
		var err error
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(3 * time.Second) {
			out, err = e.compose(append([]string{"--profile", "clients", "run", "--rm", "--no-deps", "-T", service}, args...)...)
			if err == nil || strings.Contains(out, "authentication failed") || strings.Contains(out, "Authentication failed") {
				break
			}
		}
		return out, err
	}

	t.Run("postgres without a password", func(t *testing.T) {
		out, err := client("psql", "psql", "postgres://app@dbtrust.test:5432/app", "-Atc", "select 'reached '||current_user")
		if err != nil || !strings.Contains(out, "reached app") {
			t.Fatalf("psql: %v\n%s", err, out)
		}
	})

	t.Run("postgres with the password from .env", func(t *testing.T) {
		out, err := client("psql", "psql", agentEnv["DATABASE_URL"], "-Atc", "select 'reached '||current_user")
		testkit.AssertNoLeak(t, out, "psql", secrets...)
		// The wire protocol is tunneled as it is: the proxy can't put the
		// password back, and SCRAM never sends it.
		testkit.Check(t, testkit.Wrong, err == nil && strings.Contains(out, "reached app"),
			"psql with the agent's DATABASE_URL: %v: %s", err, strings.TrimSpace(out))
	})

	t.Run("mongodb without a password", func(t *testing.T) {
		out, err := client("mongosh", "mongosh", "--quiet", "mongodb://mongoopen.test:27017/test", "--eval", "db.runCommand({ping:1}).ok")
		if err != nil || strings.TrimSpace(lastLine(out)) != "1" {
			t.Fatalf("mongosh: %v\n%s", err, out)
		}
	})

	t.Run("mongodb with the password from .env", func(t *testing.T) {
		out, err := client("mongosh", "mongosh", "--quiet", agentEnv["MONGO_URL"], "--eval", "db.runCommand({ping:1}).ok")
		testkit.AssertNoLeak(t, out, "mongosh", secrets...)
		testkit.Check(t, testkit.Wrong, err == nil && strings.TrimSpace(lastLine(out)) == "1",
			"mongosh with the agent's MONGO_URL: %v: %s", err, strings.TrimSpace(out))
	})

	t.Run("logs hold no values", func(t *testing.T) {
		testkit.AssertNoLeak(t, e.logs("proxy"), "proxy log", secrets...)
	})
}

var hexKey = regexp.MustCompile(`"key":"[0-9a-f]{64}"`)

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndexByte(s, '\n')+1:]
}
