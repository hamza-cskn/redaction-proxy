package launch

// The Docker end-to-end test: the real images (make images), the generated
// compose file, the firewall and the routes in real network namespaces, and
// OpenCode's server in the sandbox. It only runs when asked (make e2e).

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

type e2e struct {
	t       *testing.T
	ws      string
	running *Running
}

func (e *e2e) compose(args ...string) (string, error) {
	full := append([]string{"compose", "-p", e.running.Project, "-f", e.running.ComposeFile}, args...)
	out, err := exec.Command("docker", full...).CombinedOutput()
	return string(out), err
}

// sandbox runs a shell command in the sandbox.
func (e *e2e) sandbox(cmd string) (string, error) {
	return e.compose("exec", "-T", "sandbox", "sh", "-c", cmd)
}

func (e *e2e) must(out string, err error) string {
	e.t.Helper()
	if err != nil {
		e.t.Fatalf("%v: %s", err, out)
	}
	return out
}

// eventually polls f until it holds or 15 seconds pass.
func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

// events returns the console's kept events.
func (e *e2e) events() []map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__redactproxy/events", e.running.HostPort), nil)
	req.Header.Set("Authorization", "Bearer "+e.running.ConsoleToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var out []map[string]any
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			var m map[string]any
			json.Unmarshal([]byte(d), &m)
			out = append(out, m)
		}
	}
	return out
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=e2e", "-c", "user.email=e2e@example.com"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func TestEndToEnd(t *testing.T) {
	if os.Getenv("REDACTPROXY_E2E") == "" {
		t.Skip("set REDACTPROXY_E2E=1 (make e2e)")
	}
	root := t.TempDir()
	ws, state := filepath.Join(root, "ws"), filepath.Join(root, "state")
	os.MkdirAll(ws, 0o755)
	token, password := testkit.GitHub(901), testkit.Entropy(28, 902)
	files := map[string]string{
		"README.md":   "# demo\n",
		"config.yaml": "service: api\ntoken: " + token + "\nport: 8080\n",
		".gitignore":  ".env\n",
		".env":        "DB_PASSWORD=" + password + "\n",
	}
	for f, c := range files {
		os.WriteFile(filepath.Join(ws, f), []byte(c), 0o644)
	}
	git(t, ws, "init", "-q")
	git(t, ws, "add", "README.md", "config.yaml", ".gitignore")
	git(t, ws, "commit", "-qm", "init")
	policy := filepath.Join(root, "policy.json")
	os.WriteFile(policy, []byte(`{"allow":[]}`), 0o644)
	key := randomHex(32)
	cfg := Config{Workspace: ws, PolicyFile: policy, StateDir: state, ProxyImage: "redactproxy-proxy:latest",
		SandboxBase: "redactproxy-opencode-base:2.2.7", HostPort: freePort(t)}
	deps := Deps{Run: Exec, Log: testWriter{t}, Getenv: func(k string) string {
		if k == StoreKeyEnv {
			return key
		}
		return ""
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	r, err := Launch(ctx, cfg, deps)
	t.Cleanup(func() {
		if os.Getenv("REDACTPROXY_E2E_KEEP") == "" {
			Reset(context.Background(), ws, state, deps)
			exec.Command("docker", "image", "rm", "-f", "redactproxy-sandbox:"+strings.TrimSpace(readFile(filepath.Join(state, "container-id")))).Run()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &e2e{t: t, ws: ws, running: r}
	tokenMarker := ""

	t.Run("projection holds markers only", func(t *testing.T) {
		out := e.must(e.sandbox("cat /workspace/config.yaml /workspace/.env; git -C /workspace log --format=%an%n%ae%n%s"))
		testkit.AssertNoLeak(t, out, "the sandbox's view", token, password)
		ms := marker.FindAll(out)
		if len(ms) < 2 {
			t.Fatalf("no markers in the projection: %q", out)
		}
		for _, m := range ms {
			if m.Type == marker.Token {
				tokenMarker = marker.Format(m.Type, m.ID)
			}
		}
		if tokenMarker == "" {
			t.Fatalf("no token marker: %q", out)
		}
		// The sandbox's own repository: a snapshot of the projection.
		if out := e.must(e.sandbox("git -C /workspace rev-list --count HEAD")); strings.TrimSpace(out) != "1" {
			t.Fatalf("sandbox repository: %q", out)
		}
	})

	t.Run("no host path in the sandbox", func(t *testing.T) {
		id := strings.TrimSpace(e.must(e.compose("ps", "-q", "sandbox")))
		out, err := exec.Command("docker", "inspect", "--format", "{{json .Mounts}}", id).CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		var mounts []struct{ Type, Source, Destination string }
		json.Unmarshal(out, &mounts)
		for _, m := range mounts {
			if m.Type == "bind" && m.Destination != "/etc/resolv.conf" {
				t.Errorf("bind mount in the sandbox: %+v", m)
			}
			if strings.HasPrefix(m.Source, ws) {
				t.Errorf("the workspace is mounted in the sandbox: %+v", m)
			}
		}
	})

	t.Run("an edit goes back, the redacted lines intact", func(t *testing.T) {
		e.must(e.sandbox("printf 'replicas: 3\\n' >> /workspace/config.yaml"))
		eventually(t, "config.yaml written back", func() bool { return strings.Contains(readFile(filepath.Join(ws, "config.yaml")), "replicas: 3") })
		if got, want := readFile(filepath.Join(ws, "config.yaml")), files["config.yaml"]+"replicas: 3\n"; got != want {
			t.Fatalf("config.yaml on disk:\n%q\nwant\n%q", got, want)
		}
	})

	// §9 test 4.
	t.Run("a credential's marker in another tracked file stays a marker", func(t *testing.T) {
		e.must(e.sandbox("printf 'token: " + tokenMarker + "\\n' >> /workspace/README.md"))
		eventually(t, "README.md written back", func() bool { return strings.Contains(readFile(filepath.Join(ws, "README.md")), "token:") })
		got := readFile(filepath.Join(ws, "README.md"))
		if strings.Contains(got, token) || !strings.Contains(got, tokenMarker) {
			t.Fatalf("README.md on disk: %q", got)
		}
	})

	// Invariant 3, file path of §9 test 2.
	t.Run("a value in clear is not written, and alarms", func(t *testing.T) {
		e.must(e.sandbox("printf 'guess " + token + "\\n' > /workspace/guess.txt"))
		eventually(t, "an alarm", func() bool {
			for _, ev := range e.events() {
				if ev["severity"] == "alarm" && ev["face"] == "files" {
					return true
				}
			}
			return false
		})
		if b, err := os.ReadFile(filepath.Join(ws, "guess.txt")); err == nil {
			t.Fatalf("guess.txt reached the disk: %q", b)
		}
	})

	t.Run("opencode serves in the sandbox", func(t *testing.T) {
		out := e.must(e.sandbox(`curl -s -o /dev/null -w '%{http_code}' -u "opencode:$OPENCODE_PASSWORD" http://127.0.0.1:4096/api/info`))
		if out != "200" {
			t.Fatalf("api/info: %q", out)
		}
	})

	t.Run("the host port needs the console token", func(t *testing.T) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/__redactproxy/status", r.HostPort))
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%v %v", resp, err)
		}
	})

	// §9 test 7: with the proxy stopped, the sandbox reaches nothing.
	t.Run("proxy stopped", func(t *testing.T) {
		e.must(e.sandbox("rm -f /workspace/guess.txt")) // the sandbox's own guess, written above
		e.must(e.compose("stop", "proxy"))
		for _, cmd := range []string{
			"curl -s -m 5 https://[REDACTED_IP_41553bdfb6b04b5cb82d2e56b2733a29]/",
			"curl -s -m 5 http://169.254.169.254/",
			"getent hosts example.com",
		} {
			if out, err := e.sandbox(cmd); err == nil {
				t.Errorf("%s succeeded: %q", cmd, out)
			}
		}
		out := e.must(e.sandbox("grep -rI -l -e '" + token + "' -e '" + password + "' / 2>/dev/null; true"))
		testkit.AssertNoLeak(t, out, "files holding a planted secret", token, password)
		if strings.TrimSpace(out) != "" {
			t.Errorf("files hold a planted secret: %s", out)
		}
	})
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}
