package launch

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/netproxy"
	"redactproxy/internal/testkit"
)

// proxiedStart is a project with secrets, and what starts proxied mode for it
// before a model that repeats what it is sent.
type proxiedStart struct {
	cfg  Config
	d    Deps
	deps ProxiedDeps
	log  bytes.Buffer
	env  map[string]string
	got  string // what the model was sent last
	pass string
}

func newProxiedStart(t *testing.T) *proxiedStart {
	t.Helper()
	p := &proxiedStart{pass: "Tr0ub4dor-" + testkit.Entropy(12, 3)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.got = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	}))
	t.Cleanup(up.Close)
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := filepath.Join(home, "shop")
	for name, text := range map[string]string{
		".env":     "PORT=8080\nDB_PASSWORD=" + p.pass + "\n",
		"notes.md": "The database is db.shop-internal.corp.\n",
		"app.py":   "import os\nprint(os.environ['DB_PASSWORD'])\n",
	} {
		file := filepath.Join(ws, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p.env = map[string]string{StoreKeyEnv: strings.Repeat("ab", 32), "OPENAI_API_KEY": "sk-proj-" + testkit.Entropy(48, 12)}
	p.cfg = Config{Workspace: ws, Proxied: true, VendorUpstreams: map[string]string{"openai": up.URL}, Given: map[string]bool{"proxied": true}}
	p.d = Deps{Log: &p.log, Home: home, Getenv: func(k string) string { return p.env[k] },
		Run: func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
			t.Errorf("ran %s %q", name, args)
			return nil, nil
		}}
	p.deps = ProxiedDeps{Client: func(*netproxy.Proxy, string) (*http.Client, error) { return http.DefaultClient, nil },
		Git: func(string) func(context.Context, ...string) ([]byte, error) { return nil }}
	return p
}

func (p *proxiedStart) start(t *testing.T) *ProxiedRun {
	t.Helper()
	r, err := Proxied(context.Background(), p.cfg, p.d, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, err := os.ReadFile(p)
			out[p] = string(b)
			return err
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Without Docker: what the project's files teach is hidden from the first request
// on, the values come back, the project is as it was, and nothing remembers the mode.
func TestProxiedMode(t *testing.T) {
	p := newProxiedStart(t)
	before := files(t, p.cfg.Workspace)
	r := p.start(t)
	if !strings.HasPrefix(r.URL, "http://127.0.0.1:") {
		t.Errorf("listens at %s", r.URL)
	}
	ask := func(url, text string) (int, string) {
		b, _ := json.Marshal(map[string]string{"input": text})
		resp, err := http.Post(url+"openai/v1/responses", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ = io.ReadAll(resp.Body)
		var got map[string]string
		json.Unmarshal(b, &got)
		return resp.StatusCode, got["input"]
	}
	// Nothing but the files says that this is a password.
	token := strings.Split(r.URL, "/")[3]
	text := "why " + p.pass + ", " + p.env["OPENAI_API_KEY"] + ", " + p.env[StoreKeyEnv] + ", " + token + "?"
	code, got := ask(r.URL, text)
	if code != 200 || got != text {
		t.Errorf("the agent got %d %q", code, got)
	}
	for _, s := range []string{p.pass, p.env["OPENAI_API_KEY"], p.env[StoreKeyEnv], token} {
		if strings.Contains(p.got, s) {
			t.Errorf("the model got %q", p.got)
		}
	}
	if code, _ := ask(strings.Replace(r.URL, token, strings.Repeat("0", 64), 1), "x"); code != http.StatusForbidden {
		t.Errorf("another token: %d", code)
	}
	// The console tells of what the agent sent and names it.
	later := "ghp_" + testkit.Entropy(36, 8)
	ask(r.URL, "GH_TOKEN="+later)
	if said := r.Command("list"); !strings.Contains(said, "hidden from the model in what the agent sent") || strings.Contains(said, later) {
		t.Errorf("list: %s", said)
	}
	marked := p.got[strings.Index(p.got, "__redacted_"):strings.LastIndex(p.got, "__")] + "__"
	if said := r.Command("show " + marked); !strings.Contains(said, later) || !strings.Contains(said, "sent to its model") {
		t.Errorf("show: %s", said)
	}
	if said := r.Command("allow example.com"); !strings.Contains(said, ProxiedCommands) {
		t.Errorf("allow: %s", said)
	}
	if said := r.Command("fp " + marked); !strings.Contains(said, "no longer") {
		t.Errorf("fp: %s", said)
	}
	if ask(r.URL, "GH_TOKEN="+later); !strings.Contains(p.got, later) {
		t.Errorf("after fp the model got %s", p.got)
	}
	// A second one would write the same store.
	if _, err := Proxied(context.Background(), p.cfg, p.d, p.deps); err == nil || !strings.Contains(err.Error(), "runs already") {
		t.Errorf("a second start: %v", err)
	}
	if err := r.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := http.Get(r.URL); err == nil {
		t.Error("it answers still")
	}
	if after := files(t, p.cfg.Workspace); len(after) != len(before) {
		t.Errorf("the project has %d files, not %d", len(after), len(before))
	} else {
		for name := range before {
			if after[name] != before[name] {
				t.Errorf("%s changed", name)
			}
		}
	}
	state, err := StateDir(p.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range files(t, state) {
		if filepath.Base(name) == savedFile || strings.Contains(text, p.pass) || strings.Contains(name, "learning") {
			t.Errorf("left behind: %s", name)
		}
	}
	// The address holds, and so do the markers, with what the user said.
	r2 := p.start(t)
	defer r2.Stop()
	if token2 := strings.Split(r2.URL, "/")[3]; token2 != token {
		t.Error("another token at the next start")
	}
	if ask(r2.URL, "GH_TOKEN="+later); !strings.Contains(p.got, later) {
		t.Errorf("after a new start the model got %s", p.got)
	}
}

// What the earlier launches of the sandbox know of the project's secrets counts
// here too, and what isn't for this mode is said, not ignored.
func TestProxiedModeSettings(t *testing.T) {
	p := newProxiedStart(t)
	state, err := StateDir(p.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	declared, policy := filepath.Join(p.d.Home, "declared.json"), filepath.Join(p.d.Home, "policy.json")
	os.MkdirAll(state, 0o700)
	os.WriteFile(declared, []byte(`["Zebra crossing nine"]`), 0o600)
	os.WriteFile(policy, []byte(`{"mode":"paranoid"}`), 0o600)
	saved := Saved{DeclaredFile: declared, PolicyFile: policy}
	if err := saved.save(state); err != nil {
		t.Fatal(err)
	}
	before := files(t, state)[filepath.Join(state, savedFile)]
	r := p.start(t)
	http.Post(r.URL+"openai/v1/responses", "application/json", strings.NewReader(`{"input":"the Zebra crossing nine"}`))
	r.Stop()
	if p.got == "" || strings.Contains(p.got, "Zebra") {
		t.Errorf("the model got %q", p.got)
	}
	if !strings.Contains(p.log.String(), "paranoid mode, which is the sandbox's") {
		t.Errorf("said %s", p.log.String())
	}
	if files(t, state)[filepath.Join(state, savedFile)] != before {
		t.Error("the saved settings changed")
	}
}

func TestProxiedModeRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		change func(p *proxiedStart)
		says   string
	}{
		"paranoid":      {func(p *proxiedStart) { p.cfg.Paranoid, p.cfg.Given["paranoid"] = true, true }, "-proxied and -paranoid don't go together"},
		"a policy":      {func(p *proxiedStart) { p.cfg.PolicyFile, p.cfg.Given["policy-file"] = "/x", true }, "-policy-file is for the sandbox"},
		"a mount":       {func(p *proxiedStart) { p.cfg.Given["mount"] = true }, "-mount is for the sandbox"},
		"the home":      {func(p *proxiedStart) { p.cfg.Workspace = p.d.Home }, "is your home folder"},
		"no store key":  {func(p *proxiedStart) { delete(p.env, StoreKeyEnv) }, StoreKeyEnv + " is not set"},
		"no folder":     {func(p *proxiedStart) { p.cfg.Workspace += "/none" }, "is not a directory"},
		"a taken port":  {func(p *proxiedStart) { p.cfg.HostPort, p.cfg.Given["port"] = takenPort(t), true }, "is in use"},
		"no such list":  {func(p *proxiedStart) { p.cfg.DeclaredFile, p.cfg.Given["declared-file"] = "/none", true }, "is not a regular file"},
		"another's key": {func(p *proxiedStart) { p.start(t).Stop(); p.env[StoreKeyEnv] = strings.Repeat("cd", 32) }, "another key"},
	} {
		p := newProxiedStart(t)
		c.change(p)
		if r, err := Proxied(context.Background(), p.cfg, p.d, p.deps); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
			if r != nil {
				r.Stop()
			}
		}
	}
	// Without -port the next free one is taken, for this once.
	p := newProxiedStart(t)
	p.cfg.HostPort = takenPort(t)
	r := p.start(t)
	defer r.Stop()
	if !strings.Contains(p.log.String(), "is in use: it is ") {
		t.Errorf("said %s", p.log.String())
	}
}

func takenPort(t *testing.T) int {
	s := httptest.NewServer(nil)
	t.Cleanup(s.Close)
	return s.Listener.Addr().(*net.TCPAddr).Port
}
