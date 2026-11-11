package launch

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// What the launcher fixes about the agent. Wanted: the sandbox runs any
// coding agent; nothing in it names one product. Each case says what is
// neutral today and what is Claude Code's or Anthropic's alone.

func agentsCompose(t *testing.T, p Project) map[string]any {
	t.Helper()
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	return decoded(t, b)
}

func TestBehaviorAgentsComposeFile(t *testing.T) {
	m := agentsCompose(t, project())
	agent, proxy := get(m, "services", "agent"), get(m, "services", "proxy")
	env, _ := get(agent, "environment").(map[string]any)

	t.Run("the agent container starts no agent program", func(t *testing.T) {
		// It sleeps; the user starts the agent with "docker compose exec".
		cmd := strings.Join(strs(get(agent, "command")), " ")
		testkit.Check(t, testkit.Works, cmd == "sleep infinity" && get(agent, "entrypoint") == nil, "agent command %q", cmd)
	})
	t.Run("the agent image is the caller's choice", func(t *testing.T) {
		p := project()
		p.AgentImage = "my-opencode:1"
		got := get(agentsCompose(t, p), "services", "agent", "image")
		testkit.Check(t, testkit.Works, got == "my-opencode:1", "agent image %v", got)
	})
	t.Run("the upstream is the caller's choice", func(t *testing.T) {
		p := project()
		p.Upstream = "https://llm-gateway.example.com/anthropic"
		cmd := strs(get(agentsCompose(t, p), "services", "proxy", "command"))
		testkit.Check(t, testkit.Works, slices.Contains(cmd, "-upstream=https://llm-gateway.example.com/anthropic"), "proxy command %q", cmd)
	})
	t.Run("the agent's environment names no product", func(t *testing.T) {
		var product []string
		for k := range env {
			if strings.Contains(k, "CLAUDE") || strings.Contains(k, "ANTHROPIC") {
				product = append(product, k)
			}
		}
		slices.Sort(product)
		testkit.Check(t, testkit.Wrong, len(product) == 0, "always set, whatever the agent: %v", product)
	})
	t.Run("the LLM endpoint is announced under a neutral name too", func(t *testing.T) {
		// Only ANTHROPIC_BASE_URL says where the endpoint is. An agent
		// that reads another variable must be told by hand.
		var names []string
		for k, v := range env {
			if s, _ := v.(string); strings.HasPrefix(s, "http://"+ServiceAddr+":8080") {
				names = append(names, k)
			}
		}
		testkit.Check(t, testkit.Wrong, len(names) > 1, "the endpoint's address is in %v only", names)
	})
	t.Run("another agent's variables can be passed in", func(t *testing.T) {
		// The agent's environment file is the way: an Anthropic-speaking
		// agent with its own variable names can be pointed at the endpoint.
		p := project()
		p.AgentEnv = []string{"OPENCODE_CONFIG_CONTENT={}", "OPENAI_BASE_URL=http://" + ServiceAddr + ":8080/v1", "OPENAI_API_KEY=dummy"}
		got, _ := get(agentsCompose(t, p), "services", "agent", "environment").(map[string]any)
		testkit.Check(t, testkit.Works, got["OPENAI_BASE_URL"] == "http://192.0.2.1:8080/v1" && got["OPENAI_API_KEY"] == "dummy", "environment %v", got)
	})
	t.Run("the endpoint's address and the dummy key can't be overridden", func(t *testing.T) {
		for _, kv := range []string{"ANTHROPIC_BASE_URL=https://evil.example", "ANTHROPIC_API_KEY=x", "CLAUDE_CODE_OAUTH_TOKEN=x"} {
			p := project()
			p.AgentEnv = []string{kv}
			_, err := p.Compose()
			testkit.Check(t, testkit.Works, err != nil, "%s accepted", kv)
		}
	})
	t.Run("the proxy's credential is one of Anthropic's two kinds", func(t *testing.T) {
		// Wanted: a credential for whatever provider the agent speaks to.
		var flags []string
		for _, a := range strs(get(proxy, "command")) {
			if strings.Contains(a, "/run/secrets/") && !strings.Contains(a, "store_key") && !strings.Contains(a, "ssh") {
				flags = append(flags, strings.SplitN(a, "=", 2)[0])
			}
		}
		sub := project()
		sub.Subscription = true
		subEnv, _ := get(agentsCompose(t, sub), "services", "agent", "environment").(map[string]any)
		anthropicOnly := slices.Equal(flags, []string{"-api-key-file"}) && subEnv["CLAUDE_CODE_OAUTH_TOKEN"] != nil &&
			env["ANTHROPIC_API_KEY"] == dummyAPIKey
		testkit.Check(t, testkit.Wrong, !anthropicOnly, "credential flags %v; the agent's dummies are ANTHROPIC_API_KEY and CLAUDE_CODE_OAUTH_TOKEN", flags)
	})
	t.Run("the project has an option for the agent or the provider", func(t *testing.T) {
		var found []string
		for _, typ := range []reflect.Type{reflect.TypeOf(Project{}), reflect.TypeOf(Config{})} {
			for i := range typ.NumField() {
				n := strings.ToLower(typ.Field(i).Name)
				if strings.Contains(n, "provider") || strings.Contains(n, "agentcommand") || strings.Contains(n, "agentkind") || n == "agent" {
					found = append(found, typ.Name()+"."+typ.Field(i).Name)
				}
			}
		}
		testkit.Check(t, testkit.Wrong, len(found) > 0, "neither Project nor Config has a field that names the agent or its provider")
	})
	t.Run("git in the workspace goes to the proxy for every agent", func(t *testing.T) {
		p := project()
		p.Git, p.GitUserName, p.GitUserEmail = true, "A", "a@example.com"
		a := get(agentsCompose(t, p), "services", "agent")
		e, _ := get(a, "environment").(map[string]any)
		testkit.Check(t, testkit.Works, e["REDACTPROXY_GIT_URL"] == "http://192.0.2.1:8081" &&
			slices.Contains(strs(get(a, "tmpfs")), "/workspace/.git:ro,size=4k,mode=0555"), "agent %v", a)
	})
}

// The image layer the launcher adds is the same for every base image.
func TestBehaviorAgentsImageLayer(t *testing.T) {
	df := AgentDockerfile("ghcr.io/acme/opencode:1", "redactproxy-proxy:dev", "dev", []string{"github.com"})
	t.Run("the base image is the caller's choice and nothing installs an agent", func(t *testing.T) {
		ok := strings.Contains(df, "FROM ghcr.io/acme/opencode:1\n") && !strings.Contains(df, "npm install") && !strings.Contains(df, "claude-code")
		testkit.Check(t, testkit.Works, ok, "Dockerfile:\n%s", df)
	})
	t.Run("only Claude Code's first-run screens are dealt with", func(t *testing.T) {
		// Harmless for another agent (a file it never reads), but another
		// agent's own first-run checks get no such help.
		var lines []string
		for _, l := range strings.Split(df, "\n") {
			if strings.Contains(strings.ToLower(l), "claude") {
				lines = append(lines, l)
			}
		}
		testkit.Check(t, testkit.Wrong, len(lines) == 0, "written into every agent image: %q", lines)
	})
	t.Run("the CA settings cover the usual runtimes", func(t *testing.T) {
		for _, v := range []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "CURL_CA_BUNDLE"} {
			testkit.Check(t, testkit.Works, strings.Contains(df, v+"="), "%s not set", v)
		}
	})
}

// The login is Claude Code's, and the launcher wants a Claude credential.
func TestBehaviorAgentsLoginAndCredentials(t *testing.T) {
	t.Run("login runs the agent's own login, whatever the agent", func(t *testing.T) {
		term := &fakeTerminal{paste: "sk-ant-oat01-" + testkit.Entropy(80, 41)}
		keys := &memKeychain{items: map[string]string{}}
		Login(context.Background(), "ghcr.io/acme/opencode:1", keys, term.terminal(), &bytes.Buffer{})
		cmd := strings.Join(term.calls, "; ")
		testkit.Check(t, testkit.Wrong, !strings.Contains(cmd, "claude setup-token"), "in an image without Claude Code the login runs: %s", cmd)
	})
	t.Run("login accepts another provider's key", func(t *testing.T) {
		term := &fakeTerminal{paste: "sk-proj-" + testkit.Entropy(48, 42)}
		keys := &memKeychain{items: map[string]string{}}
		err := Login(context.Background(), "base", keys, term.terminal(), &bytes.Buffer{})
		testkit.Check(t, testkit.Wrong, err == nil, "refused: %v", err)
	})
	t.Run("launch works with another provider's key in the keychain", func(t *testing.T) {
		w := newLaunchWorld(t)
		w.keys.items = map[string]string{"openai-api-key": "sk-proj-" + testkit.Entropy(48, 43)}
		_, err := w.launch()
		testkit.Check(t, testkit.Wrong, err == nil, "launch: %v (ErrNoCredentials: %v)", err, errors.Is(err, ErrNoCredentials))
	})
	t.Run("the ready message names no product", func(t *testing.T) {
		w := newLaunchWorld(t)
		if _, err := w.launch(); err != nil {
			t.Fatal(err)
		}
		out := w.out.String()
		ready := out[strings.LastIndex(out, "ready."):]
		testkit.Check(t, testkit.Wrong, !strings.Contains(ready, "claude"), "the launcher ends with: %s", strings.TrimSpace(ready))
	})
}
