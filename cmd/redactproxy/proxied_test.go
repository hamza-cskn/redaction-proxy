package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/launch"
)

// redactproxy -proxied starts without Docker, says each time what it doesn't
// protect, and where the agent finds its model; the next start without the flag is
// the sandbox's.
func TestProxied(t *testing.T) {
	fakeTools(t, "echo docker was asked >&2; exit 1", "")
	t.Setenv(launch.StoreKeyEnv, strings.Repeat("ab", 32))
	ws := filepath.Join(os.Getenv("HOME"), "shop")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(ws, ".env"), []byte("DB_PASSWORD=Tr0ub4dor-and-3\n"), 0o600)
	// A file of the project's asks for it in vain.
	os.WriteFile(filepath.Join(ws, "policy.json"), []byte(`{"mode":"proxied"}`), 0o600)
	t.Chdir(ws)
	address := regexp.MustCompile(`(?m)^  ANTHROPIC_BASE_URL=(http://127\.0\.0\.1:\d+/[0-9a-f]{64}/v/anthropic) claude$`)
	first := ""
	for _, args := range [][]string{{"-proxied"}, {"--proxied"}, {"launch", "-proxied"}} {
		types(t, "help\nstop\n")
		code, said := atTerminal(t, true, "linux", args...)
		at := address.FindStringSubmatch(said)
		if code != 0 || at == nil || !strings.Contains(said, launch.ProxiedNotice+"\n") || !strings.Contains(said, launch.ProxiedCommands) || !strings.Contains(said, "/v/openai/v1\n") ||
			strings.Contains(said, "claude-agent") || strings.Contains(said, "Tr0ub4dor") || strings.Contains(said, "docker") || !strings.HasSuffix(said, "doesn't reach its model any more.\n") {
			t.Fatalf("%q: exit %d\n%s", args, code, said)
		}
		if at := strings.Split(at[1], "/")[3]; first == "" {
			first = at
		} else if at != first {
			t.Error("another address at the next start")
		}
	}
	for _, c := range []struct {
		args []string
		says string
	}{
		{nil, "Docker"}, // not remembered: the sandbox's start, which misses it
		{[]string{"-proxied", "-paranoid"}, "-proxied and -paranoid don't go together"},
		{[]string{"-paranoid", "-proxied"}, "-proxied and -paranoid don't go together"},
		{[]string{"-proxied", "-policy-file", "policy.json"}, "-policy-file is for the sandbox"},
	} {
		types(t, "")
		if code, said := atTerminal(t, true, "linux", c.args...); code == 0 || !strings.Contains(said, c.says) || strings.Contains(said, "Proxied mode: ") {
			t.Errorf("%q: exit %d\n%s", c.args, code, said)
		}
	}
	if _, err := readPolicy(filepath.Join(ws, "policy.json")); err == nil || !strings.Contains(err.Error(), "only the command line can ask for it") {
		t.Errorf("a policy with that mode: %v", err)
	}
	// Behind a proxy of the network's, the agent must not ask that one.
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	t.Setenv("NO_PROXY", "corp.example")
	types(t, "stop\n")
	if code, said := atTerminal(t, true, "linux", "-proxied"); code != 0 || !strings.Contains(said, "  NO_PROXY=corp.example,127.0.0.1 ANTHROPIC_BASE_URL=http://") {
		t.Errorf("exit %d\n%s", code, said)
	}
}
