package main

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The proxy serves the ACP face when it is told where the agent's bridge
// is, with a password of the editor's own.
func TestParseACP(t *testing.T) {
	dir := t.TempDir()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	key := write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n")
	args := []string{"-store-key-file", key, "-host-workspace", "/home/u/proj", "-acp-bridge", "sandbox:4096",
		"-acp-password-file", write(t, dir, "acp", "editor-pw\n"), "-sandbox-password-file", write(t, dir, "sandbox", "sandbox-pw\n")}
	cfg, _, err := parse(quiet, args)
	if err != nil {
		t.Fatal(err)
	}
	if a := cfg.ACP; a == nil || a.Bridge != "sandbox:4096" || a.Password != "editor-pw" || a.BridgePassword != "sandbox-pw" || a.HostWorkspace != "/home/u/proj" || cfg.UI != nil {
		t.Fatalf("the ACP face's configuration: %+v, UI %v", cfg.ACP, cfg.UI)
	}
	for _, without := range []string{"-acp-password-file", "-sandbox-password-file"} {
		i := 0
		for args[i] != without {
			i++
		}
		if _, _, err := parse(quiet, append(append([]string{}, args[:i]...), args[i+2:]...)); err == nil {
			t.Errorf("the ACP face is served without %s", without)
		}
	}
	if cfg, _, err := parse(quiet, []string{"-store-key-file", key}); err != nil || cfg.ACP != nil {
		t.Errorf("without -acp-bridge: %+v, %v", cfg.ACP, err)
	}
}

// What an editor shows its user when the agent can't be reached: why, and
// the command that helps. The command starts no sandbox itself.
func TestACPSaysWhy(t *testing.T) {
	ws := t.TempDir()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopped := free.Addr().(*net.TCPAddr).Port
	free.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "redaction proxy: the password is not this sandbox's", http.StatusUnauthorized)
	}))
	defer other.Close()
	for name, c := range map[string]struct {
		link string
		want []string
	}{
		"never started for an editor": {"", []string{"no sandbox of " + ws, "redactproxy launch -agent claude"}},
		"not running":                 {fmt.Sprintf(`{"port":%d,"password":"p","workspace":%q}`, stopped, ws), []string{"is not running", "redactproxy launch -agent claude"}},
		"another sandbox on the port": {fmt.Sprintf(`{"port":%d,"password":"p","workspace":%q}`, other.Listener.Addr().(*net.TCPAddr).Port, ws),
			[]string{"did not let this editor in", "the password is not this sandbox's", "redactproxy launch -agent claude"}},
	} {
		state := t.TempDir()
		if c.link != "" {
			write(t, state, "acp.json", c.link)
		}
		err := acpCmd([]string{"-workspace", ws, "-state-dir", state})
		for _, want := range c.want {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q in it", name, err, want)
			}
		}
	}
}
