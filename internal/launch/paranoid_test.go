package launch

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/store"
)

// -paranoid sets the mode of the policy that holds without it, the default one or the
// user's file, and nothing else. The launcher's search and scrub follow it, the proxy
// gets it in the policy it is started with, the console says it, and the next launch
// doesn't know of it.
func TestLaunchParanoid(t *testing.T) {
	const own = `{"allow":["example.com:8443"],"downloads":["files.example.org"],"registries":["registry.npmjs.org"],"databases":["localhost:5432"],"public_github":true}`
	for _, c := range []struct {
		name, file string // the policy file; "": none
		flag, on   bool
	}{
		{"no flag", "", false, false},
		{"the flag", "", true, true},
		{"a policy file", own, false, false},
		{"a policy file and the flag", own, true, true},
		{"a file that says default, and the flag", strings.Replace(own, "{", `{"mode":"default",`, 1), true, true},
		{"a file that says paranoid", strings.Replace(own, "{", `{"mode":"paranoid",`, 1), false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ws, state, file := filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "policy.json")
			write(t, ws+"/.env", "DB_PASSWORD_FORMAT=Tiger2024\n") // a secret in paranoid mode only
			cfg := Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", Paranoid: c.flag, Given: map[string]bool{"paranoid": c.flag}}
			from := DefaultPolicy
			if c.file != "" {
				write(t, file, c.file)
				from, cfg.PolicyFile, cfg.Given["policy-file"] = c.file, file, true
			}
			start := func(cfg Config) (string, gateway.PolicyConfig) {
				t.Helper()
				var said strings.Builder
				d := Deps{Run: (&fakeDocker{}).run, Log: &said, Getenv: func(n string) string { return map[string]string{StoreKeyEnv: strings.Repeat("ab", 32)}[n] }}
				if _, err := Launch(context.Background(), cfg, d); err != nil {
					t.Fatal(err)
				}
				used := filepath.Join(state, "policy.json")
				if compose, _ := os.ReadFile(filepath.Join(state, composeFile)); !strings.Contains(string(compose), used) {
					used = file
				}
				pc, err := gateway.ReadPolicyConfig(used)
				if err != nil {
					t.Fatal(err)
				}
				return said.String(), pc
			}
			says := func(said string) bool { return strings.Contains(said, "Paranoid mode is on") }
			said, got := start(cfg)
			if says(said) != c.on || (got.Mode == gateway.ModeParanoid) != c.on {
				t.Errorf("mode %q, and the console says:\n%s", got.Mode, said)
			}
			write(t, file+".want", from)
			want, err := gateway.ReadPolicyConfig(file + ".want")
			if err != nil {
				t.Fatal(err)
			}
			if got.Mode, want.Mode = "", ""; !reflect.DeepEqual(got, want) {
				t.Errorf("the policy is\n%+v\nwant\n%+v", got, want)
			}
			st, err := store.Open(filepath.Join(state, "store.bin"), slices.Repeat([]byte{0xab}, 32), "c")
			if err != nil {
				t.Fatal(err)
			}
			if _, known := st.Find("Tiger2024"); known != c.on {
				t.Errorf("the search at the start found it: %v", known)
			}
			if b, _ := os.ReadFile(file); c.file != "" && string(b) != c.file {
				t.Errorf("the user's policy file was written to: %s", b)
			}
			// The next launch, which says nothing.
			said, got = start(Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"})
			if on := c.on && !c.flag; says(said) != on || (got.Mode == gateway.ModeParanoid) != on {
				t.Errorf("the next launch: mode %q, and the console says:\n%s", got.Mode, said)
			}
		})
	}
}
