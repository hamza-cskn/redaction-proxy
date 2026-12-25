package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What a project calls itself is no secret under a key's name: hidden and known, it was a
// marker in all of the project (mirego/elixir-boilerplate, .env.dev). Under a password's
// name it is one, hidden where it stands and nowhere else.
func TestProjectsOwnName(t *testing.T) {
	names := []string{"elixir-boilerplate", "elixir_boilerplate"}
	redact := func(cfg Config, setting, later string) (string, string) {
		eng, _ := newEngine(t, cfg)
		first, err := eng.Redact(setting+"\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: ".env.dev"})
		if err != nil {
			t.Fatal(err)
		}
		second, err := eng.Redact(later, ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(first.Text, "\n"), second.Text
	}
	const code = "config :elixir_boilerplate, ElixirBoilerplate.Repo, name: \"elixir-boilerplate_session\"\n"
	for _, c := range []struct {
		setting         string
		hidden, matched bool
	}{
		{"SESSION_KEY=elixir_boilerplate", false, false},
		{"SESSION_KEY=_elixir_boilerplate_session", false, false},
		{"JWT_SECRET=ElixirBoilerplate", false, false},
		{"DB_PASSWORD=elixir_boilerplate", true, false},
		{"DB_PASSWORD=ElixirBoilerplate", true, false},
	} {
		setting, later := redact(Config{ProjectNames: names}, c.setting, code)
		if (setting != c.setting) != c.hidden || (later != code) != c.matched {
			t.Errorf("%s became %s, and the code %q", c.setting, setting, later)
		}
	}
	// Not the project's: a name with more to it, another one's, and any in the paranoid mode.
	random := testkit.Entropy(12, 9941)
	for _, c := range []struct {
		cfg     Config
		setting string
	}{
		{Config{ProjectNames: names}, "SESSION_KEY=elixir_boilerplate_" + random},
		{Config{ProjectNames: names}, "SESSION_KEY=elixir_boilerplate_4817"},
		{Config{ProjectNames: names}, "SESSION_KEY=granite_wombats"},
		{Config{ProjectNames: names}, "DB_PASSWORD=elixir_boilerplate_" + random},
		{Config{}, "SESSION_KEY=elixir_boilerplate"},
		{Config{ProjectNames: names, Paranoid: true}, "SESSION_KEY=elixir_boilerplate"},
		{Config{ProjectNames: []string{random}}, "SESSION_KEY=" + random},
		{Config{ProjectNames: []string{"secrets"}}, "SESSION_KEY=my_secrets"},
	} {
		value := c.setting[strings.IndexByte(c.setting, '=')+1:]
		if setting, later := redact(c.cfg, c.setting, "again: "+value+"\n"); strings.Contains(setting, value) || strings.Contains(later, value) {
			t.Errorf("with %q, %s became %s, and later %q", c.cfg.ProjectNames, c.setting, setting, later)
		}
	}
}
