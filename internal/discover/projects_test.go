package discover

import (
	"os"
	"path/filepath"
	"testing"

	"redactproxy/internal/testkit"
)

// Names of env files in real projects. The values of a real one are secrets
// everywhere in the workspace; the ones of a sample are words that a program
// or a text may hold too. What the projects' files show is in
// internal/launch/projects_test.go.
func TestEnvFilesOfProjects(t *testing.T) {
	password := testkit.Entropy(20, 730)
	for _, c := range []struct {
		name string
		real bool
		gap  testkit.Gap
	}{
		{name: ".env", real: true},
		{name: ".env.local", real: true}, // clerk/clerk-nextjs-app-quickstart
		{name: ".env.dev", real: true},   // insistence/RuoYi-Vue3-FastAPI, plausible/analytics
		{name: "app.env", real: true},    // techschool/simplebank
		{name: ".env.example"},
		{name: ".env.local.example"},
		{name: ".env_rename_me"},                                // Massad/gin-boilerplate: a sample to copy
		{name: ".env.default", gap: testkit.FalsePositive},      // ether/etherpad-lite, mindwendel/mindwendel
		{name: ".env.dev.default", gap: testkit.FalsePositive},  // ether/etherpad-lite
		{name: ".env.prod.default", gap: testkit.FalsePositive}, // mindwendel/mindwendel
		{name: ".env.dist", gap: testkit.FalsePositive},
		{name: ".env.tmpl", gap: testkit.FalsePositive},
		{name: "example.env", gap: testkit.FalsePositive},
		{name: ".envrc", real: true, gap: testkit.Leak}, // direnv's: "export NAME=value"
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, c.name), []byte("export DB_PASSWORD="+password+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			fs, err := Dir(root)
			if err != nil {
				t.Fatal(err)
			}
			testkit.Check(t, c.gap, (len(fs) == 1) == c.real, "%d values found", len(fs))
		})
	}
}
