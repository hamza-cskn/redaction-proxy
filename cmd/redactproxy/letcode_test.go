package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/launch"
	"redactproxy/internal/testkit"
)

// My "y" at the start lets an ignored settings file in that is code, as netbox's
// configuration.py is. I said yes to the file, not to its secrets: the sandbox has none of
// them, in either mode, and in default mode every other line is mine, so the code runs. An
// edit of the agent's comes back to my file, beside my secrets.
func TestBehaviorIgnoredSettingsThatAreCode(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, mode := range []string{"default", "paranoid"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			db, key, pepper := testkit.Entropy(24, 4601), testkit.Entropy(50, 4602), testkit.Entropy(60, 4603)
			code := func(db, key, pepper string) string {
				return "ALLOWED_HOSTS = ['localhost', '127.0.0.1']\n" +
					"DATABASES = {\n    'default': {\n        'ENGINE': 'django.db.backends.postgresql',\n        'NAME': 'netbox',\n        'USER': 'netbox',\n" +
					"        'PASSWORD': '" + db + "',     # PostgreSQL password\n        'HOST': 'localhost',\n        'CONN_MAX_AGE': 300,\n    }\n}\n" +
					"SECRET_KEY = '" + key + "'\nAPI_TOKEN_PEPPERS = {1: '" + pepper + "'}\nLOGIN_REQUIRED = True\nTIME_ZONE = 'UTC'\n"
			}
			settings := code(db, key, pepper)
			p := newPlayed(t, map[string]string{
				".gitignore":                             "/netbox/netbox/configuration.py\n",
				"netbox/netbox/configuration_example.py": code("", "", ""),
				"netbox/manage.py":                       "import os\n",
			}, db, key, pepper)
			users(t, p.ws, "init", "-q", "-b", "main")
			users(t, p.ws, "config", "user.name", "Ada")
			users(t, p.ws, "config", "user.email", "ada@example.com")
			users(t, p.ws, "add", "-A")
			users(t, p.ws, "commit", "-qm", "one")
			putFiles(t, p.ws, map[string]string{"netbox/netbox/configuration.py": settings})
			p.line = "y"
			p.change = func(cfg *launch.Config) { cfg.Paranoid = mode == "paranoid" }
			p.launch()
			if len(p.asked) != 1 || !strings.Contains(p.asked[0], "netbox/netbox/configuration.py ") {
				t.Fatalf("the start asks: %q", p.asked)
			}
			mine, theirs := filepath.Join(p.ws, "netbox/netbox/configuration.py"), filepath.Join(p.view, "netbox/netbox/configuration.py")
			got, err := os.ReadFile(theirs)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{db, key, pepper} {
				if strings.Contains(string(got), s) {
					t.Errorf("the sandbox reads a secret of the file:\n%s", got)
				}
			}
			if mode == "default" {
				p.same("configuration.py", settings, string(got))
			}
			putFiles(t, p.view, map[string]string{"netbox/netbox/configuration.py": strings.Replace(string(got), "'UTC'", "'Europe/Rome'", 1)})
			settings = strings.Replace(settings, "'UTC'", "'Europe/Rome'", 1)
			p.eventually("my file has the agent's edit, and my secrets", func() bool { b, _ := os.ReadFile(mine); return string(b) == settings })
		})
	}
}
