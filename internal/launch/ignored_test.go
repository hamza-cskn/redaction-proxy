package launch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// repository makes a repository with these tracked files, then the others, which
// nobody added: what a user has after they set a project up.
func repository(t *testing.T, tracked, others map[string]string) string {
	t.Helper()
	ws := t.TempDir()
	write := func(files map[string]string) {
		for name, text := range files {
			p := filepath.Join(ws, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	git(t, ws, "init", "-q")
	write(tracked)
	git(t, ws, "add", "-A", "-f")
	git(t, ws, "commit", "-q", "-m", "first", "--allow-empty")
	write(others)
	return ws
}

// offered is what ignoredSettings found, a line each.
func offered(t *testing.T, ws string) string {
	t.Helper()
	var b strings.Builder
	for _, f := range ignoredSettings(t.Context(), ws) {
		fmt.Fprintf(&b, "%s by %s\n", f.Path, f.By)
	}
	return b.String()
}

// The seven projects that stopped because git ignores the file with their
// settings: each has the line of its .gitignore, and the file that its user
// made.
func TestIgnoredSettingsOfMeasuredProjects(t *testing.T) {
	for _, c := range []struct {
		name            string
		tracked, others map[string]string
		want            string
	}{
		{"paperless-ngx", map[string]string{".gitignore": "/paperless.conf\n", "paperless.conf.example": "#PAPERLESS_SECRET_KEY=change-me\n"},
			map[string]string{"paperless.conf": "PAPERLESS_SECRET_KEY=x\n"}, "paperless.conf by paperless.conf.example\n"},
		{"authelia", map[string]string{".gitignore": "/configuration.yml\n"},
			map[string]string{"configuration.yml": "server:\n  address: tcp://:9091\n"}, "configuration.yml by .gitignore\n"},
		{"etherpad-lite", map[string]string{".gitignore": "node_modules\nAPIKEY.txt\n"},
			map[string]string{"APIKEY.txt": "abc\n"}, "APIKEY.txt by .gitignore\n"},
		{"netbox", map[string]string{".gitignore": "/netbox/netbox/configuration.py\n", "netbox/netbox/configuration_example.py": "ALLOWED_HOSTS = []\n"},
			map[string]string{"netbox/netbox/configuration.py": "ALLOWED_HOSTS = ['localhost']\n"}, "netbox/netbox/configuration.py by netbox/netbox/configuration_example.py\n"},
		{"nestjs-realworld-example-app", map[string]string{".gitignore": "src/mikro-orm.config.ts\n", "src/main.ts": "\n"},
			map[string]string{"src/mikro-orm.config.ts": "export default {};\n"}, "src/mikro-orm.config.ts by .gitignore\n"},
		{"typeorm", map[string]string{".gitignore": "ormconfig.json\n", "packages/typeorm/package.json": "{}\n"},
			map[string]string{"packages/typeorm/ormconfig.json": "[]\n"}, "packages/typeorm/ormconfig.json by .gitignore\n"},
		{"gitea: the folder is ignored but for the template", map[string]string{".gitignore": "/custom/*\n!/custom/conf/app.example.ini\n", "custom/conf/app.example.ini": "[database]\n"},
			map[string]string{"custom/conf/app.ini": "[database]\nHOST = localhost\n"}, "custom/conf/app.ini by custom/conf/app.example.ini\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := offered(t, repository(t, c.tracked, c.others)); got != c.want {
				t.Errorf("got\n%swant\n%s", got, c.want)
			}
		})
	}
}

// What git ignores is mostly what a tool wrote, or what is the user's alone.
// None of that is offered, nor a file that is no settings file's shape.
func TestIgnoredFilesThatAreNoSettings(t *testing.T) {
	long := strings.Repeat("a = 1\n", maxSettingsFile/6+1)
	ws := repository(t, map[string]string{
		".gitignore": "*.log\nnode_modules\ncoverage.xml\ndmypy.json\n*.local.yml\nconfig.json\nlocal_settings.py\nbig.conf\nbinary.conf\n" +
			"link.conf\nempty.conf\n.env\nlinked/\nconfig.status\nsettings.yml\n",
		"main.py":            "\n",
		"settings.yml":       "tracked: true\n",
		"dump.sql.example":   "\n",
		"outside.example.md": "\n",
	}, map[string]string{
		"app.log":                  "x\n",
		"node_modules/x/conf.json": "{}\n",
		"coverage.xml":             "<coverage/>\n",                // named, but no settings by its name
		"dmypy.json":               "{}\n",                         // the same
		"dev.local.yml":            "a: 1\n",                       // by a pattern: git says nothing of this one file
		"big.conf":                 long,                           // data
		"binary.conf":              "a\x00b",                       // no text
		"empty.conf":               "",                             // nothing to give
		".env":                     "A=b\n",                        // the sandbox has it already, as a secret file
		"config.status":            "#!/bin/sh\n",                  // what a tool wrote
		"dump.sql":                 "INSERT INTO users VALUES ();", // beside a template, but tracked files ignore it not
		"outside.md":               "notes\n",                      // the same
	})
	// A link out of the workspace, to a file and to a folder.
	away := t.TempDir()
	os.WriteFile(filepath.Join(away, "secret.conf"), []byte("password = hunter2-of-another-project\n"), 0o644)
	if err := os.Symlink(filepath.Join(away, "secret.conf"), filepath.Join(ws, "link.conf")); err != nil {
		t.Skip(err)
	}
	os.Symlink(away, filepath.Join(ws, "linked"))
	// Two that are settings, so that the test shows it can find some.
	os.WriteFile(filepath.Join(ws, "config.json"), []byte("{}\n"), 0o644)
	os.WriteFile(filepath.Join(ws, "local_settings.py"), []byte("DEBUG = True\n"), 0o644)
	if got, want := offered(t, ws), "config.json by .gitignore\nlocal_settings.py by .gitignore\n"; got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
}

// A line that is the user's own, in a file that isn't the project's, offers
// nothing: the project's files didn't ask for it. And where there is no git
// the sandbox has every file already.
func TestIgnoredElsewhere(t *testing.T) {
	ws := repository(t, map[string]string{"main.py": "\n"}, map[string]string{"private.conf": "a = 1\n"})
	if err := os.WriteFile(filepath.Join(ws, ".git", "info", "exclude"), []byte("private.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := offered(t, ws); got != "" {
		t.Errorf("by .git/info/exclude: got\n%s", got)
	}
	// A .gitignore that nobody committed is the sandbox's to write.
	os.WriteFile(filepath.Join(ws, ".gitignore"), []byte("private.conf\n"), 0o644)
	if got := offered(t, ws); got != "" {
		t.Errorf("by an untracked .gitignore: got\n%s", got)
	}
	plain := t.TempDir()
	os.WriteFile(filepath.Join(plain, ".gitignore"), []byte("app.conf\n"), 0o644)
	os.WriteFile(filepath.Join(plain, "app.conf"), []byte("a = 1\n"), 0o644)
	if got := offered(t, plain); got != "" {
		t.Errorf("without git: got\n%s", got)
	}
}
