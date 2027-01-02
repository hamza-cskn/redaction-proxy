package fsproj

import (
	"os"
	"path/filepath"
	"redactproxy/internal/detect"
	"strings"
	"testing"
)

// letRig is a project whose settings are in files that git ignores, as its user has
// them after setting it up, and what the user let the sandbox have of them.
func letRig(t *testing.T, let ...string) *rig {
	t.Helper()
	r := newRig(t, true, map[string]string{
		".gitignore":              "/paperless.conf\n/netbox/configuration.py\n/notes.conf\n",
		"manage.py":               "import netbox.configuration\n",
		"paperless.conf":          "PAPERLESS_DBHOST=localhost\nPAPERLESS_DBPASS=kX9v2Lq7mN4pR8sT\nPAPERLESS_TIME_ZONE=Europe/Berlin\n",
		"netbox/configuration.py": "ALLOWED_HOSTS = ['localhost']\nDATABASE = {\n    'USER': 'netbox',\n    'PASSWORD': 'Zr5tY8uW2qE6nB3m',\n}\nPLUGINS = []\n",
		"notes.conf":              "password = Hq7wE2rT9yU4iO1p\n",
	})
	r.cfg.Let = let
	r.relaunch(nil)
	return r
}

// What the user let in is in the sandbox with stand-ins for its secrets, and the rest of
// it as it is: the program finds its settings. What they didn't let in stays out.
func TestIgnoredSettingsTheUserLetIn(t *testing.T) {
	r := letRig(t, "paperless.conf", "netbox/configuration.py")
	conf := r.readProj("paperless.conf")
	if strings.Contains(conf, "kX9v2Lq7mN4pR8sT") || !strings.Contains(conf, "PAPERLESS_DBPASS=__redacted_") {
		t.Errorf("paperless.conf in the sandbox: %q", conf)
	}
	if !strings.Contains(conf, "PAPERLESS_DBHOST=localhost\n") || !strings.Contains(conf, "PAPERLESS_TIME_ZONE=Europe/Berlin\n") {
		t.Errorf("paperless.conf lost its ordinary settings: %q", conf)
	}
	py := r.readProj("netbox/configuration.py")
	if strings.Contains(py, "Zr5tY8uW2qE6nB3m") {
		t.Errorf("configuration.py shows the password: %q", py)
	}
	if !strings.Contains(py, "ALLOWED_HOSTS = ['localhost']\nDATABASE = {\n    'USER': 'netbox',\n") || !strings.HasSuffix(py, "}\nPLUGINS = []\n") {
		t.Errorf("configuration.py is no longer the code it was: %q", py)
	}
	if r.inProj("notes.conf") {
		t.Error("notes.conf is in the sandbox, and nobody let it in")
	}
	// The user's files are as they were.
	if got := r.readReal("paperless.conf"); !strings.Contains(got, "PAPERLESS_DBPASS=kX9v2Lq7mN4pR8sT\n") {
		t.Errorf("the real paperless.conf: %q", got)
	}
}

// Without the user's word nothing of it is there: as before.
func TestIgnoredSettingsStayOutUnasked(t *testing.T) {
	r := letRig(t)
	for _, f := range []string{"paperless.conf", "netbox/configuration.py", "notes.conf"} {
		if r.inProj(f) {
			t.Errorf("%s is in the sandbox", f)
		}
	}
}

// The agent's edit of such a file reaches the user's file, with the password that the
// stand-in is for. And once the user takes the file back, it is gone from the sandbox.
func TestIgnoredSettingsEditedAndTakenBack(t *testing.T) {
	r := letRig(t, "paperless.conf")
	r.sandboxWrite("paperless.conf", strings.Replace(r.readProj("paperless.conf"), "Europe/Berlin", "Europe/Istanbul", 1))
	if got, want := r.readReal("paperless.conf"), "PAPERLESS_DBHOST=localhost\nPAPERLESS_DBPASS=kX9v2Lq7mN4pR8sT\nPAPERLESS_TIME_ZONE=Europe/Istanbul\n"; got != want {
		t.Errorf("the real file after the agent's edit:\n%q\nwant\n%q", got, want)
	}
	// A new file at an ignored path that nobody let in stays the sandbox's own.
	r.sandboxWrite("notes.conf", "mine = 1\n")
	if got := r.readReal("notes.conf"); got != "password = Hq7wE2rT9yU4iO1p\n" {
		t.Errorf("the real notes.conf: %q", got)
	}
	r.cfg.Let = nil
	r.relaunch(nil)
	if r.inProj("paperless.conf") {
		t.Error("paperless.conf is still in the sandbox after the user took it back")
	}
	if _, err := os.Stat(filepath.Join(r.real, "paperless.conf")); err != nil {
		t.Errorf("the real file is gone: %v", err)
	}
}

// Settings that are code stay code in default mode, or they would no longer run, and their
// values are a secret file's: a random one is hidden under a name that says nothing, as the
// same line is in a file of plain settings. Paranoid mode reads the whole file as a secret
// file.
func TestIgnoredSettingsThatAreCode(t *testing.T) {
	const line = "PEPPER = 'q7Hw2ErT9yUi4O1pLk6J'\n"
	defer func(was detect.Config) { readers = was }(readers)
	for _, c := range []struct {
		file     string
		paranoid bool
		shows    bool
	}{
		{"local_settings.py", false, false},
		{"local_settings.py", true, false},
		{"local.conf", false, false},
		{"local.conf", true, false},
	} {
		readers.Paranoid, readers.SecretCode = c.paranoid, nil
		if LetAsCode(c.file) { // as the proxy's start says it (internal/app)
			readers.SecretCode = []string{c.file}
		}
		r := newRig(t, true, map[string]string{".gitignore": "/" + c.file + "\n", c.file: "DEBUG = False\n" + line})
		r.cfg.Let = []string{c.file}
		r.relaunch(nil)
		got := r.readProj(c.file)
		if shows := strings.Contains(got, "q7Hw2ErT9yUi4O1pLk6J"); shows != c.shows {
			t.Errorf("%s, paranoid %v: shows %v, want %v: %q", c.file, c.paranoid, shows, c.shows, got)
		}
		if !strings.HasPrefix(got, "DEBUG = False\n") {
			t.Errorf("%s, paranoid %v: the setting beside it changed: %q", c.file, c.paranoid, got)
		}
	}
}
