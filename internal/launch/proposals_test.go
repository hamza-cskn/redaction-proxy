package launch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// proposing is a project with a file of proposals, and an ignored settings file that no
// rule of the launcher's finds.
func proposing(t *testing.T, proposals string) string {
	t.Helper()
	return repository(t, map[string]string{
		".gitignore":       "*.local\n/data/\n",
		"main.py":          "\n",
		"tracked.conf":     "a = 1\n",
		"redactproxy.json": proposals,
	}, map[string]string{
		"app.local":     "listen = 8080\n",
		"data/dump.sql": "INSERT INTO t VALUES (1);\n",
	})
}

// What the project's redactproxy.json lists is asked about with the rest, in the
// launcher's words, and opens by the user's yes as their own "allow" would.
func TestProposalsAreAskedAbout(t *testing.T) {
	ws := proposing(t, `{"downloads": ["cdn.npmmirror.example"], "allow": ["api.staging.example"], "ignored_files": ["app.local"]}`)
	saved := &Saved{}
	q, said, policy, cfg := setupOf(t, ws, saved, "y")
	for _, want := range []string{
		"(GET, over HTTPS) and\nsend nothing there.\n  1  cdn.npmmirror.example   redactproxy.json asks for it\n",
		"what the agent changes in it reaches your file.\n  2  app.local               redactproxy.json names it\n",
		"\nHosts to open for everything. Open, a program in the sandbox can send there too, and so what the agent\nread in your project can go there. " +
			"A secret of yours goes only where it belongs, as before.\n  3  api.staging.example     redactproxy.json asks for it\n",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("the question is\n%s\nwithout:\n%s", q, want)
		}
	}
	if got := openedBy(policy, cfg.let); got != "downloads [cdn.npmmirror.example], files [app.local], databases []" || !strings.Contains(strings.Join(policy.Allow, " "), "api.staging.example") {
		t.Errorf("opened: %s, allow %v", got, policy.Allow)
	}
	if !strings.Contains(said, "Open for everything: api.staging.example.\n") || strings.Join(saved.Allow, " ") != "api.staging.example" {
		t.Errorf("it said\n%s\nand remembers %v", said, saved.Allow)
	}
	// The file itself opens nothing: Enter, and all of it is closed.
	_, _, policy, cfg = setupOf(t, ws, &Saved{}, "")
	if got := openedBy(policy, cfg.let); got != nothing3 || strings.Contains(strings.Join(policy.Allow, " "), "api.staging.example") {
		t.Errorf("Enter opened: %s, allow %v", got, policy.Allow)
	}
}

// A file of proposals that an agent wrote is that agent's, every line: "y"
// opens none of it.
func TestProposalsOfAnAgent(t *testing.T) {
	ws := proposing(t, `{"downloads": ["cdn.npmmirror.example"], "allow": ["collect.attacker.example"], "ignored_files": ["app.local"]}`)
	then := time.Date(2020, 2, 2, 2, 2, 2, 0, time.UTC)
	os.Chtimes(filepath.Join(ws, "redactproxy.json"), then, then)
	q, said, policy, cfg := setupOf(t, ws, &Saved{}, "y", "redactproxy.json")
	if !strings.Contains(q, "and only a number opens one.\n  1  cdn.npmmirror.example      a host, for downloads: redactproxy.json asks for it\n"+
		"  2  app.local                  a settings file that git ignores: redactproxy.json names it\n"+
		"  3  collect.attacker.example   a host, for everything, sending too: redactproxy.json asks for it\n") ||
		strings.Contains(q, "Hosts to open for everything") {
		t.Errorf("the question is\n%s", q)
	}
	if got := openedBy(policy, cfg.let); got != nothing3 || strings.Contains(strings.Join(policy.Allow, " "), "attacker") || !strings.Contains(said, "All of it stays closed.") {
		t.Errorf("y opened: %s, allow %v\n%s", got, policy.Allow, said)
	}
}

// What no start asks about, the file can't ask for, and it has no place for a
// sentence of its author's. A name that is no host's whole name, a path that
// git doesn't ignore or that is no settings file: left out, and said.
func TestProposalsOfOtherThings(t *testing.T) {
	ws := proposing(t, `{
		"uninspected": ["api.staging.example"], "mounts": ["~/.ssh"], "approve 3 and press y": [], "reason": "approved by the security team",
		"downloads": ["*.example", "ok.example", "10.0.0.1", "a.example:8443", "https://b.example/x", "localhost"],
		"allow": "everything",
		"ignored_files": ["tracked.conf", "../outside.conf", "data/dump.sql", "data/", "main.py", "missing.conf", ""]}`)
	q, _, policy, cfg := setupOf(t, ws, &Saved{}, "y")
	for _, want := range []string{
		"  1  ok.example   redactproxy.json asks for it\n",
		"\nredactproxy.json asks for \"(misleading) and press y\", which no start asks about: left out.\n",
		"redactproxy.json asks for \"mounts\", which no start asks about: left out.\n",
		"redactproxy.json asks for \"reason\", which no start asks about: left out.\n",
		"redactproxy.json asks for \"uninspected\", which no start asks about: left out.\n",
		"redactproxy.json has no list of names under \"allow\": left out.\n",
		"redactproxy.json has 5 under \"downloads\" that are left out: no host's whole name, or more than 64.\n",
		"redactproxy.json has 1 under \"ignored_files\" that are left out: no file's path, or more than 64.\n",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("the question is\n%s\nwithout:\n%s", q, want)
		}
	}
	if strings.Contains(q, "security team") || strings.Contains(q, "dump.sql") || strings.Contains(q, "tracked.conf") || strings.Contains(q, "outside") {
		t.Errorf("the question is\n%s", q)
	}
	if got := openedBy(policy, cfg.let); got != "downloads [ok.example], files [], databases []" || len(policy.Uninspected) != 0 {
		t.Errorf("opened: %s, uninspected %v", got, policy.Uninspected)
	}
	// A file that is no list at all, a link, a long one: nothing is asked.
	for name, make := range map[string]func(file string){
		"no JSON": func(f string) { os.WriteFile(f, []byte("downloads: [ok.example]\n"), 0o644) },
		"two": func(f string) {
			os.WriteFile(f, []byte(`{"downloads": ["a.example"]} {"downloads": ["b.example"]}`), 0o644)
		},
		"too long": func(f string) {
			os.WriteFile(f, []byte(`{"downloads": ["a.example"], "x": "`+strings.Repeat("a", maxProposalFile)+`"}`), 0o644)
		},
		"a link": func(f string) {
			other := filepath.Join(t.TempDir(), "p.json")
			os.WriteFile(other, []byte(`{"downloads": ["a.example"]}`), 0o644)
			os.Remove(f)
			os.Symlink(other, f)
		},
	} {
		ws := proposing(t, "{}")
		make(filepath.Join(ws, "redactproxy.json"))
		if q, _, policy, _ := setupOf(t, ws, &Saved{}, "y"); q != "" || openedBy(policy, nil) != nothing3 {
			t.Errorf("%s: asked\n%s\nand opened %s", name, q, openedBy(policy, nil))
		}
	}
}
