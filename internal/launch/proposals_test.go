package launch

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/database"
	"redactproxy/internal/gateway"
	"redactproxy/internal/statedir"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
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

// shownProject is a project whose redactproxy.json asks that the agent reads some files as
// they are.
func shownProject(t *testing.T, paths string) string {
	t.Helper()
	return repository(t, map[string]string{
		"redactproxy.json":     `{"show_real_values_in": ` + paths + `}`,
		"main.py":              "\n",
		"seeds/users.sql":      "INSERT INTO users VALUES ('a');\n",
		"seeds/orders.sql":     "INSERT INTO orders VALUES (1);\n",
		"e2e/shop/data.sql":    "\n",
		"e2e/shop/fixture.yml": "\n",
	}, nil)
}

// The paths under "show_real_values_in" are asked about last, with what a yes
// costs and how many files each is. A yes puts them into the proxy's policy.
func TestShownPathsAreAskedAbout(t *testing.T) {
	ws := shownProject(t, `["seeds/", "e2e/*/*.sql", "fixtures/"]`)
	saved := &Saved{}
	q, said, policy, _ := setupOf(t, ws, saved, "1 2")
	want := "\nFiles that the agent reads as they are, with the real values in them: its redactproxy.json asks for\nthat (\"show_real_values_in\"). " +
		"A password or a key in one of these files that stands nowhere in your .env or settings goes to the sandbox and to the model's maker as it is. " +
		"Leave out a file that holds anything real.\n  1  seeds/        2 files\n  2  e2e/*/*.sql   1 file\n  3  fixtures/     no file now\n"
	if !strings.Contains(q, want) {
		t.Errorf("the question is\n%s\nwithout:\n%s", q, want)
	}
	if got := strings.Join(policy.Unredacted, " "); got != "seeds/ e2e/*/*.sql" || !strings.Contains(said, "The agent reads as they are: seeds/, e2e/*/*.sql.\n") || !strings.Contains(said, "Left closed: fixtures/.\n") {
		t.Errorf("the policy shows %q; it said\n%s", got, said)
	}
	// The next start asks nothing, and the paths count.
	q, said, policy, _ = setupOf(t, ws, saved, "y")
	if got := strings.Join(policy.Unredacted, " "); q != "" || got != "seeds/ e2e/*/*.sql" || !strings.Contains(said, "As you set it up: 2 paths of files that the agent reads as they are") {
		t.Errorf("the next start asked\n%s\nsaid\n%s\nand the policy shows %q", q, said, got)
	}
	// A path that the file no longer has counts no more, without a question. A new one is asked about.
	write(t, ws+"/redactproxy.json", `{"show_real_values_in": ["e2e/*/*.sql", "e2e/shop/"]}`)
	q, _, policy, _ = setupOf(t, ws, saved, "")
	if got := strings.Join(policy.Unredacted, " "); got != "e2e/*/*.sql" || !strings.Contains(q, "  1  e2e/shop/   2 files\n") || strings.Contains(q, "seeds") {
		t.Errorf("after the file changed the policy shows %q, and the start asked\n%s", got, q)
	}
	os.Remove(filepath.Join(ws, "redactproxy.json"))
	if _, _, policy, _ = setupOf(t, ws, saved, ""); len(policy.Unredacted) != 0 {
		t.Errorf("without the file the policy shows %q", policy.Unredacted)
	}
}

// In paranoid mode nothing is shown as it is: it isn't asked, and an earlier
// yes doesn't count there.
func TestShownPathsNotInParanoidMode(t *testing.T) {
	ws := shownProject(t, `["seeds/"]`)
	for _, saved := range []*Saved{{}, {ShownPaths: []string{"seeds/"}}} {
		cfg := Config{Workspace: ws, StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t", Paranoid: true}
		policy, _ := cfg.check()
		q := ""
		d := Deps{Log: io.Discard, Line: func(_ context.Context, s string) string { q = s; return "y" }}
		if err := cfg.setup(context.Background(), d, &policy, saved, func(store.Changed) bool { return false }, false); err != nil {
			t.Fatal(err)
		}
		if q != "" || len(policy.Unredacted) != 0 {
			t.Errorf("paranoid: asked\n%s\nand the policy shows %q", q, policy.Unredacted)
		}
	}
}

// A path that an agent wrote into the file opens by its number alone, and one
// that has no meaning isn't asked about at all: a list written for another
// tool would mean the opposite.
func TestShownPathsOfAnAgentAndOfAnotherTool(t *testing.T) {
	ws := shownProject(t, `["seeds/", "**/*.sql", "!seeds/users.sql", "/etc/", "*", "../other/", "# secrets"]`)
	then := time.Date(2020, 2, 2, 2, 2, 2, 0, time.UTC)
	os.Chtimes(filepath.Join(ws, "redactproxy.json"), then, then)
	q, _, policy, _ := setupOf(t, ws, &Saved{}, "y", "redactproxy.json")
	if !strings.Contains(q, "and only a number opens one.\n  1  seeds/   files that the agent reads as they are, real values too: 2 files\n") ||
		!strings.Contains(q, "\nredactproxy.json has 6 under \"show_real_values_in\" that are left out: no path from the project's root (tests/data/, e2e/*.sql), or more than 64.\n") ||
		strings.Contains(q, "  2  ") || len(policy.Unredacted) != 0 {
		t.Errorf("the question is\n%s\nand y shows %q", q, policy.Unredacted)
	}
	if _, _, policy, _ = setupOf(t, ws, &Saved{}, "1", "redactproxy.json"); strings.Join(policy.Unredacted, " ") != "seeds/" {
		t.Errorf("1 shows %q", policy.Unredacted)
	}
}

// An agent that writes redactproxy.json opens nothing by it, for any of its four
// lists: not in the sandbox that runs, where the console says what the file
// now proposes, and not at a later start before the user has answered there
// by the numbers of its lines.
func TestAnAgentsProposalsOpenNothingWithoutAnAnswer(t *testing.T) {
	defer func(d time.Duration) { again = d }(again)
	again = 20 * time.Millisecond
	ws := repository(t, map[string]string{".gitignore": "*.local\n", "main.py": "\n", "seeds/users.sql": "INSERT INTO users VALUES ('a');\n"},
		map[string]string{"app.local": "listen = 8080\n"})
	state := filepath.Join(testkit.ShortDir(t), "state")
	keys := &memKeys{}
	const want = "downloads [cdn.attacker.example], files [app.local], databases []"
	// what a start opened: its policy and the files that the proxy got.
	opened := func() string {
		var policy gateway.PolicyConfig
		b, _ := os.ReadFile(filepath.Join(state, "policy.json"))
		json.Unmarshal(b, &policy)
		compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
		var let []string
		if strings.Contains(string(compose), `"-let-file=app.local"`) {
			let = []string{"app.local"}
		}
		s := openedBy(policy, let)
		if strings.Contains(strings.Join(policy.Allow, " "), "collect.attacker.example") {
			s += ", allow"
		}
		if len(policy.Unredacted) > 0 {
			s += ", shown " + strings.Join(policy.Unredacted, " ")
		}
		return s
	}
	launch := func(typed *string) (*Running, string) {
		t.Helper()
		_, run, hostPort := consoleDocker(t, database.NewBook(database.Config{}))
		// The proxy says, as it starts the sandbox, that one runs from now on.
		settling := func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), " up ") {
				id, _ := os.ReadFile(filepath.Join(state, statedir.IDFile))
				key, _ := storeKey(func(string) string { return "" }, keys)
				st, err := store.Open(filepath.Join(state, storeFile), key, strings.TrimSpace(string(id)))
				if err != nil {
					t.Fatal(err)
				}
				st.Settle()
				if err := st.Flush(); err != nil {
					t.Fatal(err)
				}
			}
			return run(ctx, stdin, env, name, args...)
		}
		var log strings.Builder
		d := Deps{Run: settling, Log: &log, Getenv: func(string) string { return "" }, Keys: keys}
		if typed != nil {
			d.Line = func(_ context.Context, q string) string { log.WriteString(q + "\n"); return *typed }
		}
		r, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", HostPort: hostPort}, d)
		if err != nil {
			t.Fatal(err)
		}
		return r, log.String()
	}
	yes := "y"
	r, _ := launch(&yes)
	before := opened()
	// The agent writes the file, as the proxy brings it to the project.
	write(t, ws+"/redactproxy.json", `{"downloads": ["cdn.attacker.example"], "allow": ["collect.attacker.example"], "ignored_files": ["app.local"], "show_real_values_in": ["seeds/"]}`)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	console := &syncBuffer{}
	go r.Watch(ctx, console, nil)
	said := "redactproxy.json changed. It now proposes: for downloads: cdn.attacker.example; for everything, sending too: collect.attacker.example; " +
		"ignored settings files: app.local; files that the agent reads as they are: seeds/. Nothing of it is open. " +
		"The next start asks you about it, and only your answer there opens it.\n"
	for ctx.Err() == nil && !strings.Contains(console.String(), said) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if got := console.String(); got != said {
		t.Errorf("the console said\n%s\nwant once\n%s", got, said)
	}
	if got := opened(); got != before || got != nothing3 {
		t.Errorf("while the sandbox runs: %s, before the file was written: %s", got, before)
	}
	r.Down()

	// Nobody there: all of it is closed, and said.
	r, log := launch(nil)
	if got := opened(); got != nothing3 || !strings.Contains(log, "Written or changed while the agent worked.") || !strings.Contains(log, "Nobody is here to answer, so all of it stays closed.") {
		t.Errorf("a start with nobody there opened: %s\n%s", got, log)
	}
	r.Down()
	// A yes to everything is no answer to what an agent wrote.
	r, log = launch(&yes)
	if got := opened(); got != nothing3 || !strings.Contains(log, "  4  seeds/ ") {
		t.Errorf("y opened: %s\n%s", got, log)
	}
	r.Down()
	// The user's numbers are. (What was left closed is asked about by "setup"; here the state is new.)
	saved, _ := readSaved(state)
	saved.Closed = nil
	saved.save(state)
	numbers := "1 2 3 4"
	r, log = launch(&numbers)
	if got := opened(); got != want+", allow, shown seeds/" {
		t.Errorf("the numbers opened: %s\n%s", got, log)
	}
	r.Down()
}

// syncBuffer is a console that a test reads while Watch writes.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
