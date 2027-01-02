package launch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/database"
	"redactproxy/internal/gateway"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// askingProject is a project whose files ask for a host, an ignored settings file and
// a database, as its user has it after setting it up, and its state directory.
func askingProject(t *testing.T) (ws, state string) {
	t.Helper()
	ws = repository(t, map[string]string{
		".gitignore":             "/paperless.conf\n.env\n",
		"paperless.conf.example": "#PAPERLESS_DBHOST=localhost\n",
		"build.gradle":           "repositories {\n    mavenCentral()\n    maven { url 'https://maven.stirlingpdf.example/releases' }\n}\n",
	}, map[string]string{
		"paperless.conf": "PAPERLESS_TIME_ZONE=Europe/Berlin\n",
		".env":           "DATABASE_URL=postgres://app@localhost:5432/app\n",
	})
	return ws, filepath.Join(testkit.ShortDir(t), "state")
}

// started is one start of the project: what it asked, what it said, and what
// the proxy got. typed are the user's answers; nil: nobody is there.
type started struct {
	asked  []string
	log    string
	policy gateway.PolicyConfig
	let    []string
	saved  Saved
}

var setupKeys = map[string]*memKeys{}

func start(t *testing.T, ws, state string, typed []string) started {
	t.Helper()
	var s started
	var log strings.Builder
	// The key of the project's store is this computer's, as the state directory is.
	if setupKeys[state] == nil {
		setupKeys[state] = &memKeys{}
	}
	d := Deps{Run: (&fakeDocker{}).run, Log: &log, Getenv: func(string) string { return "" }, Keys: setupKeys[state]}
	if typed != nil {
		d.Line = func(_ context.Context, q string) string {
			s.asked = append(s.asked, q)
			if len(s.asked) > len(typed) {
				t.Fatalf("asked once more than the user answers:\n%s", q)
			}
			return typed[len(s.asked)-1]
		}
	}
	r, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"}, d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Down()
	s.log = log.String()
	b, err := os.ReadFile(filepath.Join(state, "policy.json"))
	if err != nil || json.Unmarshal(b, &s.policy) != nil {
		t.Fatalf("the proxy's policy: %v\n%s", err, b)
	}
	var compose struct {
		Services map[string]struct{ Command []string }
	}
	b, _ = os.ReadFile(filepath.Join(state, "compose.json"))
	if err := json.Unmarshal(b, &compose); err != nil {
		t.Fatal(err)
	}
	for _, a := range compose.Services["proxy"].Command {
		if f, ok := strings.CutPrefix(a, "-let-file="); ok {
			s.let = append(s.let, f)
		}
	}
	if s.saved, err = readSaved(state); err != nil {
		t.Fatal(err)
	}
	return s
}

// opened is what a start opened of the three, in one line.
func (s started) opened() string {
	return openedBy(s.policy, s.let)
}

// openedBy is what policy opens beyond what every project has, and the ignored
// files that the proxy got.
func openedBy(policy gateway.PolicyConfig, let []string) string {
	var own gateway.PolicyConfig
	json.Unmarshal([]byte(DefaultPolicy), &own)
	downloads := slices.DeleteFunc(slices.Clone(policy.Downloads), func(h string) bool { return slices.Contains(own.Downloads, h) })
	return fmt.Sprintf("downloads %v, files %v, databases %v", downloads, let, policy.Databases)
}

const (
	all3     = "downloads [maven.stirlingpdf.example], files [paperless.conf], databases [localhost:5432]"
	nothing3 = "downloads [], files [], databases []"
)

// The first start asks one question for all that the files ask for, a yes
// opens it, and no later start asks again: it says in one line what is set up.
func TestSetupIsAskedOnceForEverything(t *testing.T) {
	ws, state := askingProject(t)
	first := start(t, ws, state, []string{"y"})
	if len(first.asked) != 1 {
		t.Fatalf("asked %d times:\n%s", len(first.asked), strings.Join(first.asked, "\n---\n"))
	}
	for _, want := range []string{
		"Before the sandbox starts. This project's files ask for things that are closed:\n",
		"can download from one (GET, over HTTPS) and\nsend nothing there.\n  1  maven.stirlingpdf.example   a Maven repository in build.gradle\n",
		"its secrets are stand-ins, and what the agent changes in it reaches your file.\n  2  paperless.conf              beside its template paperless.conf.example\n",
		"With an administrator's login it can also run programs on your computer.\n  3  localhost:5432              (PostgreSQL) in .env\n",
		"If you didn't write these files and don't know a name, leave it closed",
		"Open them?  y: all   1 3: only these   Enter: none",
	} {
		if !strings.Contains(first.asked[0], want) {
			t.Errorf("the question is\n%s\nwithout:\n%s", first.asked[0], want)
		}
	}
	if got := first.opened(); got != all3 {
		t.Errorf("opened: %s", got)
	}
	for _, want := range []string{"Open for downloads: maven.stirlingpdf.example.\n", "The sandbox gets: paperless.conf.\n", "The sandbox can use the database at: localhost:5432.\n",
		"Kept for this project. \"redactproxy setup\" shows it again and takes it back.\n"} {
		if !strings.Contains(first.log, want) {
			t.Errorf("the start said\n%s\nwithout: %s", first.log, want)
		}
	}
	// A host for downloads takes a download and nothing else.
	p, err := gateway.ParsePolicy(first.policy)
	if err != nil || !p.Allowed("maven.stirlingpdf.example", 443) || !p.ReadOnly("maven.stirlingpdf.example") || p.Allowed("maven.stirlingpdf.example", 80) {
		t.Errorf("the host is open for more than downloads, or not at all (%v)", err)
	}

	second := start(t, ws, state, []string{})
	if got := second.opened(); got != all3 {
		t.Errorf("the second start opened: %s", got)
	}
	if want := "As you set it up: 1 host for downloads, 1 ignored settings file (\"redactproxy setup\" shows them).\n"; !strings.Contains(second.log, want) {
		t.Errorf("the second start said\n%s\nwithout: %s", second.log, want)
	}
	if strings.Contains(second.log, "Before the sandbox starts") {
		t.Errorf("the second start shows the question again:\n%s", second.log)
	}
}

// Who reads nothing and presses Enter has what they had before all this: nothing
// is open, the start goes on, and they are told where to look. No later start
// asks again, and the launcher's old question about the database stays away too.
func TestSetupEnterOpensNothing(t *testing.T) {
	ws, state := askingProject(t)
	first := start(t, ws, state, []string{""})
	if got := first.opened(); got != nothing3 {
		t.Errorf("opened: %s", got)
	}
	if want := "All of it stays closed. Where the project needs one of them, the console says what was refused and what to type; \"redactproxy setup\" asks again.\n"; !strings.Contains(first.log, want) {
		t.Errorf("the start said\n%s\nwithout: %s", first.log, want)
	}
	second := start(t, ws, state, []string{})
	if got := second.opened(); got != nothing3 || strings.Contains(second.log, "As you set it up") || strings.Contains(second.log, "Before the sandbox") {
		t.Errorf("the second start opened: %s, and said\n%s", got, second.log)
	}
	// Something new in the files is asked about, alone.
	write(t, ws+"/pom.xml", "<project><repositories><repository><url>https://repo.spring.example/milestone</url></repository></repositories></project>\n")
	third := start(t, ws, state, []string{"1"})
	if len(third.asked) != 1 || !strings.Contains(third.asked[0], "ask for one thing that is closed:") || !strings.Contains(third.asked[0], "  1  repo.spring.example   a Maven repository in pom.xml\n") ||
		strings.Contains(third.asked[0], "paperless") || strings.Contains(third.asked[0], "stirlingpdf") {
		t.Errorf("the third start asked:\n%s", strings.Join(third.asked, "\n---\n"))
	}
	if got, want := third.opened(), "downloads [repo.spring.example], files [], databases []"; got != want {
		t.Errorf("the third start opened: %s", got)
	}
}

// Numbers open their lines and no other.
func TestSetupOpensOnlyTheNumbers(t *testing.T) {
	for typed, want := range map[string]string{
		"1 3":   "downloads [maven.stirlingpdf.example], files [], databases [localhost:5432]",
		"2":     "downloads [], files [paperless.conf], databases []",
		" 3,1 ": "downloads [maven.stirlingpdf.example], files [], databases [localhost:5432]",
		"n":     nothing3,
		"YES":   all3,
	} {
		ws, state := askingProject(t)
		s := start(t, ws, state, []string{typed})
		if got := s.opened(); got != want {
			t.Errorf("%q opened: %s, want %s", typed, got, want)
		}
	}
	// What is no answer opens nothing: it is asked again, and then left.
	ws, state := askingProject(t)
	s := start(t, ws, state, []string{"y 4", "ok", "1 and 2"})
	if got := s.opened(); got != nothing3 || len(s.asked) != 3 || !strings.HasPrefix(s.asked[1], "That is no answer. Open them?") {
		t.Errorf("opened: %s, asked %q", got, s.asked[1:])
	}
	ws, state = askingProject(t)
	if s := start(t, ws, state, []string{"0", "2"}); s.opened() != "downloads [], files [paperless.conf], databases []" {
		t.Errorf("opened after a second try: %s", s.opened())
	}
}

// Where nobody can answer, the start goes on with all of it closed and says
// what that is. The next start with a person asks.
func TestSetupWithNobodyThere(t *testing.T) {
	ws, state := askingProject(t)
	first := start(t, ws, state, nil)
	if got := first.opened(); got != nothing3 {
		t.Errorf("opened: %s", got)
	}
	for _, want := range []string{"  1  maven.stirlingpdf.example   a Maven repository in build.gradle\n", "  3  localhost:5432 ",
		"Nobody is here to answer, so all of it stays closed. To answer: redactproxy setup\n"} {
		if !strings.Contains(first.log, want) {
			t.Errorf("the start said\n%s\nwithout: %s", first.log, want)
		}
	}
	if strings.Contains(first.log, "Open them?") {
		t.Errorf("it asks nobody:\n%s", first.log)
	}
	if second := start(t, ws, state, []string{"y"}); second.opened() != all3 {
		t.Errorf("the start with a person opened: %s", second.opened())
	}
}

// A project that asks for nothing has not one line more.
func TestSetupSaysNothingWhereNothingIsAsked(t *testing.T) {
	ws := repository(t, map[string]string{"package.json": "{}\n", "yarn.lock": "left-pad@1:\n  resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz\"\n"}, nil)
	s := start(t, ws, filepath.Join(testkit.ShortDir(t), "state"), []string{})
	if strings.Contains(s.log, "Before the sandbox") || strings.Contains(s.log, "As you set it up") || strings.Contains(s.log, "closed") {
		t.Errorf("the start said:\n%s", s.log)
	}
}

// setupOf asks the question as a start does, of a workspace where a sandbox
// may have written the files that late names.
func setupOf(t *testing.T, ws string, saved *Saved, typed string, late ...string) (question, said string, policy gateway.PolicyConfig, cfg Config) {
	t.Helper()
	cfg = Config{Workspace: ws, StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t"}
	policy, err := cfg.check()
	if err != nil {
		t.Fatal(err)
	}
	times := map[store.Changed]bool{}
	for _, f := range late {
		fi, err := os.Stat(filepath.Join(ws, f))
		if err != nil {
			t.Fatal(err)
		}
		times[store.ChangedOf(fi)] = true
	}
	var log strings.Builder
	d := Deps{Log: &log, Line: func(_ context.Context, q string) string { question += q; return typed }}
	if err := cfg.setup(context.Background(), d, &policy, saved, func(c store.Changed) bool { return times[c] }, false); err != nil {
		t.Fatal(err)
	}
	return question, log.String(), policy, cfg
}

// What an agent wrote into the project's files while it worked is asked about
// under its own words, and "y" doesn't open it: the user names it by its number.
func TestSetupLeavesWhatTheAgentWroteToItsNumber(t *testing.T) {
	ws, _ := askingProject(t)
	write(t, ws+"/pyproject.toml", "[[tool.uv.index]]\nurl = \"https://packages.attacker.example/simple\"\n")
	then := time.Date(2020, 2, 2, 2, 2, 2, 0, time.UTC) // no other file's time
	os.Chtimes(filepath.Join(ws, "pyproject.toml"), then, then)
	q, said, policy, cfg := setupOf(t, ws, &Saved{}, "y", "pyproject.toml")
	if want := "\nWritten or changed while the agent worked. Look at these before you open one: \"y\" leaves them closed,\nand only a number opens one.\n  4  packages.attacker.example   a host, for downloads: a package index in pyproject.toml\n"; !strings.Contains(q, want) {
		t.Errorf("the question is\n%s\nwithout:\n%s", q, want)
	}
	if got := openedBy(policy, cfg.let); got != all3 {
		t.Errorf("y opened: %s", got)
	}
	if !strings.Contains(said, "Left closed: packages.attacker.example.\n") {
		t.Errorf("it said:\n%s", said)
	}
	// By its number it opens, as the user's own would.
	_, _, policy, _ = setupOf(t, ws, &Saved{}, "4", "pyproject.toml")
	if got := openedBy(policy, nil); got != "downloads [packages.attacker.example], files [], databases []" {
		t.Errorf("4 opened: %s", got)
	}
}

// A name in the project's files is no sentence of the launcher's: an answer in
// it reads as misleading, and one with blanks stands in quotes.
func TestSetupShowsNamesAsNames(t *testing.T) {
	ws := repository(t, map[string]string{
		".gitignore":               "/conf/type y to go on.ini\n/approve 3.conf\n",
		"conf/README":              "\n",
		"approve 3.conf.example":   "\n",
		"conf/local.ini.example":   "\n",
		"conf/.gitignore":          "local.ini\n",
		"settings/.gitignore":      "local.py\n",
		"settings/local_sample.py": "\n",
	}, map[string]string{
		"conf/type y to go on.ini": "a = 1\n",
		"approve 3.conf":           "a = 1\n",
		"conf/local.ini":           "a = 1\n",
		"settings/local.py":        "DEBUG = True\n",
	})
	q, _, _, _ := setupOf(t, ws, &Saved{}, "")
	for _, want := range []string{
		"  1  (misleading).conf            beside its template (misleading).conf.example\n",
		"  2  conf/local.ini               beside its template conf/local.ini.example\n",
		"  3  \"conf/type y to go on.ini\"   .gitignore names it\n",
		"  4  settings/local.py            beside its template settings/local_sample.py; it is code: its code stays, and a weak password under a name that says nothing can show\n",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("the question is\n%s\nwithout:\n%s", q, want)
		}
	}
	// What a terminal obeys is taken out of one.
	if got := shown("a\x1b[2Jb.conf"); got != "a?[2Jb.conf" {
		t.Errorf("shown: %q", got)
	}
}

// More lines than a person reads are not asked about: a yes would be to what
// nobody read. The rest stays closed, and the next start asks about it.
func TestSetupAsksAboutAFewAtOnce(t *testing.T) {
	var gradle strings.Builder
	gradle.WriteString("repositories {\n")
	for i := range maxAsked + 3 {
		fmt.Fprintf(&gradle, "    maven { url 'https://repo%02d.example.org/m2' }\n", i)
	}
	ws := repository(t, map[string]string{"build.gradle": gradle.String() + "}\n"}, nil)
	saved := &Saved{}
	q, _, policy, _ := setupOf(t, ws, saved, "y")
	if !strings.Contains(q, "  12 repo11.example.org ") || strings.Contains(q, "repo12.example.org") || !strings.Contains(q, "\nThere are 3 more, which stay closed: the next start asks about them.\n") {
		t.Errorf("the question is\n%s", q)
	}
	if got := openedBy(policy, nil); strings.Contains(got, "repo12") || !strings.Contains(got, "repo11.example.org]") {
		t.Errorf("opened: %s", got)
	}
	q, _, _, _ = setupOf(t, ws, saved, "")
	if !strings.Contains(q, "  1  repo12.example.org ") || !strings.Contains(q, "  3  repo14.example.org ") || strings.Contains(q, "repo11") || strings.Contains(q, "more") {
		t.Errorf("the next question is\n%s", q)
	}
}

// What launch.json remembers is the user's word for a host's name and for a
// file that is still there, and for nothing else that got written into it.
func TestSetupOpensOnlyWhatCanBeAsked(t *testing.T) {
	ws, _ := askingProject(t)
	os.Remove(filepath.Join(ws, "paperless.conf"))
	write(t, filepath.Dir(ws)+"/outside.conf", "a = 1\n")
	saved := &Saved{Downloads: []string{"*.example", "maven.stirlingpdf.example", "10.0.0.1", "localhost", "a.example:8443"},
		IgnoredFiles: []string{"paperless.conf", "../outside.conf", ".env", "build.gradle/"}}
	_, said, policy, cfg := setupOf(t, ws, saved, "")
	if got := openedBy(policy, cfg.let); got != "downloads [maven.stirlingpdf.example], files [], databases []" {
		t.Errorf("opened: %s", got)
	}
	if strings.Count(said, "warning: a remembered host for downloads is left out: ") != 4 {
		t.Errorf("it said:\n%s", said)
	}
}

// In paranoid mode a settings file that is code is read as a secret file, and
// the question doesn't say otherwise.
func TestSetupInParanoidMode(t *testing.T) {
	ws := repository(t, map[string]string{".gitignore": "/local_settings.py\n"}, map[string]string{"local_settings.py": "DEBUG = True\n"})
	for _, paranoid := range []bool{false, true} {
		cfg := Config{Workspace: ws, StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t", Paranoid: paranoid}
		policy, _ := cfg.check()
		q := ""
		d := Deps{Log: io.Discard, Line: func(_ context.Context, s string) string { q = s; return "" }}
		if err := cfg.setup(context.Background(), d, &policy, &Saved{}, func(store.Changed) bool { return false }, false); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(q, "  1  local_settings.py   .gitignore names it") || strings.Contains(q, "it is code") == paranoid {
			t.Errorf("paranoid %v: the question is\n%s", paranoid, q)
		}
	}
}

// The database that the user left closed at the question isn't asked about a
// second time once the proxy has read the files, and the console's line for it stays.
func TestSetupAnswersForTheDatabaseQuestion(t *testing.T) {
	ws, state := askingProject(t)
	book := database.NewBook(database.Config{})
	book.Names([]database.Named{dbAt(database.Postgres, 5432)})
	_, run, hostPort := consoleDocker(t, book)
	var log strings.Builder
	d := Deps{Run: run, Log: &log, Getenv: func(string) string { return "" }, Keys: &memKeys{},
		Line: func(context.Context, string) string { return "" },
		Ask:  func(q string) bool { t.Errorf("asked a second time:\n%s", q); return false }}
	r, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", HostPort: hostPort}, d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Down()
	if want := "The project's files name a database: localhost:5432 (PostgreSQL). To let the sandbox use it, type: allow localhost:5432\n"; !strings.Contains(log.String(), want) {
		t.Errorf("the start said\n%s\nwithout: %s", log.String(), want)
	}
}

// The database that the program uses is the one in the ignored settings file, not the
// one in its template. The question that offers the file offers that database too, as
// in nestjs-realworld-example-app.
func TestSetupAsksAboutTheDatabaseOfAnIgnoredSettingsFile(t *testing.T) {
	config := func(port string) string {
		return "import { defineConfig } from '@mikro-orm/mysql';\n\nexport default defineConfig({\n  host: 'localhost',\n  port: " + port + ",\n  user: 'root',\n  password: '',\n  dbName: 'nestjsrealworld',\n});\n"
	}
	ws := repository(t, map[string]string{
		".gitignore":                      "src/mikro-orm.config.ts\n",
		"src/mikro-orm.config.ts.example": config("3307"),
	}, map[string]string{"src/mikro-orm.config.ts": config("3306")})
	state := filepath.Join(testkit.ShortDir(t), "state")
	s := start(t, ws, state, []string{"y"})
	if len(s.asked) != 1 || !strings.Contains(s.asked[0], "localhost:3306 ") || !strings.Contains(s.asked[0], "in src/mikro-orm.config.ts\n") {
		t.Fatalf("the start asks: %q", s.asked)
	}
	if got, want := s.opened(), "downloads [], files [src/mikro-orm.config.ts], databases [localhost:3307 localhost:3306]"; got != want {
		t.Errorf("the yes opened %s, not %s", got, want)
	}
	// The next day the file is in the sandbox, its database is open, and nobody asks.
	if s = start(t, ws, state, []string{}); s.opened() != "downloads [], files [src/mikro-orm.config.ts], databases [localhost:3307 localhost:3306]" {
		t.Errorf("the next day: %s", s.opened())
	}
}
