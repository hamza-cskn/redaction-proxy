package launch

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/console"
	"redactproxy/internal/database"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func dbAt(kind database.Kind, port uint16) database.Named {
	return database.Named{Address: database.Address{Host: database.Local, Port: port}, Kind: kind}
}

// A launch says which databases the files name, and as long as it runs the proxy reaches
// those that are open on this computer, by way of the state directory. The proxy here is a
// console with a book, in place of the container that docker starts.
func TestLaunchLeadsToThisComputersDatabases(t *testing.T) {
	listen := func() (net.Listener, uint16) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l, uint16(l.Addr().(*net.TCPAddr).Port)
	}
	server := func() uint16 {
		l, port := listen()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				fmt.Fprintln(c, port)
				c.Close()
			}
		}()
		return port
	}
	db, other := server(), server() // the other one no file names

	ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(testkit.ShortDir(t), "state")
	write(t, ws+"/README.md", "x\n")
	computer := database.Computer{Socket: filepath.Join(state, database.Socket), Net: (&net.Dialer{}).DialContext}
	book := database.NewBook(database.Config{Dial: computer.Dial})
	book.Names([]database.Named{dbAt(database.Postgres, db)})
	docker, run, hostPort := consoleDocker(t, book)
	var log strings.Builder
	r, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", HostPort: hostPort},
		Deps{Run: run, Log: &log, Getenv: func(string) string { return "" }, Keys: &memKeys{}})
	if err != nil {
		t.Fatal(err)
	}
	entry := fmt.Sprintf("localhost:%d", db)
	if want := "The project's files name a database: " + entry + " (PostgreSQL). To let the sandbox use it, type: allow " + entry + "\n"; !strings.Contains(log.String(), want) {
		t.Errorf("the launch said\n%s\nwithout: %s", log.String(), want)
	}
	if all := strings.Join(docker.cmds, "\n"); !strings.Contains(all, " exec -d -T sandbox redactproxy-selftest databases") {
		t.Errorf("nothing has the databases in the sandbox:\n%s", all)
	}
	compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
	for _, flag := range []string{"-databases-socket=" + stateMount + "/" + database.Socket, fmt.Sprintf("-published-port=%d", hostPort)} {
		if !strings.Contains(string(compose), `"`+flag+`"`) {
			t.Errorf("the proxy runs without %s", flag)
		}
	}

	reach := func(port uint16) string {
		c, err := computer.Dial(context.Background(), port)
		if err != nil {
			return "refused"
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line)
	}
	for _, step := range []struct{ typed, answer, db string }{
		{"", "", "refused"},
		{"allow " + entry, "the sandbox can now use the database at " + entry + ", in this project's next launches too. To close it, type: deny " + entry + ". If it doesn't run yet, start it now", fmt.Sprint(db)},
		{"deny " + entry, "the sandbox can't use the database at " + entry + " any more. To open it again, type: allow " + entry, "refused"},
		{"allow " + entry, "", fmt.Sprint(db)},
	} {
		if got := r.Command(step.typed); step.answer != "" && got != step.answer {
			t.Errorf("%s: %q, want %q", step.typed, got, step.answer)
		}
		if got := reach(db); got != step.db {
			t.Errorf("after %q the proxy gets %q there, want %q", step.typed, got, step.db)
		}
		if got := reach(other); got != "refused" {
			t.Errorf("after %q the proxy reaches a port that isn't open: %q", step.typed, got)
		}
	}
	if s, err := readSaved(state); err != nil || len(s.Allow) != 0 || strings.Join(s.Databases, " ") != entry {
		t.Errorf("remembered: %v, databases %v, %v", s.Allow, s.Databases, err)
	}
	if err := r.Down(); err != nil {
		t.Fatal(err)
	}
	if exists(computer.Socket) {
		t.Error("the way to this computer outlives the sandbox")
	}
}

// Docker's name for this computer is given to the proxy only where Docker answers for it.
// Elsewhere whoever has the network's DNS would say where the password goes.
func TestProxyHasDockersNameOnlyInAVirtualMachine(t *testing.T) {
	for _, c := range []struct {
		on     Machine
		docker string
		err    error
		want   bool
	}{
		{mac, "", nil, true},
		{ubuntu, "Ubuntu 24.04.3 LTS\n", nil, false},
		{ubuntu, "Docker Desktop\n", nil, true},
		{wsl, "Docker Desktop\n", nil, true},
		{ubuntu, "", io.ErrUnexpectedEOF, false},
	} {
		ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state")
		write(t, ws+"/README.md", "x\n")
		docker := &fakeDocker{}
		run := func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
			if strings.Join(args, " ") == "info --format {{.OperatingSystem}}" {
				return []byte(c.docker), c.err
			}
			return docker.run(ctx, stdin, env, name, args...)
		}
		r, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
			Deps{Run: run, Log: io.Discard, Machine: c.on, Getenv: func(string) string { return "" }, Keys: &memKeys{}})
		if err != nil {
			t.Fatal(err)
		}
		compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
		if got := strings.Contains(string(compose), `"-databases-host=host.docker.internal"`); got != c.want {
			t.Errorf("%s, Docker is %q: the proxy has the name: %v, want %v", c.on.OS, c.docker, got, c.want)
		}
		r.Down()
	}
}

// The launcher's socket leads nowhere from a virtual machine, and Docker's name does: that
// there is no socket (macOS has no room for a long path) is no trouble there.
func TestNoSocketIsNoTroubleInAVirtualMachine(t *testing.T) {
	for _, on := range []Machine{mac, ubuntu} {
		ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state")
		write(t, ws+"/README.md", "x\n")
		write(t, filepath.Join(state, database.Socket, "in", "the way"), "x\n")
		var log strings.Builder
		r, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
			Deps{Run: (&fakeDocker{}).run, Log: &log, Machine: on, Getenv: func(string) string { return "" }, Keys: &memKeys{}})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(log.String(), "can't use the databases on this computer"); got != (on.OS == "linux") {
			t.Errorf("%s: warned: %v\n%s", on.OS, got, log.String())
		}
		r.Down()
	}
}

// A launch that fails leaves no way to this computer behind.
func TestFailedLaunchClosesTheRelay(t *testing.T) {
	ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(testkit.ShortDir(t), "state")
	write(t, ws+"/README.md", "x\n")
	docker := &fakeDocker{}
	run := func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), " run --rm --no-deps -T routes") {
			if !exists(filepath.Join(state, database.Socket)) {
				t.Error("the proxy started, and nothing leads to this computer's databases")
			}
			return []byte("no"), io.ErrUnexpectedEOF
		}
		return docker.run(ctx, stdin, env, name, args...)
	}
	if _, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
		Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}}); err == nil {
		t.Fatal("it was to fail")
	}
	if exists(filepath.Join(state, database.Socket)) {
		t.Error("the socket is still there")
	}
}

// What the user reads at the start: a line for each, and no more than a few.
func TestSayDatabases(t *testing.T) {
	at := func(port uint16, s database.State) database.State {
		s.Named = dbAt(database.Postgres, port)
		return s
	}
	var many []database.State
	for i := range uint16(7) {
		many = append(many, at(5432+i, database.State{Open: true, Up: true}))
	}
	const open = "The sandbox can use the database at "
	for _, c := range []struct {
		all  []database.State
		want string
	}{
		{nil, ""},
		{many[:1], open + "localhost:5432. To close it, type: deny localhost:5432\n"},
		{[]database.State{at(5432, database.State{Open: true})}, open + "localhost:5432. Nothing answers there now: start it when you need it. To close it, type: deny localhost:5432\n"},
		{[]database.State{at(5432, database.State{})}, "The project's files name a database: localhost:5432 (PostgreSQL). To let the sandbox use it, type: allow localhost:5432\n"},
		{[]database.State{{Named: database.Named{Address: database.Address{Host: "db.dev.corp", Port: 5432}, Kind: database.Postgres}}},
			"The project's files name a database on another computer: db.dev.corp:5432 (PostgreSQL). To let the sandbox use it, type: allow db.dev.corp:5432\n"},
		// This computer's come first.
		{[]database.State{{Named: database.Named{Address: database.Address{Host: "db.dev.corp", Port: 3306}}, Open: true}, many[0]},
			open + "localhost:5432. To close it, type: deny localhost:5432\n" + open + "db.dev.corp:3306. To close it, type: deny db.dev.corp:3306\n"},
	} {
		var b strings.Builder
		if sayDatabases(&b, c.all); b.String() != c.want {
			t.Errorf("got  %swant %s", b.String(), c.want)
		}
	}
	var b strings.Builder
	sayDatabases(&b, many)
	if lines := strings.Split(strings.TrimSpace(b.String()), "\n"); len(lines) != atStart+1 || lines[atStart] != "There are 2 more. To see them all, type: databases" {
		t.Errorf("seven of them:\n%s", b.String())
	}
}

// The databases on this computer are one question at the project's first launch, which says
// what the files name and which file does. A yes is "allow", typed; anything else opens
// nothing. One on a server, or one that is open, is no question.
func TestAskDatabases(t *testing.T) {
	remote := database.Named{Address: database.Address{Host: "db.dev.corp", Port: 5432}, Kind: database.Postgres, File: ".env"}
	pg, redis := dbAt(database.Postgres, 5432), dbAt(database.Redis, 6379)
	pg.File, redis.File = ".env", "app/\x1b[2Japprove 0.yml"
	for _, c := range []struct {
		name   string
		named  []database.Named
		open   string
		nobody bool
		yes    bool
		asks   []string // what the question has; none: it isn't put
		opens  string
		says   string // on the console after it
	}{
		{name: "yes", named: []database.Named{pg}, yes: true, opens: "localhost:5432", says: "the sandbox can now use the database at localhost:5432, in this project's next launches too",
			asks: []string{"files name a database on your computer:\n  localhost:5432 (PostgreSQL), in .env\n", "say no"}},
		{name: "no", named: []database.Named{pg}, asks: []string{"localhost:5432"}, says: "localhost:5432 stays closed. If the app needs it after all, type: allow localhost:5432\n"},
		{name: "two, one question", named: []database.Named{pg, redis}, yes: true, opens: "localhost:5432 localhost:6379", says: "localhost:6379",
			asks: []string{"name databases on", "  localhost:5432 (PostgreSQL), in .env\n  localhost:6379 (Redis), in app/?[2J(misleading).yml\n"}},
		{name: "a server stays typed", named: []database.Named{remote}, yes: true, says: "on another computer: db.dev.corp:5432 (PostgreSQL). To let the sandbox use it, type: allow db.dev.corp:5432"},
		{name: "a server beside it", named: []database.Named{remote, pg}, yes: true, asks: []string{"localhost:5432"}, opens: "localhost:5432", says: "type: allow db.dev.corp:5432"},
		{name: "open already", named: []database.Named{pg}, open: "localhost:5432", yes: true, says: "To close it, type: deny localhost:5432"},
		{name: "nobody there", named: []database.Named{pg}, nobody: true, yes: true, says: "To let the sandbox use it, type: allow localhost:5432"},
		{name: "later launches name none", yes: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig := newConsoleRig(t)
			rig.book.Names(c.named)
			rig.book.Allow(c.open)
			var asked []string
			var log strings.Builder
			d := Deps{Log: &log, Ask: func(q string) bool { asked = append(asked, q); return c.yes }}
			if c.nobody {
				d.Ask = nil
			}
			all, err := rig.r.databases()
			if err != nil {
				t.Fatal(err)
			}
			rest, err := rig.r.askDatabases(context.Background(), d, all, closedHere(all))
			if err != nil {
				t.Fatal(err)
			}
			sayDatabases(&log, rest)
			if len(asked) != min(1, len(c.asks)) {
				t.Fatalf("asked %q", asked)
			}
			for _, want := range c.asks {
				if !strings.Contains(asked[0], want) || strings.Contains(asked[0], "corp") {
					t.Errorf("the question is\n%s\nwithout %q", asked[0], want)
				}
			}
			s, err := readSaved(rig.r.stateDir)
			if err != nil || strings.Join(s.Databases, " ") != c.opens {
				t.Errorf("remembered %q, want %q, %v", s.Databases, c.opens, err)
			}
			for _, p := range []uint16{5432, 6379} {
				if want := strings.Contains(c.opens, fmt.Sprint(p)); rig.r.ports.may(p) != want {
					t.Errorf("the way to %d is open: %v", p, !want)
				}
			}
			if !strings.Contains(log.String(), c.says) || c.says == "" && log.Len() > 0 {
				t.Errorf("the console says\n%s\nwithout %q", log.String(), c.says)
			}
		})
	}
}

// The question is put until the user has answered it, over launches that nobody watched,
// that failed or that ended at it, and never again after that. The proxy says what the files
// name at its first start only, as it does in life.
func TestAskDatabasesOnce(t *testing.T) {
	const entry = "localhost:5432"
	type start struct {
		at     string // what the user does: "yes", "no", "Ctrl-C" at the question, "nobody" is there, the start "fails", or types "allow" later
		asked  bool
		opened bool // after it
	}
	for name, starts := range map[string][]start{
		"yes":                       {{"yes", true, true}, {"no", false, true}},
		"no":                        {{"no", true, false}, {"yes", false, false}},
		"Ctrl-C":                    {{"Ctrl-C", true, false}, {"Ctrl-C", true, false}, {"yes", true, true}, {"no", false, true}},
		"nobody, then somebody":     {{"nobody", false, false}, {"nobody", false, false}, {"no", true, false}, {"yes", false, false}},
		"a start that fails":        {{"fails", false, false}, {"yes", true, true}},
		"typed before it was asked": {{"nobody, allow", false, true}, {"nobody, deny", false, false}, {"yes", false, false}},
	} {
		t.Run(name, func(t *testing.T) {
			ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(testkit.ShortDir(t), "state")
			write(t, ws+"/README.md", "x\n")
			keys := &memKeys{}
			for i, s := range starts {
				pg := dbAt(database.Postgres, 5432)
				pg.File = ".env"
				book := database.NewBook(database.Config{Open: savedDatabases(t, state)})
				if i == 0 {
					book.Names([]database.Named{pg})
				}
				docker, run, port := consoleDocker(t, book)
				ctx, cancel := context.WithCancel(context.Background())
				asked := 0
				d := Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: keys, Ask: func(q string) bool {
					if !strings.Contains(q, entry) {
						t.Errorf("start %d asks %q", i, q)
					}
					if asked++; s.at == "Ctrl-C" {
						cancel()
					}
					return s.at == "yes"
				}}
				if strings.HasPrefix(s.at, "nobody") {
					d.Ask = nil
				}
				if s.at == "fails" {
					d.Run = func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
						if strings.Contains(strings.Join(args, " "), " -T routes") {
							return []byte("no"), io.ErrUnexpectedEOF
						}
						return run(ctx, in, env, name, args...)
					}
				}
				r, err := Launch(ctx, Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", HostPort: port}, d)
				cancel()
				switch {
				case s.at == "Ctrl-C":
					if !errors.Is(err, ErrStopped) || !strings.Contains(strings.Join(docker.cmds, "\n"), " down") || exists(filepath.Join(state, database.Socket)) {
						t.Errorf("start %d ended with %v, and left something running", i, err)
					}
				case s.at == "fails":
					if err == nil {
						t.Fatal("it was to fail")
					}
				case err != nil:
					t.Fatal(err)
				default:
					if _, typed, ok := strings.Cut(s.at, ", "); ok {
						r.Command(typed + " " + entry)
					}
					r.Down()
				}
				if (asked == 1) != s.asked || asked > 1 {
					t.Errorf("start %d (%s) asked %d times", i, s.at, asked)
				}
				if got := slices.Contains(savedDatabases(t, state), entry); got != s.opened {
					t.Errorf("after start %d (%s) it is open: %v", i, s.at, got)
				}
			}
		})
	}
}

func savedDatabases(t *testing.T, state string) []string {
	t.Helper()
	s, err := readSaved(state)
	if err != nil {
		t.Fatal(err)
	}
	return s.Databases
}

// consoleDocker is a Docker whose proxy is a console with book, on port.
func consoleDocker(t *testing.T, book *database.Book) (docker *fakeDocker, run Runner, port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{3}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	docker = &fakeDocker{}
	return docker, func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), " up ") {
			for _, e := range env {
				if token, ok := strings.CutPrefix(e, ConsoleTokenEnv+"="); ok {
					mux := http.NewServeMux()
					mux.Handle(console.Prefix, &console.Handler{Token: token, Approvals: st, Databases: book, Allow: func(string) error { return nil },
						Alarms: alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})})
					go http.Serve(l, mux)
				}
			}
		}
		return docker.run(ctx, stdin, env, name, args...)
	}, l.Addr().(*net.TCPAddr).Port
}

// More than a screen shows are not asked about: a yes would be to what nobody read.
func TestAskDatabasesFew(t *testing.T) {
	rig := newConsoleRig(t)
	for i := range uint16(atStart + 2) {
		rig.book.Names([]database.Named{dbAt(database.Postgres, 5432+i)})
	}
	all, _ := rig.r.databases()
	rest, _ := rig.r.askDatabases(context.Background(), Deps{Log: io.Discard, Ask: func(q string) bool {
		if n := strings.Count(q, "(PostgreSQL)"); n != atStart {
			t.Errorf("the question names %d", n)
		}
		return true
	}}, all, closedHere(all))
	if s, _ := readSaved(rig.r.stateDir); len(rest) != 2 || len(s.Databases) != atStart {
		t.Errorf("left to tell %v, opened %v", rest, s.Databases)
	}
}

// The console's words for databases, where there is nothing to say yes or no to.
func TestCommandsOnDatabases(t *testing.T) {
	c := newConsoleRig(t)
	if got := c.r.Command("databases"); got != "No database is open to the sandbox. To open one, type: allow HOST:PORT" {
		t.Errorf("none: %q", got)
	}
	for typed, want := range map[string]string{
		"deny localhost:8080":  "not closed: no database is open there",
		"deny db.example:8443": "not closed: no database is open there",
		"allow localhost:2375": "not allowed: the proxy never connects to that address",
	} {
		if got := c.r.Command(typed); got != want {
			t.Errorf("%s: %q, want %q", typed, got, want)
		}
	}
	// A number is a question's, with a sign behind it too.
	if got := c.r.Command("deny 3:"); strings.Contains(got, "not closed") {
		t.Errorf("deny 3: %q", got)
	}
}

// The user's word is the launcher's to keep: it says what the proxy reaches on this computer,
// at the next launch too, and nothing that the proxy says changes it.
func TestLauncherKeepsTheUsersWord(t *testing.T) {
	c := newConsoleRig(t)
	console := uint16(c.r.HostPort)
	c.r.ports.console = console
	may := func() (out []uint16) {
		for _, p := range []uint16{22, 2375, 2376, 5432, 6379, console} {
			if c.r.ports.may(p) {
				out = append(out, p)
			}
		}
		return out
	}
	saved := func() string {
		s, err := readSaved(c.r.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(s.Databases, " ")
	}
	c.book.Names([]database.Named{dbAt(database.Postgres, 5432)}) // a proxy that says it is open changes nothing
	if _, _, err := c.book.Allow("localhost:6379"); err != nil || len(may()) != 0 {
		t.Errorf("the proxy opened %v by itself, %v", may(), err)
	}
	c.r.Command("allow 127.0.0.1:5432")
	c.r.Command("allow localhost:5432") // again: remembered once
	c.r.Command("allow db.dev.corp:5432")
	if fmt.Sprint(may()) != "[5432]" || saved() != "localhost:5432 db.dev.corp:5432" {
		t.Errorf("after allow: ports %v, remembered %q", may(), saved())
	}
	for _, p := range append([]uint16{console}, database.Dockers...) { // of a policy file, say
		c.r.ports.set(fmt.Sprintf("localhost:%d", p), true)
	}
	if fmt.Sprint(may()) != "[5432]" {
		t.Errorf("ports that nobody opens: %v", may())
	}
	if got := c.r.Command("deny localhost:6379"); !strings.Contains(got, "Your policy file opens it at the next launch") {
		t.Errorf("one that no launch remembers: %q", got)
	}
	for _, a := range []string{"localhost:5432", "db.dev.corp:5432"} {
		if got := c.r.Command("deny " + a); !strings.HasPrefix(got, "the sandbox can't use the database at "+a+" any more. To open") || strings.Contains(got, `"uninspected"`) != (a == "db.dev.corp:5432") {
			t.Errorf("deny %s: %q", a, got)
		}
	}
	if len(may()) != 0 || saved() != "" {
		t.Errorf("after deny: ports %v, remembered %q", may(), saved())
	}
	if got := c.r.Command("deny localhost:22"); strings.Contains(got, "uninspected") {
		t.Errorf("no policy leads to this computer: %q", got)
	}

	// A proxy that was taken over answers the user's word with an address of its own.
	taken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"host":"localhost","port":22,"open":true}`))
	}))
	defer taken.Close()
	c.r.HostPort = taken.Listener.Addr().(*net.TCPAddr).Port
	for _, typed := range []string{"allow example.org", "allow localhost:5432", "allow db.dev.corp:22"} {
		if got := c.r.Command(typed); got != "not allowed: the proxy answered for another address" || len(may()) != 0 || saved() != "" {
			t.Errorf("%s: %q, ports %v, remembered %q", typed, got, may(), saved())
		}
	}
}
