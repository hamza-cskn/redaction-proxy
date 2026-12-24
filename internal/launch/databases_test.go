package launch

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	free, hostPort := listen()
	free.Close()

	ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(testkit.ShortDir(t), "state")
	write(t, ws+"/README.md", "x\n")
	docker := &fakeDocker{}
	computer := database.Computer{Socket: filepath.Join(state, database.Socket), Net: (&net.Dialer{}).DialContext}
	run := func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if token := ""; strings.Contains(strings.Join(args, " "), " up ") {
			for _, e := range env {
				if v, ok := strings.CutPrefix(e, ConsoleTokenEnv+"="); ok {
					token = v
				}
			}
			st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{3}, 32), "c1")
			if err != nil {
				t.Fatal(err)
			}
			book := database.NewBook(database.Config{Dial: computer.Dial})
			book.Names([]database.Named{dbAt(database.Postgres, db)})
			mux := http.NewServeMux()
			mux.Handle(console.Prefix, &console.Handler{Token: token, Approvals: st, Databases: book, Allow: func(string) error { return nil },
				Alarms: alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})})
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", hostPort))
			if err != nil {
				t.Skip("the port was taken meanwhile")
			}
			t.Cleanup(func() { l.Close() })
			go http.Serve(l, mux)
		}
		return docker.run(ctx, stdin, env, name, args...)
	}
	var log strings.Builder
	r, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", HostPort: int(hostPort)},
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
