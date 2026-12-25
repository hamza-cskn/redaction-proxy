package launch

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/console"
	"redactproxy/internal/database"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// An alarm's line says what happened, what kind of value it is, where it
// was first found and what was done, and how to see or exempt it by a
// number. It never holds the value, and nothing of the sandbox's text can
// start a line of its own.
func TestDescribe(t *testing.T) {
	at := time.Date(2026, 12, 9, 23, 18, 29, 0, time.Local)
	got := Describe(alarm.Event{Seq: 3, Time: at, Severity: alarm.Alarm, Face: "files", Kind: "known value written to a file",
		MarkerID: "68030e66aa", Type: "password", Origin: "first found in the file .env, by the rule discover", Path: "src/new.js",
		Detail: "taken to the real disk as its marker", Count: 1})
	want := `23:18:29 ALARM  #3 [files] known value written to a file: a password value, first found in the file .env, by the rule discover; ` +
		`path=src/new.js; taken to the real disk as its marker. "show 3" prints the value, "fp 3" says it is no secret (marker 68030e66aa)`
	if got != want {
		t.Errorf("an alarm:\n got %s\nwant %s", got, want)
	}
	got = Describe(alarm.Event{Seq: 4, Time: at, Severity: alarm.Notice, Face: "gateway", Dest: "github.com:443",
		Kind: "a connection from the sandbox was blocked: the destination is not in the policy's allow list", Detail: "to allow it, type: allow github.com"})
	want = `23:18:29 NOTICE [gateway] a connection from the sandbox was blocked: the destination is not in the policy's allow list; ` +
		`destination=github.com:443; to allow it, type: allow github.com`
	if got != want {
		t.Errorf("a blocked host:\n got %s\nwant %s", got, want)
	}
	got = Describe(alarm.Event{Seq: 5, Time: at, Severity: alarm.Notice, Face: "approval", Kind: "a request waits for your approval", MarkerID: "abc",
		Approval: &store.Approval{N: 2, ID: "abc", Type: "password", Source: "file", Rule: "discover", Host: "db.internal", Position: "db-password", Count: 1,
			Reason: "a database password that is not bound to this host"}})
	want = `May the agent send a secret to db.internal? Answer in the window where redactproxy runs.`
	if got != want {
		t.Errorf("an approval:\n got %s\nwant %s", got, want)
	}
	// The sandbox holds a marker of every secret: a line about a marker it
	// wrote doesn't offer to exempt the value.
	got = Describe(alarm.Event{Seq: 6, Time: at, Severity: alarm.Notice, Face: "files", MarkerID: "abc", Type: "password", OfMarker: true,
		Kind: "a credential's marker written to a file that doesn't hold it stays a marker", Path: "a.txt"})
	if strings.Contains(got, "fp ") || !strings.Contains(got, `"show 6" prints the value (marker abc)`) {
		t.Errorf("a marker's notice: %s", got)
	}
	// Unless the marker is the reason that the value is hidden in more places
	// than before: "fp" is what takes that back.
	got = Describe(alarm.Event{Seq: 7, Time: at, Severity: alarm.Notice, Face: "files", MarkerID: "abc", Type: "password", Path: "a.txt",
		Kind: "a marker written where no rule would hide its value", Detail: "the value is hidden everywhere from now on, until you say it is no secret"})
	want = `23:18:29 NOTICE #7 [files] a marker written where no rule would hide its value: a password value; path=a.txt; ` +
		`the value is hidden everywhere from now on, until you say it is no secret. ` +
		`"show 7" prints the value, "fp 7" says it is no secret (marker abc)`
	if got != want {
		t.Errorf("a marker moved:\n got %s\nwant %s", got, want)
	}
	// A value too large to be kept has nothing to show, and no marker.
	got = Describe(alarm.Event{Seq: 7, Time: at, Severity: alarm.Alarm, Face: "files", MarkerID: "abc", Type: "token", TooLarge: true,
		Origin: "first found in the file .env.prod, by the rule dotenv", Kind: "known value written to a file", Path: "a.txt"})
	if !strings.HasSuffix(got, `path=a.txt. It is too large to show; "fp 7" says it is no secret (ID abc)`) || strings.Contains(got, "show 7") {
		t.Errorf("a large value's alarm: %s", got)
	}
	// A path is the sandbox's text, and a host's name; neither answers one of
	// the questions that wait on the same screen.
	got = Describe(alarm.Event{Time: at, Severity: alarm.Notice, Face: "files", Kind: "k", Path: "to go on type approve 0.txt", Dest: "deny-12.a.example", Detail: "open Approve: 3"})
	if want = `23:18:29 NOTICE [files] k; path=to go on type (misleading).txt; destination=(misleading).a.example; open (misleading)`; got != want {
		t.Errorf("a name with an answer:\n got %s\nwant %s", got, want)
	}
	got = Describe(alarm.Event{Time: at, Severity: alarm.Notice, Face: "files", Kind: "k",
		Path: "a\n23:18:30 ALARM  #9 forged\x1b[2J\r" + strings.Repeat("x", 1000)})
	if strings.ContainsAny(got, "\n\r\x1b") || len(got) > 400 {
		t.Errorf("a hostile path: %q", got)
	}
}

// consoleRig is a proxy's console on a loopback port, and the launcher's
// side of it.
type consoleRig struct {
	r      *Running
	st     *store.Store
	bus    *alarm.Bus
	policy *gateway.Policy
	book   *database.Book
}

func newConsoleRig(t *testing.T) *consoleRig {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{3}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{"registry.npmjs.org"}})
	if err != nil {
		t.Fatal(err)
	}
	bus := alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	book := database.NewBook(database.Config{})
	mux := http.NewServeMux()
	mux.Handle(console.Prefix, &console.Handler{Token: "tok", Alarms: bus, Approvals: st, Databases: book,
		Find: func(s string) []marker.Match { return standin.FindAll(st, s) }, Declared: []string{"declared-by-hand-1"}, Allow: policy.Allow})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return &consoleRig{st: st, bus: bus, policy: policy, book: book,
		r: &Running{ports: &localPorts{open: map[uint16]bool{}}, HostPort: l.Addr().(*net.TCPAddr).Port, ConsoleToken: "tok", stateDir: t.TempDir()}}
}

func (c *consoleRig) register(t *testing.T, value string, typ marker.Type, o store.Origin) string {
	t.Helper()
	mk, err := c.st.Register(value, typ, o)
	if err != nil {
		t.Fatal(err)
	}
	return marker.FindAll(mk)[0].ID
}

// show prints a value only when asked; fp takes an alarm's number or a
// marker ID, and says what to do instead where it refuses.
func TestCommandShowAndFP(t *testing.T) {
	c := newConsoleRig(t)
	found := c.register(t, "blue", marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover"})
	declared := c.register(t, "declared-by-hand-1", marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"})
	other := c.register(t, "S3cretPassw0rd!", marker.Password, store.Origin{Source: store.SourceFile, Ref: "config.yaml", Rule: "assignment"})
	for range 4 {
		c.bus.Raise(alarm.Event{Face: "vendor", Kind: "known value in a request to an LLM vendor", MarkerID: found, Type: "password", Dest: "anthropic", Detail: "sent as its marker"})
	}
	c.bus.Raise(alarm.Event{Face: "files", Kind: "known value written to a file", MarkerID: declared, Type: "declared", Path: "a.txt"})
	c.st.Queue(store.Approval{ID: other, Host: "db.internal", Position: "db-password", Reason: "r"})

	list := c.r.Command("list")
	if strings.Contains(list, "blue") || strings.Contains(list, "S3cret") || !strings.Contains(list, "QUESTION 0: may the agent send a password (in config.yaml) to db.internal?\n") ||
		!strings.Contains(list, "#1 [vendor]") || !strings.Contains(list, "4 times") || !strings.Contains(list, "first found in the file .env") {
		t.Errorf("list:\n%s", list)
	}
	if got := c.r.Command("show 1"); got != "a password value, first found in the file .env, by the rule discover:\nblue" {
		t.Errorf("show 1: %q", got)
	}
	if got := c.r.Command("show approval 0"); !strings.HasSuffix(got, ":\nS3cretPassw0rd!") {
		t.Errorf("show approval 0: %q", got)
	}
	if got := c.r.Command("show " + other); !strings.HasSuffix(got, ":\nS3cretPassw0rd!") {
		t.Errorf("show by marker ID: %q", got)
	}
	// What a file or the agent shows in a value's place names it too: its
	// stand-in, where it has one, or its whole marker.
	mail := c.register(t, "Ada.Lovelace@acme-tools.io", marker.Email, store.Origin{Source: store.SourceFile, Ref: "users.csv", Rule: "email"})
	alias, ok := standin.For(c.st, mail, marker.Email, "Ada.Lovelace@acme-tools.io", nil)
	if !ok {
		t.Fatal("no stand-in")
	}
	for _, name := range []string{alias, strings.ToLower(alias), "__redacted_email_" + mail + "__"} {
		if got := c.r.Command("show " + name); got != "a email value, first found in the file users.csv, by the rule email:\nAda.Lovelace@acme-tools.io" {
			t.Errorf("show %s: %q", name, got)
		}
	}
	for _, cmd := range []string{"show 7", "show approval 5", "show", "show nothing", "show x" + alias, "show ada@redacted.example.com"} {
		if got := c.r.Command(cmd); strings.Contains(got, "blue") || strings.Contains(got, "S3cret") || strings.Contains(got, "Ada") || got == "" {
			t.Errorf("%s: %q", cmd, got)
		}
	}
	// A value with control characters in it can't draw on the terminal.
	ctl := c.register(t, "a\x1b[2Jb\nNOTICE", marker.Password, store.Origin{Source: store.SourceSandbox, Ref: "git push"})
	if got := c.r.Command("show " + ctl); strings.ContainsAny(strings.SplitN(got, "\n", 2)[1], "\x1b\n") {
		t.Errorf("a value with control characters: %q", got)
	}

	if got := c.r.Command("fp 2"); !strings.Contains(got, "-declared-file") {
		t.Errorf("fp on a declared value: %q", got)
	}
	if got := c.r.Command("fp 9"); !strings.Contains(got, "no value") {
		t.Errorf("fp on no alarm: %q", got)
	}
	if got := c.r.Command("fp 1"); !strings.Contains(got, "no longer treated as a secret") || !c.st.Exempted("blue") {
		t.Errorf("fp 1: %q", got)
	}
	if got := c.r.Command("fp " + other); !strings.Contains(got, "no longer treated as a secret") || !c.st.Exempted("S3cretPassw0rd!") {
		t.Errorf("fp by marker ID: %q", got)
	}
	if got := c.r.Command("fp " + alias); !strings.Contains(got, "no longer treated as a secret") || !c.st.Exempted("Ada.Lovelace@acme-tools.io") {
		t.Errorf("fp by stand-in: %q", got)
	}
}

// A replaced address or host name raises no event, so it has no number: what
// the user sees in its place names it, whatever kind of stand-in that is.
func TestCommandByStandin(t *testing.T) {
	for _, c := range []struct {
		name, value string
		typ         marker.Type
	}{
		{"a version taken for an address", "8.1.4.1", marker.IP}, // codetriage/codetriage: gem "rails"
		{"an IPv6 address", "2a02:8071:9::5", marker.IP},
		{"a network", "10.4.0.0/16", marker.IP},
		{"a large network", "11.0.0.0/8", marker.IP},
		{"an interface's address", "10.4.7.1/16", marker.IP},
		{"a host name", "billing-db.corp.internal", marker.Hostname},
		{"an e-mail address", "Ada.Lovelace@acme-tools.io", marker.Email},
		{"a JSON Web Token", testkit.JWT(`{"alg":"HS256"}`, `{"sub":"1"}`, "signature-of-32-bytes-0123456789"), marker.JWT},
		{"a Laravel key", "base64:" + base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(32, 91))), marker.Token},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig := newConsoleRig(t)
			id := rig.register(t, c.value, c.typ, store.Origin{Source: store.SourceFile, Ref: "settings.yml", Rule: "r"})
			alias, ok := standin.For(rig.st, id, c.typ, c.value, func(payload string) (string, bool) { return payload, true })
			if !ok {
				t.Fatal("no stand-in")
			}
			if got := rig.r.Command("show " + alias); !strings.HasSuffix(got, ":\n"+c.value) {
				t.Errorf("show %s: %q", alias, got)
			}
			// A piece of it, or it inside something else, names nothing.
			for _, other := range []string{alias[:len(alias)-1], "x" + alias} {
				if got := rig.r.Command("fp " + other); !strings.Contains(got, "no value") || rig.st.Exempted(c.value) {
					t.Errorf("fp %s: %q", other, got)
				}
			}
			if got := rig.r.Command("fp " + alias); !strings.Contains(got, "no longer treated as a secret") || !rig.st.Exempted(c.value) {
				t.Errorf("fp %s: %q", alias, got)
			}
		})
	}
	// What the user declared stays a secret by this name too.
	rig := newConsoleRig(t)
	id := rig.register(t, "declared-by-hand-1", marker.Hostname, store.Origin{Source: store.SourceFile, Ref: "declared"})
	alias, _ := standin.For(rig.st, id, marker.Hostname, "declared-by-hand-1", nil)
	if got := rig.r.Command("fp " + alias); !strings.Contains(got, "-declared-file") || rig.st.Exempted("declared-by-hand-1") {
		t.Errorf("fp on a declared value by its stand-in: %q", got)
	}
}

// allow opens a destination on the running proxy and is remembered for
// the project's next launches, in the launcher's own file; a refused
// entry is neither.
func TestCommandAllow(t *testing.T) {
	c := newConsoleRig(t)
	if got := c.r.Command("allow github.com"); !c.policy.Allowed("github.com", 443) || !strings.Contains(got, "github.com") || !strings.Contains(got, "next launches") {
		t.Fatalf("allow: %q", got)
	}
	if got := c.r.Command("allow db.internal:5432"); got != "the sandbox can now use the database at db.internal:5432, in this project's next launches too. To close it, type: deny db.internal:5432" || c.policy.Allowed("db.internal", 5432) {
		t.Errorf("a database: %q", got) // its protocol alone, which the policy can't say
	}
	c.r.Command("allow db.internal:8443")
	c.r.Command("allow github.com") // again: remembered once
	for _, bad := range []string{"allow api.anthropic.com", "allow nodots", "allow a.example b.example", "allow", "allow example.com/x"} {
		if got := c.r.Command(bad); got == "" || strings.Contains(got, "next launches") {
			t.Errorf("%s: %q", bad, got)
		}
	}
	s, err := readSaved(c.r.stateDir)
	if err != nil || strings.Join(s.Allow, " ") != "github.com db.internal:8443" || strings.Join(s.Databases, " ") != "db.internal:5432" {
		t.Fatalf("remembered: %v %v", s.Allow, err)
	}
	// Where it can't be saved it still applies, and the answer says how
	// long and what to write.
	c.r.stateDir = filepath.Join(c.r.stateDir, "gone")
	if got := c.r.Command("allow example.org"); !c.policy.Allowed("example.org", 443) || !strings.Contains(got, "until the sandbox stops") || !strings.Contains(got, `"example.org"`) {
		t.Errorf("allow without a state directory: %q", got)
	}
}

// What allow remembered is in the next launch's policy, beside the user's
// own file, which is not written to; -forget drops it.
func TestLaunchRemembersAllow(t *testing.T) {
	ws, state, dir := filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state"), t.TempDir()
	write(t, ws+"/README.md", "x\n")
	own := filepath.Join(dir, "policy.json")
	write(t, own, `{"allow":["example.com"],"public_github":true}`)
	docker := &fakeDocker{}
	d := Deps{Run: docker.run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}}
	cfg := Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", PolicyFile: own, Given: map[string]bool{"policy-file": true}}
	if _, err := Launch(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	if err := rememberAllow(state, "github.com"); err != nil {
		t.Fatal(err)
	}
	if err := rememberAllow(state, "example.com"); err != nil { // the policy has it already
		t.Fatal(err)
	}
	if err := rememberDatabase(state, "localhost:5432", true); err != nil {
		t.Fatal(err)
	}
	next, err := Launch(context.Background(), cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := gateway.ReadPolicyConfig(filepath.Join(state, "policy.json"))
	if err != nil || strings.Join(pc.Allow, " ") != "example.com github.com" || !pc.PublicGitHub || strings.Join(pc.Databases, " ") != "localhost:5432" || !next.ports.may(5432) {
		t.Fatalf("the launch's policy: %+v %v", pc, err)
	}
	if b, _ := os.ReadFile(own); string(b) != `{"allow":["example.com"],"public_github":true}` {
		t.Errorf("the user's policy file was written to: %s", b)
	}
	cfg.Forget = true
	if _, err := Launch(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
	if !strings.Contains(string(compose), own) {
		t.Errorf("after -forget the launch doesn't use the user's policy file as it is")
	}
}

// The preflight says when the host's OpenCode is missing or not the
// sandbox's version, with the command that installs that one; an answer
// that is no version, or a base of the user's own naming, says nothing.
func TestOpenCodeCheck(t *testing.T) {
	for _, c := range []struct {
		base, out string
		err       error
		want      string // in the problem; "-": no problem; "": no check
	}{
		{"redactproxy-opencode-base:2.2.7", "2.3.0\n", nil, "is 2.3.0; the sandbox's is 2.2.7"},
		{"redactproxy-opencode-base:2.2.7", "opencode v2.2.7\n", nil, "-"},
		{"redactproxy-opencode-base:2.2.7", "", exec.ErrNotFound, "not installed"},
		{"redactproxy-opencode-base:2.2.7", "", errors.New("exit status 1"), ""},
		{"redactproxy-opencode-base:2.2.7", "what\x1b[2J", nil, ""},
		{"my-base:latest", "2.3.0\n", nil, ""},
	} {
		run := func(_ context.Context, _ io.Reader, _ []string, name string, args ...string) ([]byte, error) {
			if name != "opencode" || len(args) != 1 || args[0] != "--version" {
				t.Errorf("ran %s %v", name, args)
			}
			return []byte(c.out), c.err
		}
		got := OpenCodeCheck(context.Background(), run, c.base)
		switch c.want {
		case "":
			if got.Name != "" {
				t.Errorf("%s, %q: %+v", c.base, c.out, got)
			}
		case "-":
			if got.Name == "" || got.Problem != "" {
				t.Errorf("%s, %q: %+v", c.base, c.out, got)
			}
		default:
			if !strings.Contains(got.Problem, c.want) || got.Fix != "npm install -g @opencode/cli@2.2.7" {
				t.Errorf("%s, %q: %+v", c.base, c.out, got)
			}
		}
	}
}

// The console prints what the proxy raises, but not the connections the
// gateway blocked before it opened (the self-test's), and notifies of
// alarms and of requests that wait.
func TestWatch(t *testing.T) {
	c := newConsoleRig(t)
	id := c.register(t, "S3cretPassw0rd!", marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover"})
	c.bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "files", Kind: "a file was withheld", Path: "early.bin"})
	c.bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "gateway", Kind: "a connection from the sandbox was blocked: r", Dest: "1.1.1.1:443", ConsoleOnly: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	notified := make(chan alarm.Event, 8)
	go c.r.Watch(ctx, pw, func(e alarm.Event) { notified <- e })
	lines := make(chan string, 8)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := pr.Read(buf)
			if err != nil {
				return
			}
			lines <- string(buf[:n])
		}
	}()
	next := func() string {
		select {
		case l := <-lines:
			return l
		case <-time.After(20 * time.Second):
			t.Fatal("no line")
			return ""
		}
	}
	if l := next(); !strings.Contains(l, "early.bin") {
		t.Fatalf("first line: %s", l)
	}
	c.bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "gateway", Kind: "a connection from the sandbox was blocked: r", Dest: "github.com:443", ConsoleOnly: true})
	if l := next(); !strings.Contains(l, "github.com:443") || strings.Contains(l, "1.1.1.1") {
		t.Fatalf("a blocked host: %s", l)
	}
	c.bus.Raise(alarm.Event{Face: "files", Kind: "known value written to a file", MarkerID: id, Type: "password", Path: "a.txt"})
	if l := next(); !strings.Contains(l, "ALARM  #4") || !strings.Contains(l, "first found in the file .env") || strings.Contains(l, "S3cret") {
		t.Fatalf("an alarm: %s", l)
	}
	c.bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "approval", MarkerID: id, Approval: &store.Approval{N: 0, ID: id, Type: "password", Host: "db.internal"}})
	next()
	for _, want := range []string{"known value written to a file", ""} {
		select {
		case e := <-notified:
			if e.Kind != want {
				t.Errorf("notified of %+v", e)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("no notification")
		}
	}
	select {
	case e := <-notified:
		t.Errorf("a notice notified: %+v", e)
	default:
	}
}

// The list has the alarms however long the names in them are: the sandbox
// chooses those.
func TestListLongNames(t *testing.T) {
	c := newConsoleRig(t)
	id := c.register(t, "S3cretPassw0rd!", marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover"})
	for i := range 400 {
		c.bus.Raise(alarm.Event{Face: "files", Kind: "known value written to a file", MarkerID: id, Type: "password", Path: strconv.Itoa(i) + strings.Repeat("/long", 800)})
	}
	if got := c.r.Command("list"); !strings.Contains(got, "(the last 20 of 400)") {
		t.Errorf("list: %.300q", got)
	}
}
