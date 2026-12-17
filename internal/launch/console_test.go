package launch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/console"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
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
	want = `23:18:29 NOTICE [approval] waits for your decision: 2: a password value (from file discover) to db.internal in the db-password field, ` +
		`1 time(s): a database password that is not bound to this host. Type "approve 2" or "deny 2" ("show approval 2" prints the value)`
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
	// A path is the sandbox's text.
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
	// numbered are the blocked stand-ins' allow entries, as the gateway
	// keeps them: entry, then the value's ID.
	numbered map[int][2]string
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
	c := &consoleRig{st: st, bus: bus, policy: policy, numbered: map[int][2]string{}}
	numbered := func(n int) (string, string, bool) { v, ok := c.numbered[n]; return v[0], v[1], ok }
	mux := http.NewServeMux()
	mux.Handle(console.Prefix, &console.Handler{Token: "tok", Alarms: bus, Approvals: st, Declared: []string{"declared-by-hand-1"}, Allow: policy.Allow,
		Numbered: numbered})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	c.r = &Running{HostPort: l.Addr().(*net.TCPAddr).Port, ConsoleToken: "tok", stateDir: t.TempDir()}
	return c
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
	if strings.Contains(list, "blue") || strings.Contains(list, "S3cret") || !strings.Contains(list, "0: a password value") ||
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
	for _, cmd := range []string{"show 7", "show approval 5", "show", "show nothing"} {
		if got := c.r.Command(cmd); strings.Contains(got, "blue") || strings.Contains(got, "S3cret") || got == "" {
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
}

// allow opens a destination on the running proxy and is remembered for
// the project's next launches, in the launcher's own file; a refused
// entry is neither.
func TestCommandAllow(t *testing.T) {
	c := newConsoleRig(t)
	if got := c.r.Command("allow github.com"); !c.policy.Allowed("github.com", 443) || !strings.Contains(got, "github.com") || !strings.Contains(got, "next launches") {
		t.Fatalf("allow: %q", got)
	}
	c.r.Command("allow db.internal:5432")
	c.r.Command("allow github.com") // again: remembered once
	for _, bad := range []string{"allow api.anthropic.com", "allow nodots", "allow a.example b.example", "allow", "allow example.com/x"} {
		if got := c.r.Command(bad); got == "" || strings.Contains(got, "next launches") {
			t.Errorf("%s: %q", bad, got)
		}
	}
	s, err := readSaved(c.r.stateDir)
	if err != nil || strings.Join(s.Allow, " ") != "github.com db.internal:5432" {
		t.Fatalf("remembered: %v %v", s.Allow, err)
	}
	// Where it can't be saved it still applies, and the answer says how
	// long and what to write.
	c.r.stateDir = filepath.Join(c.r.stateDir, "gone")
	if got := c.r.Command("allow example.org"); !c.policy.Allowed("example.org", 443) || !strings.Contains(got, "until the sandbox stops") || !strings.Contains(got, `"example.org"`) {
		t.Errorf("allow without a state directory: %q", got)
	}
}

// allow #N allows a blocked stand-in's real entry, which the console was
// told only by number, and remembers it as allow HOST does; show #N prints
// the entry. A number the proxy doesn't keep is refused.
func TestCommandAllowNumbered(t *testing.T) {
	c := newConsoleRig(t)
	id := c.register(t, "db.corp.example", marker.Hostname, store.Origin{Source: store.SourceFile, Ref: ".kube/config"})
	c.numbered[3] = [2]string{"db.corp.example:6443", id}
	if got := c.r.Command("show #3"); !strings.Contains(got, "db.corp.example:6443") || !strings.Contains(got, "first found in the file .kube/config") {
		t.Errorf("show #3: %q", got)
	}
	if got := c.r.Command("allow #3"); !c.policy.Allowed("db.corp.example", 6443) || !strings.Contains(got, "db.corp.example:6443") || !strings.Contains(got, "next launches") {
		t.Fatalf("allow #3: %q", got)
	}
	for _, bad := range []string{"allow #4", "allow #", "allow #x", "show #4", "show #x"} {
		if got := c.r.Command(bad); !strings.Contains(got, "no blocked destination with that number") {
			t.Errorf("%s: %q", bad, got)
		}
	}
	s, err := readSaved(c.r.stateDir)
	if err != nil || strings.Join(s.Allow, " ") != "db.corp.example:6443" {
		t.Fatalf("remembered: %v %v", s.Allow, err)
	}
}

// What allow remembered is in the next launch's policy, beside the user's
// own file, which is not written to; -forget drops it.
func TestLaunchRemembersAllow(t *testing.T) {
	ws, state, dir := filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state"), t.TempDir()
	write(t, ws+"/README.md", "x\n")
	own := filepath.Join(dir, "policy.json")
	write(t, own, `{"allow":["example.com"]}`)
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
	if _, err := Launch(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	pc, err := gateway.ReadPolicyConfig(filepath.Join(state, "policy.json"))
	if err != nil || strings.Join(pc.Allow, " ") != "example.com github.com" {
		t.Fatalf("the launch's policy: %v %v", pc.Allow, err)
	}
	if b, _ := os.ReadFile(own); string(b) != `{"allow":["example.com"]}` {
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

// The launcher says when the host's OpenCode is not the sandbox's version;
// no OpenCode on the host, or an answer that is no version, is no reason
// to stop or to warn.
func TestOpenCodeVersionWarning(t *testing.T) {
	for _, c := range []struct {
		base, out string
		err       error
		want      string
	}{
		{"redactproxy-opencode-base:2.2.7", "2.3.0\n", nil, "2.3.0"},
		{"redactproxy-opencode-base:2.2.7", "opencode v2.2.7\n", nil, ""},
		{"redactproxy-opencode-base:2.2.7", "", errors.New("not found"), ""},
		{"redactproxy-opencode-base:2.2.7", "what\x1b[2J", nil, ""},
		{"my-base:latest", "2.3.0\n", nil, ""},
	} {
		run := func(_ context.Context, _ io.Reader, _ []string, name string, args ...string) ([]byte, error) {
			if name != "opencode" || len(args) != 1 || args[0] != "--version" {
				t.Errorf("ran %s %v", name, args)
			}
			return []byte(c.out), c.err
		}
		got := openCodeWarning(context.Background(), run, c.base)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) || strings.Contains(got, "\x1b") || c.want != "" && !strings.Contains(got, "2.2.7") {
			t.Errorf("%s, %q: %q", c.base, c.out, got)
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
		case <-time.After(5 * time.Second):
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
		case <-time.After(5 * time.Second):
			t.Fatal("no notification")
		}
	}
	select {
	case e := <-notified:
		t.Errorf("a notice notified: %+v", e)
	default:
	}
}
