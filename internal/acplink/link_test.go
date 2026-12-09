package acplink

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// rig is a route in front of a fake bridge, as the proxy and the sandbox
// have them. The bridge's "agent" answers each line with "agent: " and the
// line; the route's relay passes bytes as they are.
type rig struct {
	t      *testing.T
	route  *Route
	addr   string        // the route's
	agents chan net.Conn // the bridge's end of each link, as it opens
	ended  chan string   // "agent" for each link of the bridge's that ended
}

const hostPassword, bridgePassword = "the host command's password", "the sandbox's password"

func newRig(t *testing.T) *rig {
	r := &rig{t: t, agents: make(chan net.Conn, 16), ended: make(chan string, 16)}
	bridge := serve(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if status, reason := asks(req, bridgePassword); status != 0 {
			http.Error(w, reason, status)
			return
		}
		conn, err := take(w)
		if err != nil {
			return
		}
		defer conn.Close()
		r.agents <- conn
		sc := bufio.NewScanner(conn)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			fmt.Fprintf(conn, "agent: %s\n", sc.Text())
		}
		r.ended <- "agent"
	}))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.route = NewRoute(hostPassword, bridge, bridgePassword, func(editor, agent io.ReadWriter) {
		gone := make(chan struct{}, 2)
		go func() { io.Copy(agent, editor); gone <- struct{}{} }()
		go func() { io.Copy(editor, agent); gone <- struct{}{} }()
		<-gone
	}, log)
	mux := http.NewServeMux()
	mux.Handle(Path, r.route)
	r.addr = serve(t, mux)
	return r
}

func serve(t *testing.T, h http.Handler) (addr string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

// editor is a fake editor that has started the host command.
type editor struct {
	t      *testing.T
	in     *io.PipeWriter // the command's standard input
	out    *bufio.Reader  // its standard output
	exited chan error
}

func (r *rig) editor(password, workspace string) *editor {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	e := &editor{t: r.t, in: inW, out: bufio.NewReader(outR), exited: make(chan error, 1)}
	go func() {
		e.exited <- Host(context.Background(), r.addr, password, workspace, inR, outW)
		outW.Close()
	}()
	r.t.Cleanup(func() { inW.Close() })
	return e
}

func (e *editor) say(line string) string {
	e.t.Helper()
	if _, err := io.WriteString(e.in, line+"\n"); err != nil {
		e.t.Fatal(err)
	}
	got, err := e.out.ReadString('\n')
	if err != nil {
		e.t.Fatalf("the editor read %q: %v", got, err)
	}
	return strings.TrimSuffix(got, "\n")
}

func (e *editor) exit() error {
	e.t.Helper()
	select {
	case err := <-e.exited:
		return err
	case <-time.After(5 * time.Second):
		e.t.Fatal("the host command did not end")
		return nil
	}
}

func (r *rig) agentEnded() {
	r.t.Helper()
	select {
	case <-r.ended:
	case <-time.After(5 * time.Second):
		r.t.Fatal("the bridge's link did not end")
	}
}

func TestLink(t *testing.T) {
	r := newRig(t)
	e := r.editor(hostPassword, "/nowhere")
	if got := e.say(`{"id":1}`); got != `agent: {"id":1}` {
		t.Fatalf("the editor got %q", got)
	}
	// A line longer than the command's buffer passes whole.
	long := strings.Repeat("x", 300<<10)
	if got := e.say(long); got != "agent: "+long {
		t.Fatalf("the editor got %d bytes back", len(got))
	}
}

// Each of the three can end: the editor, the agent, the proxy. The other
// two then end too, and only an editor that ends is no error.
func TestThreeDeaths(t *testing.T) {
	t.Run("the editor", func(t *testing.T) {
		r := newRig(t)
		e := r.editor(hostPassword, "/nowhere")
		e.say("hello")
		e.in.Close()
		if err := e.exit(); err != nil {
			t.Errorf("the host command: %v", err)
		}
		r.agentEnded()
	})
	t.Run("the agent", func(t *testing.T) {
		r := newRig(t)
		e := r.editor(hostPassword, "/nowhere")
		e.say("hello")
		(<-r.agents).Close()
		if err := e.exit(); err == nil || !strings.Contains(err.Error(), "ended the connection") {
			t.Errorf("the host command: %v", err)
		}
	})
	t.Run("the proxy", func(t *testing.T) {
		r := newRig(t)
		e := r.editor(hostPassword, "/nowhere")
		e.say("hello")
		r.route.Close()
		if err := e.exit(); err == nil {
			t.Error("the host command ended without an error")
		}
		r.agentEnded()
		// And it opens no other.
		if err := r.editor(hostPassword, "/nowhere").exit(); !refused(err, http.StatusServiceUnavailable) {
			t.Errorf("after Close: %v", err)
		}
	})
}

func refused(err error, status int) bool {
	var r *Refused
	return errors.As(err, &r) && r.Status == status
}

// Who may not connect: one without the password, more editors than the
// route takes, a browser, a request that is no upgrade.
func TestRouteRefuses(t *testing.T) {
	r := newRig(t)
	for _, password := range []string{"", "wrong", bridgePassword, hostPassword + "x"} {
		if err := r.editor(password, "/nowhere").exit(); !refused(err, http.StatusUnauthorized) {
			t.Errorf("password %q: %v", password, err)
		}
	}
	select {
	case <-r.agents:
		t.Fatal("a link without the password reached the bridge")
	default:
	}

	r.route.Max = 2
	first, second := r.editor(hostPassword, "/nowhere"), r.editor(hostPassword, "/nowhere")
	first.say("one")
	second.say("two")
	if err := r.editor(hostPassword, "/nowhere").exit(); !refused(err, http.StatusServiceUnavailable) {
		t.Errorf("a third editor: %v", err)
	}
	// A place is given back.
	first.in.Close()
	first.exit()
	r.agentEnded()
	deadline := time.Now().Add(5 * time.Second)
	for {
		third := r.editor(hostPassword, "/nowhere")
		select {
		case err := <-third.exited:
			if time.Now().After(deadline) {
				t.Fatalf("a third editor, once the first has left: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		case <-time.After(100 * time.Millisecond):
		}
		if got := third.say("three"); got != "agent: three" {
			t.Fatalf("the third editor got %q", got)
		}
		break
	}
	if got := second.say("still"); got != "agent: still" {
		t.Fatalf("the second editor got %q", got)
	}

	// Requests written by hand: each with the right password.
	for name, c := range map[string]struct {
		mod    func(*http.Request)
		status int
	}{
		"no upgrade":          {func(q *http.Request) { q.Header.Del("Upgrade"); q.Header.Del("Connection") }, http.StatusUpgradeRequired},
		"a WebSocket":         {func(q *http.Request) { q.Header.Set("Upgrade", "websocket") }, http.StatusUpgradeRequired},
		"POST":                {func(q *http.Request) { q.Method = http.MethodPost }, http.StatusUpgradeRequired},
		"a page's origin":     {func(q *http.Request) { q.Header.Set("Origin", "http://127.0.0.1:7100") }, http.StatusForbidden},
		"a browser's fetch":   {func(q *http.Request) { q.Header.Set("Sec-Fetch-Site", "same-origin") }, http.StatusForbidden},
		"another host's name": {func(q *http.Request) { q.Host = "rebind.example:7100" }, http.StatusForbidden},
		"a host without port": {func(q *http.Request) { q.Host = "evil.example" }, http.StatusForbidden},
		"the password in the query": {func(q *http.Request) {
			q.Header.Del("Authorization")
			q.URL.RawQuery = "password=" + strings.ReplaceAll(hostPassword, " ", "+")
		}, http.StatusUnauthorized},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+r.addr+Path, nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", protocol)
		req.Header.Set("Authorization", "Bearer "+hostPassword)
		c.mod(req)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, c.status)
		}
	}
}

// The bridge that does not answer, or has another password, is an error
// the editor's side can read; the editor's connection is not upgraded.
func TestBridgeDoesNotAnswer(t *testing.T) {
	r := newRig(t)
	r.route.BridgePassword = "another"
	if err := r.editor(hostPassword, "/nowhere").exit(); !refused(err, http.StatusBadGateway) || !strings.Contains(err.Error(), "bridge") {
		t.Errorf("a bridge with another password: %v", err)
	}
	r.route.Bridge = "127.0.0.1:1"
	if err := r.editor(hostPassword, "/nowhere").exit(); !refused(err, http.StatusBadGateway) {
		t.Errorf("no bridge: %v", err)
	}
	if err := Host(context.Background(), "127.0.0.1:1", hostPassword, "/nowhere", strings.NewReader(""), io.Discard); err == nil || refused(err, 0) {
		t.Errorf("no proxy: %v", err)
	}
}

// The editor may name the workspace otherwise than the launcher did. The
// host command asks the file system, and writes a session's cwd as the
// launcher spelled it.
func TestCwdAsTheLauncherSpelledIt(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws, alias, other := filepath.Join(dir, "proj"), filepath.Join(dir, "link"), filepath.Join(dir, "other")
	for _, d := range []string{filepath.Join(ws, "api"), other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(ws, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(ws, "out")); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		ws: ws, ws + "/api": ws + "/api", alias: ws, alias + "/api": ws + "/api", alias + "/api/../api/": ws + "/api",
		alias + "/not/there/yet": ws + "/not/there/yet",
		// Not the workspace, by any name: left as they are, for the proxy to refuse.
		other: other, dir: dir, "/": "/", "relative": "relative", "": "", ws + "/out": ws + "/out", alias + "/out/x": ws + "/out/x",
		other + "/../link/../other": other + "/../link/../other",
	} {
		if got := Spelled(p, ws); got != want {
			t.Errorf("Spelled(%q) = %q, want %q", p, got, want)
		}
	}

	r := newRig(t)
	e := r.editor(hostPassword, ws)
	for line, want := range map[string]string{
		`{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"` + alias + `/api","mcpServers":[]}}`: `{"id":1,"jsonrpc":"2.0","method":"session/new","params":{"cwd":"` + ws + `/api","mcpServers":[]}}`,
		// As it came: the workspace's own name, a path that is not the
		// workspace, text that only mentions a cwd, and what is no JSON.
		`{"id":2,"method":"session/new","params":{"cwd":"` + ws + `"}}`:                                                  "",
		`{"id":3,"method":"session/new","params":{"cwd":"` + other + `"}}`:                                               "",
		`{"id":4,"method":"session/prompt","params":{"prompt":[{"type":"text","text":"the \"cwd\" is ` + alias + `"}]}}`: "",
		`"cwd" ` + alias: "",
	} {
		if want == "" {
			want = line
		}
		if got := e.say(line); got != "agent: "+want {
			t.Errorf("the proxy got\n%s\nwant\n%s", strings.TrimPrefix(got, "agent: "), want)
		}
	}
}

// Two editors at once: each has an agent of its own.
func TestTwoEditors(t *testing.T) {
	r := newRig(t)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := r.editor(hostPassword, "/nowhere")
			for j := range 20 {
				line := fmt.Sprint("editor ", i, " line ", j)
				if got := e.say(line); got != "agent: "+line {
					t.Errorf("editor %d got %q", i, got)
				}
			}
		}()
	}
	wg.Wait()
	if len(r.agents) != 2 {
		t.Errorf("%d links reached the bridge, want 2", len(r.agents))
	}
}
