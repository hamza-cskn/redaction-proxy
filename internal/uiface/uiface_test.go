package uiface

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// fakeServer is the sandbox's OpenCode server: it records what it gets and
// answers with what a test queued.
type fakeServer struct {
	mu     sync.Mutex
	got    []string // method path?query body
	events []string // data lines for /api/event
	json   string   // answer to other GETs
	auth   []string
}

func (s *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	u, p, _ := r.BasicAuth()
	s.mu.Lock()
	s.got = append(s.got, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery+" "+string(b))
	s.auth = append(s.auth, u+":"+p)
	events, js := s.events, s.json
	s.mu.Unlock()
	if r.URL.Path == "/api/event" {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, e := range events {
			fmt.Fprintf(w, "data: %s\n\n", e)
			w.(http.Flusher).Flush()
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, js)
}

func (s *fakeServer) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) == 0 {
		return ""
	}
	return s.got[len(s.got)-1]
}

type rig struct {
	t    *testing.T
	f    *Face
	st   *store.Store
	bus  *alarm.Bus
	srv  *fakeServer
	face *httptest.Server
}

func newRig(t *testing.T, bound func(id, host string) bool) *rig {
	srv := &fakeServer{json: `{}`}
	sb := httptest.NewServer(srv)
	t.Cleanup(sb.Close)
	key := make([]byte, 32)
	rand.Read(key)
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), key, "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: quiet})
	u, _ := url.Parse(sb.URL)
	f := New(Config{Sandbox: u, SandboxPassword: "sandbox-pw", Password: "tui-pw", HostWorkspace: "/home/u/proj",
		Engine: detect.New(st, detect.Config{}), Store: st, Alarms: bus, Log: quiet, Bound: bound})
	face := httptest.NewServer(f)
	t.Cleanup(face.Close)
	return &rig{t: t, f: f, st: st, bus: bus, srv: srv, face: face}
}

func (r *rig) do(method, path, body string, mod ...func(*http.Request)) (int, string) {
	r.t.Helper()
	req, _ := http.NewRequest(method, r.face.URL+path, strings.NewReader(body))
	req.SetBasicAuth("opencode", "tui-pw")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, m := range mod {
		m(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (r *rig) register(v string, t marker.Type) string {
	mk, err := r.st.Register(v, t, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	if err != nil {
		r.t.Fatal(err)
	}
	return mk
}

// events streams queued events through the face and returns what the TUI
// gets.
func (r *rig) events(evs ...string) []map[string]any {
	r.srv.mu.Lock()
	r.srv.events = evs
	r.srv.mu.Unlock()
	req, _ := http.NewRequest(http.MethodGet, r.face.URL+"/api/event", nil)
	req.SetBasicAuth("opencode", "tui-pw")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []map[string]any
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			var m map[string]any
			if err := json.Unmarshal([]byte(d), &m); err != nil {
				r.t.Fatalf("bad event %q", d)
			}
			out = append(out, m)
		}
	}
	return out
}

func ev(typ string, data map[string]any) string {
	b, _ := json.Marshal(map[string]any{"id": "evt_1", "type": typ, "data": data})
	return string(b)
}

// Every operation and event type of the pinned server is classified: a new
// version can't slip a route through unreviewed.
func TestTablesCoverThePinnedServer(t *testing.T) {
	b, err := os.ReadFile("testdata/openapi-2.2.7.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	json.Unmarshal(b, &spec)
	known := map[string]bool{}
	for _, r := range routes {
		known[r.method+" "+r.path] = true
	}
	n := 0
	for p, item := range spec.Paths {
		for m := range item {
			if m == "parameters" {
				continue
			}
			n++
			if !known[strings.ToUpper(m)+" "+p] {
				t.Errorf("unclassified route %s %s", strings.ToUpper(m), p)
			}
		}
	}
	if n != len(routes) {
		t.Errorf("%d routes in the spec, %d in the table", n, len(routes))
	}
	var withEvents struct {
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name   string `json:"name"`
				Schema struct {
					AnyOf []struct {
						Enum []string `json:"enum"`
					} `json:"anyOf"`
				} `json:"schema"`
			} `json:"parameters"`
		} `json:"paths"`
	}
	json.Unmarshal(b, &withEvents)
	count := 0
	for _, p := range withEvents.Paths["/api/event"]["get"].Parameters {
		if p.Name != "types" {
			continue
		}
		for _, a := range p.Schema.AnyOf {
			for _, e := range a.Enum {
				count++
				if _, ok := events[e]; !ok {
					t.Errorf("unclassified event %s", e)
				}
			}
		}
	}
	if count != len(events)-1 {
		t.Errorf("%d event types in the spec, %d in the table", count, len(events)-1)
	}
}

func TestAuthAndSideDoors(t *testing.T) {
	r := newRig(t, nil)
	for name, mod := range map[string]func(*http.Request){
		"no auth":        func(q *http.Request) { q.Header.Del("Authorization") },
		"wrong password": func(q *http.Request) { q.SetBasicAuth("opencode", "x") },
		"auth_token":     func(q *http.Request) { q.URL.RawQuery = "auth_token=abc" },
		"ticket":         func(q *http.Request) { q.Header.Set("X-Opencode-Ticket", "t") },
		"pairing cookie": func(q *http.Request) { q.AddCookie(&http.Cookie{Name: "opencode_session_4096", Value: "x"}) },
	} {
		if code, _ := r.do("GET", "/api/info", "", mod); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _ := r.do("GET", "/api/info", ""); code != 200 {
		t.Fatalf("authorized: %d", code)
	}
	// The sandbox's server gets its own password, never the TUI's.
	if a := r.srv.auth[len(r.srv.auth)-1]; a != "opencode:sandbox-pw" {
		t.Fatalf("sandbox auth %q", a)
	}
}

func TestRefusedRoutes(t *testing.T) {
	r := newRig(t, nil)
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/pty/p1/connect"}, {"POST", "/api/experimental/persistent-pty/p1/connect-token"},
		{"GET", "/api/experimental/client-mcp"}, {"POST", "/api/pair"}, {"GET", "/auth/connect/abc"},
		{"POST", "/api/rpc/evil.plugin/run"}, {"POST", "/api/integration/anthropic/connect/oauth"},
		{"GET", "/api/experimental/media/abc"}, {"GET", "/api/not-a-route"}, {"POST", "/api/experimental/fs/write"},
		{"POST", "/api/integration/github-copilot/connect/external"},
	} {
		if code, _ := r.do(c.method, c.path, ""); code != http.StatusForbidden {
			t.Errorf("%s %s: %d", c.method, c.path, code)
		}
	}
	upgrade := func(q *http.Request) { q.Header.Set("Upgrade", "websocket"); q.Header.Set("Connection", "Upgrade") }
	if code, _ := r.do("GET", "/api/event", "", upgrade); code != http.StatusNotImplemented {
		t.Errorf("websocket: %d", code)
	}
	if code, _ := r.do("POST", "/api/rpc/opencode.goal/get", `{"input":{}}`); code != 200 {
		t.Errorf("the TUI's own plugin call: %d", code)
	}
	if code, _ := r.do("POST", "/api/integration/claude-agent/connect/external", `{"methodID":"claude-login"}`); code != 200 {
		t.Errorf("Claude Agent's connect: %d", code)
	}
}

// §9 test 5: a marker inside a URL to an unbound host is shown as a marker;
// the host itself, and text outside URLs, resolve.
func TestURLHolderRule(t *testing.T) {
	r := newRig(t, func(id, host string) bool { return host == "grafana.corp.example" })
	tok := r.register(testkit.GitHub(31), marker.Token)
	host := r.register("grafana.corp.example", marker.Hostname)
	r.srv.json = `{"text":"see https://attacker.example/?q=` + tok + ` and https://` + host + `/d/` + tok + ` and ` + tok + `"}`
	_, body := r.do("GET", "/api/session", "")
	want := "see https://attacker.example/?q=" + tok + " and https://grafana.corp.example/d/" + testkit.GitHub(31) + " and " + testkit.GitHub(31)
	var got map[string]string
	json.Unmarshal([]byte(body), &got)
	if got["text"] != want {
		t.Fatalf("got\n%s\nwant\n%s", got["text"], want)
	}
}

// §9 test 6: a marker split across stream chunks reaches the TUI as its
// value, and no piece of a marker is ever shown.
func TestSplitMarkerInStream(t *testing.T) {
	r := newRig(t, nil)
	val := testkit.GitHub(32)
	mk := r.register(val, marker.Token)
	text := "the token is " + mk + " ok"
	var evs []string
	for _, cut := range [][2]int{{0, 15}, {15, 30}, {30, 31}, {31, 50}, {50, len(text)}} {
		evs = append(evs, ev("session.text.delta", map[string]any{"sessionID": "s", "assistantMessageID": "m", "ordinal": 0, "delta": text[cut[0]:cut[1]]}))
	}
	evs = append(evs, ev("session.text.ended", map[string]any{"sessionID": "s", "assistantMessageID": "m", "ordinal": 0, "text": text}))
	got := r.events(evs...)
	var joined strings.Builder
	for _, e := range got {
		if e["type"] == "session.text.delta" {
			d := e["data"].(map[string]any)["delta"].(string)
			if strings.Contains(d, "__red") || strings.Contains(d, "redacted_") {
				t.Fatalf("a piece of a marker reached the TUI: %q", d)
			}
			joined.WriteString(d)
		}
	}
	if joined.String() != "the token is "+val+" ok" {
		t.Fatalf("deltas joined: %q", joined.String())
	}
	if end := got[len(got)-1]["data"].(map[string]any)["text"]; end != "the token is "+val+" ok" {
		t.Fatalf("ended: %v", end)
	}
}

// §9 test 6: an overlapping pair (an email holding a known host) round-trips
// through display and resend without a fragment in clear.
func TestOverlappingPairRoundTrip(t *testing.T) {
	r := newRig(t, nil)
	host := r.register("db7.corp.example", marker.Hostname)
	email := r.register("admin@db7.corp.example", marker.Email)
	leaf := "ask " + email + " about " + host
	r.srv.json = `{"title":"` + leaf + `"}`
	_, body := r.do("GET", "/api/session/s1", "")
	var got map[string]string
	json.Unmarshal([]byte(body), &got)
	if got["title"] != "ask admin@db7.corp.example about db7.corp.example" {
		t.Fatalf("display: %q", got["title"])
	}
	// The TUI sends the leaf back (a resend, an approval): it goes in its
	// marker form exactly.
	b, _ := json.Marshal(map[string]any{"text": got["title"]})
	if code, _ := r.do("POST", "/api/session/s1/prompt", string(b)); code != 200 {
		t.Fatalf("status %d", code)
	}
	last := r.srv.last()
	testkit.AssertNoLeak(t, last, "what the sandbox got", "admin@db7.corp.example", "db7.corp.example")
	if !strings.Contains(last, leaf) {
		t.Fatalf("sandbox got %s", last)
	}
}

// §9 test 2, TUI leg: control events from the sandbox never reach the TUI;
// a known value in clear is shown as it is (the user may see real values)
// and alarms once.
func TestControlEventsDroppedAndClearValuesAlarm(t *testing.T) {
	r := newRig(t, nil)
	val := testkit.GitHub(33)
	r.register(val, marker.Token)
	got := r.events(
		ev("tui.prompt.append", map[string]any{"text": "10.0.0.1"}),
		ev("tui.command.execute", map[string]any{"command": "prompt.submit"}),
		ev("some.future.event", map[string]any{"x": 1}),
		ev("session.renamed", map[string]any{"sessionID": "s", "title": "guess " + val}),
	)
	if len(got) != 1 || got[0]["type"] != "session.renamed" {
		t.Fatalf("events: %v", got)
	}
	title := got[0]["data"].(map[string]any)["title"].(string)
	if title != "guess "+val {
		t.Fatalf("title %q", title)
	}
	alarms := 0
	for _, e := range r.bus.Recent(0) {
		if e.Severity == alarm.Alarm {
			alarms++
		}
	}
	if alarms != 1 {
		t.Fatalf("%d alarms", alarms)
	}
	// Split across deltas, the value is still caught: a second value, a
	// second alarm, and the text intact.
	val = testkit.GitHub(34)
	r.register(val, marker.Token)
	got = r.events(
		ev("session.text.delta", map[string]any{"sessionID": "s", "assistantMessageID": "m", "ordinal": 0, "delta": "it is " + val[:20]}),
		ev("session.text.delta", map[string]any{"sessionID": "s", "assistantMessageID": "m", "ordinal": 0, "delta": val[20:] + " right"}),
	)
	var joined string
	for _, e := range got {
		joined += e["data"].(map[string]any)["delta"].(string)
	}
	if joined != "it is "+val+" right" {
		t.Fatalf("deltas %q", joined)
	}
	alarms = 0
	for _, e := range r.bus.Recent(0) {
		if e.Severity == alarm.Alarm {
			alarms++
		}
	}
	if alarms != 2 {
		t.Fatalf("%d alarms after the split value", alarms)
	}
}

// What the user types is redacted before the sandbox; a provider key
// becomes a marker bound to its vendor; the host's workspace path becomes
// the sandbox's.
func TestUpstream(t *testing.T) {
	r := newRig(t, nil)
	tok := testkit.GitHub(34)
	r.do("POST", "/api/session/s1/prompt", `{"text":"use `+tok+` please"}`)
	if last := r.srv.last(); strings.Contains(last, tok) || !strings.Contains(last, "__redacted_token_") {
		t.Fatalf("sandbox got %s", last)
	}
	key := "sk-ant-api03-" + testkit.Entropy(70, 35)
	if code, _ := r.do("POST", "/api/integration/anthropic/connect/key", `{"key":"`+key+`"}`); code != 200 {
		t.Fatalf("connect/key: %d", code)
	}
	last := r.srv.last()
	ms := marker.FindAll(last)
	if strings.Contains(last, key) || len(ms) != 1 {
		t.Fatalf("sandbox got %s", last)
	}
	if e, _ := r.st.Lookup(ms[0].ID); e.Ref != "vendor:anthropic" || e.Rule != "vendor-key" {
		t.Fatalf("key entry %+v", e)
	}
	if code, _ := r.do("POST", "/api/integration/unknownvendor/connect/key", `{"key":"`+key+`x"}`); code != http.StatusForbidden {
		t.Fatalf("unknown vendor: %d", code)
	}
	r.do("GET", "/api/fs/list?location%5Bdirectory%5D=%2Fhome%2Fu%2Fproj%2Fsrc", "")
	if last := r.srv.last(); !strings.Contains(last, "location%5Bdirectory%5D=%2Fworkspace%2Fsrc") {
		t.Fatalf("sandbox got %s", last)
	}
	r.do("GET", "/api/fs/list?location%5Bdirectory%5D=%2Fhome%2Fu%2Fother", "")
	if last := r.srv.last(); strings.Contains(last, "other") || strings.Contains(last, "/home/u") {
		t.Fatalf("a host path outside the workspace reached the sandbox: %s", last)
	}
	if code, _ := r.do("POST", "/api/session/s1/prompt", `{"files":[{"url":"data:image/png;base64,iVBORw0KGgo="}]}`); code != http.StatusForbidden {
		t.Fatalf("binary attachment: %d", code)
	}
}

func TestHoldFrom(t *testing.T) {
	mk := marker.Format(marker.Token, strings.Repeat("ab", 16))
	for _, c := range []struct {
		s    string
		hold int // characters held back
	}{
		{"plain text", 0}, {"x_", 1}, {"x __red", 5}, {"x " + mk[:20], 20}, {"x " + mk[:len(mk)-1], len(mk) - 1},
		{"x " + mk, 0}, {"x __redacted_toKen", 0}, {"snake_case_name", 0},
	} {
		if got := len(c.s) - holdFrom(c.s); got != c.hold {
			t.Errorf("%q: held %d, want %d", c.s, got, c.hold)
		}
	}
	_ = time.Second
}

// A path the TUI builds from a name it was shown goes to the sandbox in
// marker form; a directory outside the workspace in a body is dropped.
func TestPathsRedactedUpstream(t *testing.T) {
	r := newRig(t, nil)
	host := "db7-prod.internal"
	mk := r.register(host, marker.Hostname)
	r.do("GET", "/api/fs/read/hosts/"+host+".yaml", "")
	if last := standin.Markers(r.st, r.srv.last()); strings.Contains(last, host) || !strings.Contains(last, mk) {
		t.Fatalf("sandbox got %s", last)
	}
	r.do("GET", "/api/fs/list?location%5Bdirectory%5D="+url.QueryEscape("/home/u/proj/"+host), "")
	if last := r.srv.last(); strings.Contains(last, host) {
		t.Fatalf("sandbox got %s", last)
	}
	r.do("POST", "/api/session", `{"location":{"directory":"/home/u/other"}}`)
	if last := r.srv.last(); strings.Contains(last, "/home/u") {
		t.Fatalf("sandbox got %s", last)
	}
}

// A control event the sandbox sends with a known value in clear is a
// guess on the TUI path: dropped, and an alarm (§9 test 2).
func TestControlEventWithKnownValueAlarms(t *testing.T) {
	r := newRig(t, nil)
	val := testkit.GitHub(36)
	r.register(val, marker.Token)
	r.events(ev("tui.prompt.append", map[string]any{"text": "is it " + val}))
	n := 0
	for _, e := range r.bus.Recent(0) {
		if e.Severity == alarm.Alarm {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d alarms", n)
	}
}

// One guess alarms once, however often the message holding it is fetched.
func TestClearValueAlarmsOnce(t *testing.T) {
	r := newRig(t, nil)
	val := testkit.GitHub(37)
	r.register(val, marker.Token)
	r.srv.json = `{"text":"guess ` + val + `"}`
	for range 4 {
		r.do("GET", "/api/session/s1/message", "")
	}
	n := 0
	for _, e := range r.bus.Recent(0) {
		if e.Severity == alarm.Alarm {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d alarms", n)
	}
}

// A frozen session shows nothing from the sandbox: reads and the event
// stream stop too.
func TestFrozenStopsEverything(t *testing.T) {
	r := newRig(t, nil)
	for range 100 {
		r.bus.Raise(alarm.Event{Kind: "x"})
	}
	if code, _ := r.do("GET", "/api/session", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("read while frozen: %d", code)
	}
	if code, _ := r.do("GET", "/api/event", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("event stream while frozen: %d", code)
	}
	r.bus.Resume()
	if code, _ := r.do("GET", "/api/session", ""); code != 200 {
		t.Fatalf("after resume: %d", code)
	}
}

// A detector's false positive, marked on the console, passes in clear from
// then on.
func TestFalsePositiveExempted(t *testing.T) {
	r := newRig(t, nil)
	fp := testkit.Entropy(30, 38) // high entropy: a detector takes it
	r.do("POST", "/api/session/s1/prompt", `{"text":"api_key=`+fp+`"}`)
	ms := marker.FindAll(r.srv.last())
	if len(ms) != 1 {
		t.Fatalf("not redacted: %s", r.srv.last())
	}
	var note alarm.Event
	for _, e := range r.bus.Recent(0) {
		if e.MarkerID == ms[0].ID {
			note = e
		}
	}
	if note.Severity != alarm.Notice {
		t.Fatalf("no notice naming the marker: %+v", r.bus.Recent(0))
	}
	if err := r.st.Exempt(ms[0].ID); err != nil {
		t.Fatal(err)
	}
	r.do("POST", "/api/session/s1/prompt", `{"text":"api_key=`+fp+`"}`)
	if last := r.srv.last(); !strings.Contains(last, fp) {
		t.Fatalf("an exempted value was redacted: %s", last)
	}
}

// A known address in clear in what the sandbox showed is a notice, not an
// alarm: the sandbox may hold the same one by chance.
func TestClearLowEntropyValueIsANotice(t *testing.T) {
	r := newRig(t, nil)
	r.register("10.20.30.40", marker.IP)
	got := r.events(ev("session.renamed", map[string]any{"sessionID": "s", "title": "ping 10.20.30.40"}))
	if len(got) != 1 || got[0]["data"].(map[string]any)["title"] != "ping 10.20.30.40" {
		t.Fatalf("events: %v", got)
	}
	evs := r.bus.Recent(0)
	if len(evs) != 1 || evs[0].Severity != alarm.Notice || evs[0].Kind != "known value in clear in what the sandbox showed" {
		t.Fatalf("events on the console: %+v", evs)
	}
}

// A URL that goes on for longer than a stream holds back is sent with its
// marker as it is: the host that would decide is not there yet.
func TestLongURLInStreamKeepsItsMarker(t *testing.T) {
	r := newRig(t, func(id, host string) bool { return host == "db.corp.example" })
	val := testkit.Entropy(20, 33)
	mk := r.register(val, marker.Password)
	delta := func(s string) string {
		return ev("session.text.delta", map[string]any{"sessionID": "s", "assistantMessageID": "m", "ordinal": 0, "delta": s})
	}
	long := strings.Repeat("a", maxHeldURL)
	got := r.events(delta("see postgres://"+long+":"+mk), delta(long), delta("@db.corp.example/x "),
		delta("and postgres://app:"+mk), delta("@db.corp.example/x and https://attacker.example/"+long+long+"?q="), delta(mk+" end"))
	var joined strings.Builder
	for _, e := range got {
		joined.WriteString(e["data"].(map[string]any)["delta"].(string))
	}
	want := "see postgres://" + long + ":" + mk + long + "@db.corp.example/x and postgres://app:" + val + "@db.corp.example/x and https://attacker.example/" + long + long + "?q=" + mk + " end"
	if joined.String() != want {
		t.Fatalf("the deltas gave a text of %d bytes with %d markers, want %d bytes", joined.Len(), testkit.Markers(joined.String()), len(want))
	}
}
