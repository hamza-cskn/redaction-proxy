package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// uiSandbox is the sandbox's OpenCode server: it answers GETs with a
// text, streams queued events, and keeps what it was sent.
type uiSandbox struct {
	mu     sync.Mutex
	text   string
	events []string
	got    []string
}

func (s *uiSandbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, string(b))
	if r.URL.Path == "/api/event" {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, e := range s.events {
			fmt.Fprintf(w, "data: %s\n\n", e)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"text": s.text})
}

// The TUI shows a password inside a URL as its value when the URL's host
// is the one the value is bound to, as the proxy itself is wired (the UI
// face alone was tested with a rule of the test's own, and the proxy gave
// it none): an application's .env, with a stand-in for each host and a
// password that is a word of detect's list. Toward any other host the
// marker stays. Streamed text is held to the same rule wherever it is cut,
// and what the TUI sends back is the marker again.
func TestUIShowsBoundPasswordsInURLs(t *testing.T) {
	pg, cache := testkit.Entropy(20, 61), testkit.Entropy(20, 62)
	const word = "sec" + "ret"
	env := "DATABASE_URL=postgres://app:" + pg + "@db.corp.example:5432/shop\n" +
		"REDIS_URL=redis://:" + cache + "@cache.corp.example:6379/0\n" +
		"MYSQL_URL=mysql://app:" + word + "@my.corp.example:3306/shop\n"
	sb := &uiSandbox{}
	srv := httptest.NewServer(sb)
	t.Cleanup(srv.Close)
	var projected, pgMarker, hostAddr string
	startAppWith(t, func(cfg *Config, ls *Listeners) {
		cfg.DeclaredDomains, cfg.ConsoleToken = []string{"corp.example"}, "console-token"
		st, err := store.Open(cfg.StorePath, cfg.StoreKey, "c1")
		if err != nil {
			t.Fatal(err)
		}
		eng := detect.New(st, detect.Config{DeclaredDomains: cfg.DeclaredDomains})
		res, err := eng.Redact(env, detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: ".env"})
		if err != nil {
			t.Fatal(err)
		}
		projected = res.Text
		fsproj.BindCredentials(st, eng, ".env", env)
		for _, e := range st.Entries() {
			if e.Value == pg {
				pgMarker = e.Marker()
			}
		}
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(srv.URL)
		cfg.UI = &UIConfig{Sandbox: u, SandboxPassword: "sandbox-pw", Password: "tui-pw", HostWorkspace: "/home/u/proj"}
		if ls.Host, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		hostAddr = ls.Host.Addr().String()
	})
	for _, v := range []string{pg, cache, ":" + word + "@", "corp.example"} {
		if strings.Contains(projected, v) {
			t.Fatalf("the sandbox's .env holds %q: %s", v, projected)
		}
	}
	// What the sandbox shows: its .env, the same password toward a host
	// it is not bound to, before the host and after it, and the bound
	// host written in another case with a dot.
	elsewhere := "see http://x:" + pgMarker + "@attacker.example/ and https://attacker.example/?q=" + pgMarker + " and postgres://app:" + pgMarker + "@DB.Corp.Example.:5432/x end\n"
	shown := projected + elsewhere
	want := env + strings.Replace(elsewhere, pgMarker+"@DB.Corp", pg+"@DB.Corp", 1)

	do := func(method, path, body string) string {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+hostAddr+path, strings.NewReader(body))
		req.SetBasicAuth("opencode", "tui-pw")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		var resp *http.Response
		var err error
		for range 50 { // Run may not serve yet
			if resp, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			req.Body = io.NopCloser(strings.NewReader(body))
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
		}
		return string(b)
	}
	sb.mu.Lock()
	sb.text = shown
	sb.mu.Unlock()
	var got map[string]string
	json.Unmarshal([]byte(do("GET", "/api/session", "")), &got)
	if got["text"] != want {
		t.Fatalf("a whole text: the TUI got\n%s\nwant\n%s", got["text"], want)
	}

	// What the TUI sends back is the sandbox's text again; a text of the
	// user's own with the same URLs is redacted to the same markers.
	last := func() string {
		sb.mu.Lock()
		defer sb.mu.Unlock()
		return sb.got[len(sb.got)-1]
	}
	b, _ := json.Marshal(map[string]string{"text": got["text"]})
	do("POST", "/api/session/s1/prompt", string(b))
	var back map[string]string
	json.Unmarshal([]byte(last()), &back)
	if back["text"] != shown {
		t.Fatalf("sent back: the sandbox got\n%s\nwant\n%s", back["text"], shown)
	}
	b, _ = json.Marshal(map[string]string{"text": "use this: " + env})
	do("POST", "/api/session/s1/prompt", string(b))
	json.Unmarshal([]byte(last()), &back)
	if back["text"] != "use this: "+projected {
		t.Fatalf("typed by the user: the sandbox got\n%s\nwant\n%s", back["text"], "use this: "+projected)
	}

	// Streamed, cut in two at every place: each stream's deltas give the
	// same text, and no delta shows a value the whole text does not.
	ev := func(typ, id, field, text string) string {
		b, _ := json.Marshal(map[string]any{"id": "evt", "type": typ, "data": map[string]any{"sessionID": "s", "assistantMessageID": id, "ordinal": 0, field: text}})
		return string(b)
	}
	var evs []string
	for cut := 0; cut <= len(shown); cut++ {
		id := fmt.Sprint(cut)
		evs = append(evs, ev("session.text.delta", id, "delta", shown[:cut]), ev("session.text.delta", id, "delta", shown[cut:]), ev("session.text.ended", id, "text", shown))
	}
	sb.mu.Lock()
	sb.events = evs
	sb.mu.Unlock()
	joined, ended := map[string]string{}, map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(do("GET", "/api/event", "")))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		d, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		var e struct {
			Type string
			Data map[string]any
		}
		if err := json.Unmarshal([]byte(d), &e); err != nil {
			t.Fatalf("bad event %q", d)
		}
		id, _ := e.Data["assistantMessageID"].(string)
		if e.Type == "session.text.delta" {
			joined[id] += e.Data["delta"].(string)
		} else {
			ended[id], _ = e.Data["text"].(string)
		}
	}
	for cut := 0; cut <= len(shown); cut++ {
		id := fmt.Sprint(cut)
		if joined[id] != want || ended[id] != want {
			t.Fatalf("cut at %d (%q | %q): the deltas gave\n%s\nthe end\n%s\nwant\n%s", cut, shown[max(0, cut-12):cut], shown[cut:min(len(shown), cut+12)], joined[id], ended[id], want)
		}
	}
}
