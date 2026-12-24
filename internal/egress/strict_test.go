package egress

import (
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func strictWorld(t *testing.T, policy gateway.PolicyConfig) (*world, *alarm.Bus) {
	return alarmWorld(t, policy, true)
}

func alarmWorld(t *testing.T, policy gateway.PolicyConfig, strict bool) (*world, *alarm.Bus) {
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return newWorld(t, policy, func(c *Config) { c.Strict, c.Alarms = strict, bus }), bus
}

func alarms(b *alarm.Bus, sev alarm.Severity) int {
	n := 0
	for _, e := range b.Recent(0) {
		if e.Severity == sev {
			n += e.Count // a repeated event is kept once, and counted
		}
	}
	return n
}

// A password that stands beside its server's address is bound to it for a login to a
// database alone (store.Login): a request over HTTP to that host asks, wherever it has it.
func TestStrictLoginBindingIsForNoRequest(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	pw := testkit.Entropy(24, 62)
	mk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	w.store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "a.test", Position: store.Login, Ref: ".env"})
	up := w.serve(true, echoHandler)
	b64 := base64.StdEncoding.EncodeToString([]byte("app:" + mk))
	for name, hdr := range map[string]map[string]string{"a token": {"Authorization": "Bearer " + mk}, "a login": {"Authorization": "Basic " + b64}, "a header": {"X-Password": mk}} {
		if resp, _, _ := w.get(endpoint("https", "a.test", up, "/"), hdr); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	for name, body := range map[string]string{"a body": "pw " + mk, "a body with base64": `{"data": "` + b64 + `"}`} {
		if resp, _, _ := w.do("POST", endpoint("https", "a.test", up, "/"), map[string]string{"Content-Type": "application/json"}, body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	if up.count() != 0 {
		t.Error("a refused request reached the service")
	}
	if len(w.store.Pending()) == 0 {
		t.Error("the user isn't asked")
	}
}

// §9 test 3: a credential bound to service A resolves toward A, in the auth
// field only; sent to service B it stays unresolved and the request is
// refused (invariant 4).
func TestStrictMarkerOnlyWhereBound(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	pw := testkit.Entropy(24, 61)
	mk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	w.store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "a.test", Position: "auth", Ref: ".env"})
	up := w.serve(true, echoHandler)
	hdr := map[string]string{"Authorization": "Bearer " + mk}
	resp, body, err := w.get(endpoint("https", "a.test", up, "/"), hdr)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("to its own service: %v %v", resp, err)
	}
	if req, _ := up.last(t); req.Header.Get("Authorization") != "Bearer "+pw {
		t.Fatalf("not resolved toward its service: %s", body)
	}
	before := up.count()
	if resp, _, _ := w.get(endpoint("https", "b.test", up, "/"), hdr); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("to another service: %d", resp.StatusCode)
	}
	if resp, _, _ := w.do("POST", endpoint("https", "a.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, "pw "+mk); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("in a body to its own service: %d", resp.StatusCode)
	}
	if up.count() != before {
		t.Fatal("a refused request reached a service")
	}
	if len(w.store.Pending()) == 0 { // the console is told of each (store.OnQueue)
		t.Fatal("no approval queued for the refused marker")
	}
	// The user approves on the console: then it goes.
	ps := w.store.Pending()
	for i, p := range ps {
		if p.Host == "b.test" {
			w.store.Decide(i, true)
			break
		}
	}
	if resp, _, _ := w.get(endpoint("https", "b.test", up, "/"), hdr); resp.StatusCode != 200 {
		t.Fatalf("after approval: %d", resp.StatusCode)
	}
}

// A password that is a plain word, registered Unmatched where a key rule
// found it (detect's plain words): its marker resolves toward the service
// it is bound to and nowhere else, like any password's. That service can
// answer with it, so the word is hidden there from then on. In what another
// one answers it is an ordinary word, as everywhere outside the place it was
// found.
func TestStrictPlainWordMarkerOnlyWhereBound(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	mk, _ := w.store.Register("sunshine", marker.Password, store.Origin{Source: store.SourceFile, Ref: "app.yaml", Rule: "assignment", Unmatched: true})
	w.store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "a.test", Position: "auth", Ref: "app.yaml"})
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		rw.Write([]byte("a day of sunshine"))
	})
	hdr := map[string]string{"Authorization": "Bearer " + mk}
	resp, body, err := w.get(endpoint("https", "a.test", up, "/"), hdr)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("to its own service: %v %v", resp, err)
	}
	if req, _ := up.last(t); req.Header.Get("Authorization") != "Bearer sunshine" {
		t.Fatalf("not resolved toward its service: %q", req.Header.Get("Authorization"))
	}
	if string(body) != "a day of "+mk {
		t.Errorf("the answer: %q", body)
	}
	if _, body, err := w.get(endpoint("https", "b.test", up, "/"), nil); err != nil || body != "a day of sunshine" {
		t.Errorf("another service's answer: %q %v", body, err)
	}
	before := up.count()
	if resp, _, _ := w.get(endpoint("https", "b.test", up, "/"), hdr); resp.StatusCode != http.StatusForbidden || up.count() != before {
		t.Fatalf("to another service: %d", resp.StatusCode)
	}
}

// §9 test 2, service path: a known value in clear, in a header value, a
// header name, the URL or the body, is refused with an alarm. So is a
// personal value, which the Claude Code mode let through.
func TestStrictClearValueAlarms(t *testing.T) {
	w, bus := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	tok := testkit.GitHub(62)
	w.store.Register(tok, marker.Token, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	email := "jane.doe.7f3a@corp.example"
	w.store.Register(email, marker.Email, store.Origin{Source: store.SourceFile, Ref: "AUTHORS", InSandbox: true})
	up := w.serve(true, echoHandler)
	// A value in clear becomes its marker, which is then what any marker
	// is: unbound here, so the request waits for the user's approval (an
	// email address is never resolved, so it isn't even queued).
	for name, send := range map[string]func() (*http.Response, string, error){
		"header": func() (*http.Response, string, error) {
			return w.get(endpoint("https", "a.test", up, "/"), map[string]string{"X-Note": tok})
		},
		"url": func() (*http.Response, string, error) { return w.get(endpoint("https", "a.test", up, "/?q="+tok), nil) },
		"body": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "a.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, "guess "+tok)
		},
		"personal": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "a.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, "mail "+email)
		},
	} {
		before, queued := alarms(bus, alarm.Alarm), len(w.store.Pending())
		resp, _, err := send()
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %v %v", name, resp, err)
		}
		if alarms(bus, alarm.Alarm) != before+1 {
			t.Errorf("%s: no alarm", name)
		}
		if name != "personal" && len(w.store.Pending()) <= queued { // personal data never resolves
			t.Errorf("%s: no approval queued for its marker", name)
		}
	}
	// A header name can't be rewritten: refused.
	before := alarms(bus, alarm.Alarm)
	if resp, _, err := w.get(endpoint("https", "a.test", up, "/"), map[string]string{"X-" + tok: "1"}); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("header name: %v %v", resp, err)
	}
	if alarms(bus, alarm.Alarm) != before+1 {
		t.Error("header name: no alarm")
	}
	if up.count() != 0 {
		t.Fatalf("%d requests reached the service", up.count())
	}
}

// A file shows the numbers of a drawing as they are, also when an address of
// the project's has the same digits (detect's drawable). The sandbox can send
// the icon on, and no one is told of it. Beside a drawing the address is one.
func TestIconInARequest(t *testing.T) {
	icon := `<path d="M16 2c.6.2.7.5.5.5.5z"/>`
	for name, strict := range map[string]bool{"strict": true, "not strict": false} {
		w, bus := alarmWorld(t, allowAll, strict)
		w.store.Register("5.5.5.5", marker.IP, store.Origin{Source: store.SourceFile, Ref: "hosts.txt"})
		up := w.serve(true, jsonHandler(`{}`))
		for typ, text := range map[string]string{
			"image/svg+xml":    icon,
			"application/json": `{"icon":"` + strings.ReplaceAll(icon, `"`, `\"`) + `"}`,
		} {
			resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/"), map[string]string{"Content-Type": typ}, text)
			if err != nil || resp.StatusCode != 200 {
				t.Errorf("%s, %s: %v %v", name, typ, resp, err)
			} else if _, got := up.last(t); got != text {
				t.Errorf("%s, %s: upstream got %q", name, typ, got)
			}
		}
		if es := bus.Recent(0); len(es) != 0 {
			t.Errorf("%s: %+v", name, es)
		}
		n := up.count()
		resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, icon+"\nIP 5.5.5.5.443 > 192.0.2.7.51234: Flags [S.]\n")
		if err != nil || resp.StatusCode != http.StatusForbidden || up.count() != n {
			t.Errorf("%s: an address in clear: %v %v", name, resp, err)
		}
	}
}

// So it is with what is pushed. An address's stand-in is found in it next to a
// port as well, and in a drawing.
func TestIconInAPush(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	const real = "5.5.5.5"
	addr := w.alias(real, marker.IP)
	e := New(w.limited)
	h := &handler{e: e, rules: e.rules(), d: gateway.Destination{Host: "git.test"}}
	for text, refused := range map[string]bool{
		`<path d="M16 2c.6.2.7.` + real + `z"/>`:   false,
		`<path d="M16 2c.6.2.7.` + addr + `z"/>`:   true,
		"IP " + real + ".443 > 192.0.2.7.51234":    true,
		"IP " + addr + ".443 > 192.0.2.7.51234":    true,
		"iso.3.6.1.2.1.4.20.1.1." + addr + " = 1":  true,
		"-<path d=\"M1 2z\"/>\n+at " + real + "\n": true,
	} {
		if blk := h.checkObject(text); (blk != nil) != refused {
			t.Errorf("%q: refused %v, want %v", text, blk != nil, refused)
		}
	}
}

// A guessed credential, in clear toward the service it is bound to, goes
// as its marker and resolves there: the guess gains nothing a marker
// wouldn't.
func TestStrictClearValueToItsOwnService(t *testing.T) {
	w, bus := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	pw := testkit.Entropy(24, 63)
	mk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	w.store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "a.test", Position: "auth", Ref: ".env"})
	up := w.serve(true, echoHandler)
	resp, _, err := w.get(endpoint("https", "a.test", up, "/"), map[string]string{"Authorization": "Bearer " + pw})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if req, _ := up.last(t); req.Header.Get("Authorization") != "Bearer "+pw {
		t.Fatal("the credential didn't reach its service")
	}
	if alarms(bus, alarm.Alarm) != 1 {
		t.Fatal("the value in clear wasn't alarmed")
	}
}

// Binary and archive responses can't be redacted: refused in strict mode,
// unless the policy lets the host go uninspected.
func TestStrictBinaryRefused(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}, Uninspected: []string{"cdn.test"}})
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/octet-stream")
		rw.Write([]byte("\x00\x01binary\xff"))
	})
	if resp, _, _ := w.get(endpoint("https", "a.test", up, "/blob"), nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("binary from an inspected host: %d", resp.StatusCode)
	}
	if resp, body, _ := w.get(endpoint("https", "cdn.test", up, "/blob"), nil); resp.StatusCode != 200 || !strings.Contains(body, "binary") {
		t.Fatalf("binary from an uninspected host: %d", resp.StatusCode)
	}
}

// An answer without a body holds nothing that can't be redacted: what an API says to
// a DELETE, that a file hasn't changed, a redirect without a page, and any HEAD, whatever
// the type of what a GET would bring. Its headers are read as ever.
func TestStrictAnswerWithoutABody(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	tok := testkit.GitHub(9602)
	mk, err := w.store.Register(testkit.Entropy(20, 9601), marker.Password, store.Origin{Source: store.SourceResponse, Ref: "api.test"})
	if err != nil {
		t.Fatal(err)
	}
	w.store.Queue(store.Approval{ID: marker.FindAll(mk)[0].ID, Host: "api.test", Position: PosBodyB64.String()})
	w.store.Decide(0, true)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header()["Content-Type"] = nil // or Go's server writes one
		rw.Header().Set("X-Request-Id", tok)
		switch r.URL.Path {
		case "/moved":
			rw.Header().Set("Location", "/new")
			rw.WriteHeader(http.StatusFound)
		case "/same":
			rw.Header().Set("Content-Encoding", "br") // what a GET would have
			rw.WriteHeader(http.StatusNotModified)
		case "/item":
			rw.WriteHeader(http.StatusNoContent)
		case "/none":
			rw.Header().Set("Content-Length", "0")
		case "/file.zip":
			rw.Header().Set("Content-Type", "application/zip")
			rw.Header().Set("Content-Length", "2222")
			io.WriteString(rw, "PK\x03\x04"+strings.Repeat("\xff", 2218))
		case "/broken":
			c, _, _ := rw.(http.Hijacker).Hijack()
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n")
			c.Close()
		}
	})
	for _, c := range []struct {
		method, path, body string
		status             int
		length             int64
	}{
		{"DELETE", "/item", "", 204, 0},
		{"POST", "/item", `{"data":"` + base64.StdEncoding.EncodeToString([]byte("pw: "+mk)) + `"}`, 204, 0}, // the answer is swept for the value
		{"GET", "/same", "", 304, 0},
		{"GET", "/moved", "", 302, 0},
		{"PUT", "/none", "x", 200, 0},
		{"HEAD", "/file.zip", "", 200, 2222},
	} {
		req, err := http.NewRequest(c.method, endpoint("https", "api.test", up, c.path), strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := w.client.Transport.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.status || max(0, resp.ContentLength) != c.length || len(b) != 0 || c.status == 302 && resp.Header.Get("Location") != "/new" {
			t.Errorf("%s %s: %s, length %d, %q", c.method, c.path, resp.Status, resp.ContentLength, b)
		}
		if got := resp.Header.Get("X-Request-Id"); !strings.HasPrefix(got, "__redacted_token_") {
			t.Errorf("%s %s: a secret in a header came as %q", c.method, c.path, got)
		}
	}
	// One that breaks off before its first byte isn't one without a body.
	if resp, body, err := w.get(endpoint("https", "api.test", up, "/broken"), nil); err == nil && resp.StatusCode == 200 {
		t.Errorf("a broken answer came as a whole one: %s %q", resp.Status, body)
	}
	if resp, _, err := w.get(endpoint("https", "api.test", up, "/file.zip"), nil); err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Errorf("a file: %v, %v", resp, err)
	}
}

// A client that accepts protobuf (kubectl) is asked for JSON instead: a
// protobuf response couldn't be redacted.
func TestStrictAcceptsJSONOnly(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	up := w.serve(true, echoHandler)
	for accept, want := range map[string]string{
		"application/vnd.kubernetes.protobuf, */*":                      "*/*",
		"application/vnd.kubernetes.protobuf":                           "application/json",
		"application/json;as=Table;v=v1;g=meta.k8s.io,application/json": "application/json;as=Table;v=v1;g=meta.k8s.io, application/json",
	} {
		if resp, _, err := w.get(endpoint("https", "a.test", up, "/"), map[string]string{"Accept": accept}); err != nil || resp.StatusCode != 200 {
			t.Fatalf("%v %v", resp, err)
		}
		if req, _ := up.last(t); req.Header.Get("Accept") != want {
			t.Errorf("Accept %q became %q, want %q", accept, req.Header.Get("Accept"), want)
		}
	}
}

// A known address or host name in clear is handled like any known value,
// but the console gets a notice, not an alarm: the sandbox may hold the
// same one by chance. In a body it goes as its marker, in a trailer the
// request is refused, in a WebSocket message it goes as its marker.
func TestStrictClearLowEntropyValueIsANotice(t *testing.T) {
	w, bus := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	o := store.Origin{Source: store.SourceFile, Ref: "kubeconfig"}
	w.store.Register("10.20.30.40", marker.IP, o)
	w.store.Register("build.internal", marker.Hostname, o)
	notices := func(kind string) int {
		n := 0
		for _, e := range bus.Recent(0) {
			if e.Severity == alarm.Notice && e.Kind == kind {
				n++
			}
		}
		return n
	}
	up := w.serve(true, echoHandler)
	if resp, _, err := w.do("POST", endpoint("https", "a.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, "ping 10.20.30.40 build.internal"); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("body: %v %v", resp, err)
	}
	if n := notices("known value in clear in a request to a service"); n != 2 {
		t.Errorf("body: %d notices, want 2", n)
	}

	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", endpoint("https", "a.test", up, "/"), pr)
	req.Header.Set("Content-Type", "text/plain")
	req.Trailer = http.Header{"X-Trailer": nil}
	go func() {
		io.WriteString(pw, "body-data")
		req.Trailer.Set("X-Trailer", "10.20.30.40")
		pw.Close()
	}()
	resp, err := w.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || notices("known value in clear in a request to a service") != 3 {
		t.Errorf("trailer: status %d, %d notices, want 403 and 3", resp.StatusCode, notices("known value in clear in a request to a service"))
	}

	ws := w.serveWS("", func(p *wsPeer, r *http.Request) { p.read() })
	p, _, _ := w.wsDial("ws.test", ws, "/ws", nil)
	p.send(wsText, "ping 10.20.30.40")
	p.read()
	if n := notices("known value in clear in a stream to a service"); n != 1 {
		t.Errorf("stream: %d notices, want 1", n)
	}
	if n := alarms(bus, alarm.Alarm); n != 0 || up.count() != 0 {
		t.Errorf("%d alarms, %d requests upstream", n, up.count())
	}
}

// A no of the user's holds for the session: the request is refused again
// without a new question, the agent is told that it was the user, and
// another place or field is another question. A yes later opens it.
func TestStrictDenied(t *testing.T) {
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
	mk, _ := w.store.Register(testkit.Entropy(24, 62), marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	asked := 0
	w.store.OnQueue = func(store.Approval) { asked++ }
	up := w.serve(true, echoHandler)
	hdr := map[string]string{"Authorization": "Bearer " + mk}
	get := func(host string) (int, string) {
		resp, body, err := w.get(endpoint("https", host, up, "/"), hdr)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}
	const waits, no = "the user is asked on the proxy's console: try again once they have allowed it", "the user said no to it on the proxy's console, so don't try it again"
	if code, body := get("a.test"); code != http.StatusForbidden || !strings.Contains(body, waits) || asked != 1 {
		t.Fatalf("the first time: %d %s, asked %d times", code, body, asked)
	}
	if _, err := w.store.DecideNumber(0, false); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if code, body := get("a.test"); code != http.StatusForbidden || !strings.Contains(body, no) || strings.Contains(body, waits) || asked != 1 {
			t.Fatalf("after a no: %d %s, asked %d times", code, body, asked)
		}
	}
	if code, body := get("b.test"); code != http.StatusForbidden || !strings.Contains(body, waits) || asked != 2 {
		t.Fatalf("another place: %d %s, asked %d times", code, body, asked)
	}
	if up.count() != 0 {
		t.Fatal("a refused request reached a service")
	}
	if d := w.store.Denied(); len(d) != 1 || d[0].Count != 4 {
		t.Fatalf("counted: %+v", d)
	}
	if _, err := w.store.DecideNumber(0, true); err != nil {
		t.Fatal(err)
	}
	if code, body := get("a.test"); code != 200 {
		t.Fatalf("a no that is taken back: %d %s", code, body)
	}
}
