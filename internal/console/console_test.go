package console

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

func TestConsole(t *testing.T) {
	bus := alarm.New(alarm.Config{FreezeAfter: 2, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	srv := httptest.NewServer(&Handler{Token: "tok", Alarms: bus})
	defer srv.Close()
	get := func(path, token string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, tok := range []string{"", "wrong"} {
		if r := get(Prefix+"status", tok); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q: %d", tok, r.StatusCode)
		}
	}
	bus.Raise(alarm.Event{Face: "files", Kind: "one"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+Prefix+"events?after=0", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(resp.Body)
	next := func() string {
		for sc.Scan() {
			if l, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				return l
			}
		}
		t.Fatal("stream ended")
		return ""
	}
	if l := next(); !strings.Contains(l, `"kind":"one"`) {
		t.Fatalf("kept event: %s", l)
	}
	bus.Raise(alarm.Event{Face: "vendor", Kind: "two"})
	if l := next(); !strings.Contains(l, `"kind":"two"`) {
		t.Fatalf("live event: %s", l)
	}
	resp.Body.Close()
	// Two alarms froze the session; the console resumes it.
	if !bus.Frozen() {
		t.Fatal("not frozen after two alarms")
	}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+Prefix+"resume", nil)
	req.Header.Set("Authorization", "Bearer tok")
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusNoContent || bus.Frozen() {
		t.Fatalf("resume: %v %v frozen=%v", r, err, bus.Frozen())
	}
	// Notices don't freeze.
	for range 5 {
		bus.Raise(alarm.Event{Severity: alarm.Notice, Kind: "n"})
	}
	if bus.Frozen() {
		t.Fatal("notices froze the session")
	}
}

// The console's commands about values: a number names the value of a kept
// event, the event stream says where a value was first found and never
// holds it, the value itself comes only when asked for, and what the user
// declared is not exempted.
func TestConsoleValues(t *testing.T) {
	bus := alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{1}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	idOf := func(value string, typ marker.Type, o store.Origin) string {
		mk, err := st.Register(value, typ, o)
		if err != nil {
			t.Fatal(err)
		}
		return marker.FindAll(mk)[0].ID
	}
	found := idOf("blue", marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover"})
	declared := idOf("declared-by-hand-1", marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"})
	kube := idOf("db.corp.example", marker.Hostname, store.Origin{Source: store.SourceFile, Ref: ".kube/config"})
	var allowed []string
	srv := httptest.NewServer(&Handler{Token: "tok", Alarms: bus, Approvals: st, Declared: []string{"declared-by-hand-1"},
		Allow: func(e string) error {
			if e == "bad" {
				return errors.New("policy: bad")
			}
			allowed = append(allowed, e)
			return nil
		},
		Numbered: func(n int) (string, string, bool) {
			if n != 4 {
				return "", "", false
			}
			return "db.corp.example:6443", kube, true
		}})
	defer srv.Close()
	call := func(method, path, token string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+Prefix+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "files", Kind: "a file was withheld", Path: "a"}) // 1: about no value
	for range 3 {
		bus.Raise(alarm.Event{Face: "files", Kind: "known value written to a file", MarkerID: found, Type: "password", Path: "src/a.js"}) // 2
	}
	bus.Raise(alarm.Event{Face: "vendor", Kind: "known value in a request to an LLM vendor", MarkerID: declared, Type: "declared"}) // 3
	st.Queue(store.Approval{ID: found, Host: "db.internal", Position: "auth"})

	code, body := call(http.MethodGet, "alarms", "tok")
	if code != 200 || strings.Contains(body, "blue") || strings.Contains(body, "declared-by-hand") ||
		!strings.Contains(body, `"seq":2`) || !strings.Contains(body, `"count":3`) || strings.Contains(body, `"seq":1,`) ||
		!strings.Contains(body, `"origin":"first found in the file .env, by the rule discover"`) {
		t.Fatalf("alarms: %d %s", code, body)
	}
	for _, path := range []string{"value?n=2", "value?id=" + found, "value?approval=0"} {
		if code, body := call(http.MethodGet, path, "tok"); code != 200 || !strings.Contains(body, `"value":"blue"`) || !strings.Contains(body, `"type":"password"`) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	for _, path := range []string{"value?n=1", "value?n=9", "value?approval=7", "value", "value?id=nope"} {
		if code, body := call(http.MethodGet, path, "tok"); code != http.StatusNotFound || strings.Contains(body, "blue") {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	// Nothing of this without the console's token.
	for _, path := range []string{"value?n=2", "alarms", "allow?entry=example.com", "exempt?n=2", "value?allow=4", "allow?n=4"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if code, body := call(method, path, "wrong"); code != http.StatusUnauthorized || strings.Contains(body, "blue") || strings.Contains(body, "db.corp") {
				t.Errorf("%s %s without the token: %d %s", method, path, code, body)
			}
		}
	}
	if code, body := call(http.MethodPost, "exempt?n=3", "tok"); code != http.StatusForbidden || !strings.Contains(body, "-declared-file") {
		t.Errorf("exempting a declared value: %d %s", code, body)
	}
	if _, ok := st.Lookup(declared); !ok {
		t.Error("the declared value is gone")
	}
	if code, body := call(http.MethodPost, "exempt?n=2", "tok"); code != http.StatusNoContent {
		t.Errorf("exempting by number: %d %s", code, body)
	}
	if _, ok := st.Lookup(found); ok || !st.Exempted("blue") {
		t.Error("the value was not exempted")
	}
	// allow: POST only, the policy's own check decides.
	if code, _ := call(http.MethodGet, "allow?entry=example.com", "tok"); code != http.StatusMethodNotAllowed || len(allowed) != 0 {
		t.Errorf("allow by GET: %d %v", code, allowed)
	}
	if code, body := call(http.MethodPost, "allow?entry=bad", "tok"); code != http.StatusBadRequest || !strings.Contains(body, "policy: bad") {
		t.Errorf("a bad entry: %d %s", code, body)
	}
	if code, _ := call(http.MethodPost, "allow?entry=example.com:8443", "tok"); code != http.StatusNoContent || len(allowed) != 1 || allowed[0] != "example.com:8443" {
		t.Errorf("allow: %d %v", code, allowed)
	}
	// A blocked stand-in's number: the proxy has its real entry, and gives
	// it only to show and allow.
	if code, body := call(http.MethodGet, "value?allow=4", "tok"); code != 200 || !strings.Contains(body, `"value":"db.corp.example:6443"`) ||
		!strings.Contains(body, `"type":"hostname"`) || !strings.Contains(body, "first found in the file .kube/config") {
		t.Errorf("show #4: %d %s", code, body)
	}
	if code, body := call(http.MethodPost, "allow?n=4", "tok"); code != 200 || body != "db.corp.example:6443" || len(allowed) != 2 || allowed[1] != "db.corp.example:6443" {
		t.Errorf("allow #4: %d %s %v", code, body, allowed)
	}
	for _, path := range []string{"allow?n=5", "allow?n=x", "allow?n=", "value?allow=5", "value?allow=x"} {
		method := http.MethodPost
		if strings.HasPrefix(path, "value") {
			method = http.MethodGet
		}
		if code, body := call(method, path, "tok"); code != http.StatusNotFound || strings.Contains(body, "db.corp") || len(allowed) != 2 {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if code, body := call(http.MethodGet, "allow?n=4", "tok"); code != http.StatusMethodNotAllowed || strings.Contains(body, "db.corp") {
		t.Errorf("allow #4 by GET: %d %s", code, body)
	}
}
