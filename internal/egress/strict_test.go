package egress

import (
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
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return newWorld(t, policy, func(c *Config) { c.Strict, c.Alarms = true, bus }), bus
}

func alarms(b *alarm.Bus, sev alarm.Severity) int {
	n := 0
	for _, e := range b.Recent(0) {
		if e.Severity == sev {
			n++
		}
	}
	return n
}

// §9 test 3: a credential bound to service A resolves toward A, in the auth
// field only; sent to service B it stays unresolved and the request is
// refused (invariant 4).
func TestStrictMarkerOnlyWhereBound(t *testing.T) {
	w, bus := strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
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
	if alarms(bus, alarm.Notice) == 0 {
		t.Fatal("no notice for the refused marker")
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
	for name, send := range map[string]func() (*http.Response, string, error){
		"header": func() (*http.Response, string, error) {
			return w.get(endpoint("https", "a.test", up, "/"), map[string]string{"X-Note": tok})
		},
		"header name": func() (*http.Response, string, error) {
			return w.get(endpoint("https", "a.test", up, "/"), map[string]string{"X-" + tok: "1"})
		},
		"url": func() (*http.Response, string, error) { return w.get(endpoint("https", "a.test", up, "/?q="+tok), nil) },
		"body": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "a.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, "guess "+tok)
		},
		"personal": func() (*http.Response, string, error) {
			return w.do("POST", endpoint("https", "a.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, "mail "+email)
		},
	} {
		before := alarms(bus, alarm.Alarm)
		resp, _, err := send()
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %v %v", name, resp, err)
		}
		if alarms(bus, alarm.Alarm) != before+1 {
			t.Errorf("%s: no alarm", name)
		}
	}
	if up.count() != 0 {
		t.Fatalf("%d requests reached the service", up.count())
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
