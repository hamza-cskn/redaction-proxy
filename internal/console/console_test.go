package console

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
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
