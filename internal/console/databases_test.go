package console

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/database"
	"redactproxy/internal/store"
)

// The user's word on a database is in the audit trail, and it is no entry of the policy's. What is no database's address goes there as before.
func TestDatabases(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "store.bin"), bytes.Repeat([]byte{4}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	trail, err := audit.Open(filepath.Join(dir, "audit.ndjson"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer trail.Close()
	book := database.NewBook(database.Config{Closed: []uint16{7100}})
	book.Names([]database.Named{{Address: database.Address{Host: database.Local, Port: 5433}, Kind: database.Postgres}})
	var policy []string
	srv := httptest.NewServer(&Handler{Token: "tok", Approvals: st, Audit: trail, Databases: book,
		Alarms: alarm.New(alarm.Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}),
		Allow: func(e string) error {
			if e == "git.dev.corp:21" {
				return errors.New("no")
			}
			policy = append(policy, e)
			return nil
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
		return resp.StatusCode, strings.TrimSpace(string(b))
	}
	const closed = `{"host":"localhost","port":5433,"kind":"PostgreSQL","open":false,"up":false}`
	for _, c := range []struct {
		method, path, token string
		code                int
		body                string
	}{
		{http.MethodGet, "databases", "guess", http.StatusUnauthorized, ""},
		{http.MethodPost, "deny?entry=localhost:5433", "guess", http.StatusUnauthorized, ""},
		{http.MethodGet, "databases", "tok", 200, "[" + closed + "]"},
		{http.MethodGet, "deny?entry=localhost:5433", "tok", http.StatusMethodNotAllowed, "POST only"},
		{http.MethodPost, "allow?entry=localhost:5433", "tok", 200, strings.Replace(closed, "false", "true", 1)},
		{http.MethodPost, "deny?entry=127.0.0.1:5433", "tok", http.StatusNoContent, ""},
		{http.MethodPost, "deny?entry=db.dev.corp:3306", "tok", http.StatusBadRequest, "no database is open there"},
		{http.MethodPost, "allow?entry=localhost:2375", "tok", http.StatusBadRequest, "the proxy never connects to that address"},
		{http.MethodPost, "allow?entry=git.dev.corp:21", "tok", http.StatusBadRequest, "no"},
		{http.MethodPost, "allow?entry=git.dev.corp:22", "tok", http.StatusNoContent, ""},
		{http.MethodPost, "deny?entry=git.dev.corp:22", "tok", http.StatusBadRequest, "no database is open there"},
	} {
		if code, body := call(c.method, c.path, c.token); code != c.code || c.body != "" && body != c.body {
			t.Errorf("%s %s: %d %s, want %d %s", c.method, c.path, code, body, c.code, c.body)
		}
	}
	if strings.Join(policy, " ") != "git.dev.corp:22" {
		t.Errorf("the policy has %v", policy)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "audit.ndjson"))
	for _, want := range []string{`"event":"policy_allow","entry":"localhost:5433","by":"user"`, `"event":"policy_deny","entry":"127.0.0.1:5433","by":"user"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the audit trail has no %s:\n%s", want, b)
		}
	}
}
