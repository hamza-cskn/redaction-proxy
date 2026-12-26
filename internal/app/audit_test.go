package app

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/console"
	"redactproxy/internal/dblogin"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func readAudit(t *testing.T, path string) (string, []audit.Event) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := audit.Verify(bytes.NewReader(b)); err != nil || n == 0 {
		t.Fatalf("Verify: %d %v\n%s", n, err, b)
	}
	var es []audit.Event
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e audit.Event
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatal(err)
		}
		es = append(es, e)
	}
	return string(b), es
}

// A session's trail begins and ends with it, next to the store.
func TestAuditSession(t *testing.T) {
	var path string
	r := startAppWith(t, func(cfg *Config, _ *Listeners) {
		path = filepath.Join(filepath.Dir(cfg.StorePath), "audit.ndjson")
		cfg.AuditPath = path
	})
	r.ask(t, "x", "hello") // serves
	r.stop(t)
	_, es := readAudit(t, path)
	if len(es) != 2 || es[0].Event != audit.SessionStart || es[1].Event != audit.SessionStop {
		t.Fatalf("events: %+v", es)
	}
}

// The trail holds what was decided about values, never a value: the
// approvals asked and decided, a password put back, a value the user said
// is none, an allow entry. A host or an entry that is a value of the
// store is written as its marker.
func TestAuditHoldsNoValue(t *testing.T) {
	const (
		pw      = "Wombat-Battery-92"
		notOne  = "Correct-Horse-Staple-7"
		dbHost  = "db.acme-internal.corp"
		address = "10.77.1.9"
	)
	token := testkit.GitHub(5)
	values := []string{pw, notOne, dbHost, address, token}

	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(dir, "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	id := func(v string, typ marker.Type) string {
		mk, err := st.Register(v, typ, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "assignment"})
		if err != nil {
			t.Fatal(err)
		}
		return marker.FindAll(mk)[0].ID
	}
	pwID, notID, hostID, addrID, tokID := id(pw, marker.Password), id(notOne, marker.Password), id(dbHost, marker.Hostname),
		id(address, marker.IP), id(token, marker.Token)
	eng := detect.New(st, detect.Config{})
	path := filepath.Join(dir, "audit.ndjson")
	aud, err := audit.Open(path, log)
	if err != nil {
		t.Fatal(err)
	}
	aud.Hide = hideKnown(eng)
	bus := alarm.New(alarm.Config{Log: log})
	announceApprovals(st, bus, log, aud)
	pol, err := gateway.ParsePolicy(gateway.PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&console.Handler{Token: "tok", Alarms: bus, Approvals: st, Allow: pol.Allow, Audit: aud})
	defer srv.Close()
	post := func(path string, q url.Values) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+console.Prefix+path+"?"+q.Encode(), nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		want := http.StatusNoContent
		if path == "decide" { // it says what was decided
			want = http.StatusOK
		}
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %v: %v %v", path, q, resp, err)
		}
		resp.Body.Close()
	}

	st.Queue(store.Approval{ID: pwID, Host: dbHost, Position: "auth", Reason: "a database password that is not bound to this host"})
	st.Queue(store.Approval{ID: tokID, Host: address, Position: "header", Reason: "the secret is not bound to this host and field"})
	post("decide", url.Values{"n": {"0"}, "verdict": {"approve"}})
	post("decide", url.Values{"n": {"1"}, "verdict": {"deny"}})
	pwMk := marker.Format(marker.Password, pwID)
	if got, err := (dblogin.Passwords{Face: "postgres", Engine: eng, Store: st, Alarms: bus, Log: log, Audit: aud}).Resolve(pwMk, dbHost, 5432); err != nil || got.Value != pw {
		t.Fatalf("Resolve: %v", err)
	}
	post("exempt", url.Values{"id": {notID}})
	post("allow", url.Values{"entry": {dbHost + ":5432"}})
	aud.Close()

	s, es := readAudit(t, path)
	testkit.AssertNoLeak(t, s, "audit trail", values...)
	hostMk, addrMk := marker.Format(marker.Hostname, hostID), marker.Format(marker.IP, addrID)
	want := []audit.Event{
		{Event: audit.ApprovalAsked, Host: hostMk, MarkerID: pwID, Type: "password", Position: "auth", Reason: "a database password that is not bound to this host"},
		{Event: audit.ApprovalAsked, Host: addrMk, MarkerID: tokID, Type: "token", Position: "header", Reason: "the secret is not bound to this host and field"},
		{Event: audit.ApprovalGranted, Host: hostMk, MarkerID: pwID, Type: "password", Position: "auth", By: audit.ByUser},
		{Event: audit.ApprovalDenied, Host: addrMk, MarkerID: tokID, Type: "token", Position: "header", By: audit.ByUser},
		{Event: audit.Swapped, Face: "postgres", Host: hostMk, MarkerID: pwID, Type: "password", Position: "auth"},
		{Event: audit.FalsePositive, MarkerID: notID, Type: "password", By: audit.ByUser},
		{Event: audit.PolicyAllow, Entry: hostMk + ":5432", By: audit.ByUser},
	}
	if len(es) != len(want) {
		t.Fatalf("%d events, want %d:\n%s", len(es), len(want), s)
	}
	for i, w := range want {
		e := es[i]
		e.Seq, e.Time, e.Prev = 0, w.Time, ""
		if e != w {
			t.Errorf("event %d: %+v\nwant %+v", i+1, e, w)
		}
	}
}
