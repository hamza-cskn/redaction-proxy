package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/audit"
)

func TestAuditCmd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.ndjson")
	if err := auditCmd([]string{"-state-dir", dir}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no audit trail") {
		t.Fatalf("no file: %v", err)
	}
	l, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(audit.Event{Event: audit.SessionStart})
	l.Record(audit.Event{Event: audit.Blocked, Face: "gateway", Host: "github.com", Port: 443, Reason: "not allowlisted"})
	l.Record(audit.Event{Event: audit.Swapped, Face: "egress", Host: "api.github.com", Port: 443, MarkerID: "77bd", Type: "token", Position: "auth"})
	l.Record(audit.Event{Event: audit.PolicyAllow, Entry: "github.com", By: audit.ByUser})
	l.Close()

	var out bytes.Buffer
	if err := auditCmd([]string{"-state-dir", dir, "-n", "3"}, &out); err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{
		`#2 destination_blocked face=gateway host=github.com:443 reason="not allowlisted"`,
		`#3 secret_swapped face=egress host=api.github.com:443 marker=token/77bd position=auth`,
		`#4 policy_allow entry=github.com by=user`,
	}
	if len(got) != len(want) {
		t.Fatalf("output:\n%s", out.String())
	}
	for i, w := range want {
		if _, rest, _ := strings.Cut(got[i], " #"); "#"+rest != w || len(got[i]) < len("2006-01-02 15:04:05 ") {
			t.Errorf("line %d: %q, want time then %q", i, got[i], w)
		}
	}

	out.Reset()
	if err := auditCmd([]string{"-state-dir", dir, "-verify"}, &out); err != nil || !strings.Contains(out.String(), "OK: 4 events") {
		t.Fatalf("verify: %v %s", err, out.String())
	}
	b, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(b, []byte("github.com"), []byte("gitlab.com"), 1), 0o600)
	if err := auditCmd([]string{"-state-dir", dir, "-verify"}, &out); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("tampered: %v", err)
	}
}
