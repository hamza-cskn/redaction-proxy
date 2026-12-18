package gateway

import (
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/audit"
)

// Each connection's destination is in the audit trail: let through with
// the allow entry that did it, or blocked with the reason.
func TestAuditDestinations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	aud, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newGW(t, harnessOpts{policy: PolicyConfig{Allow: []string{"*.raw.test:*"}, Uninspected: []string{"*.raw.test"}}, audit: aud})
	up := startUpstream(t, echo)
	h.realHost("a.raw.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "a.raw.test"), up.port))
	io.WriteString(c, "hi")
	if b, err := io.ReadAll(io.LimitReader(c, 2)); err != nil || string(b) != "hi" {
		t.Fatalf("echo: %q %v", b, err)
	}
	h.realHost("github.test")
	closedWithoutData(t, h.connect(t, netip.AddrPortFrom(h.lookup(t, "github.test"), 443)))
	aud.Close()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ls := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(ls) != 2 {
		t.Fatalf("lines: %s", b)
	}
	var got []audit.Event
	for _, l := range ls {
		var e audit.Event
		json.Unmarshal([]byte(l), &e)
		e.Time, e.Prev, e.Seq = time.Time{}, "", 0
		got = append(got, e)
	}
	want := []audit.Event{
		{Event: audit.Allowed, Face: "gateway", Host: "a.raw.test", Port: up.port, Entry: "*.raw.test:*"},
		{Event: audit.Blocked, Face: "gateway", Host: "github.test", Port: 443, Reason: "not allowlisted"},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d: %+v, want %+v", i+1, got[i], want[i])
		}
	}
}
