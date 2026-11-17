package sinkhole

import (
	"strings"
	"testing"

	"redactproxy/internal/alarm"
)

// §9 test 2, DNS path: a name the dictionary knows, looked up in clear, is
// answered as nonexistent and raises an alarm.
func TestKnownNameAlarms(t *testing.T) {
	var raised []alarm.Event
	h := start(t, Config{
		Known: func(name string) (string, string, bool) {
			return "id1", "hostname", strings.Contains(name, "db7.corp.example")
		},
		Alarm: func(e alarm.Event) { raised = append(raised, e) },
	})
	r := h.resolver("udp")
	if _, err := lookup(t, r, "ip4", "db7.corp.example."); !notFound(err) {
		t.Fatalf("a known name resolved: %v", err)
	}
	if _, err := lookup(t, r, "ip4", "x.db7.corp.example."); !notFound(err) {
		t.Fatalf("a name holding a known one resolved: %v", err)
	}
	if len(raised) != 2 || raised[0].Face != "dns" {
		t.Fatalf("alarms %+v", raised)
	}
	if _, err := lookup(t, r, "ip4", "example.org."); err != nil {
		t.Fatalf("an unknown name: %v", err)
	}
}
