package launch

import (
	"bufio"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/store"
)

func blockedHost(host, port string) alarm.Event {
	return alarm.Event{Severity: alarm.Notice, Face: "gateway", Kind: "a connection from the sandbox was blocked: the destination is not in the policy's allow list",
		Dest: host + ":" + port, Detail: "to allow it, type: allow " + host, Allow: host, ConsoleOnly: true}
}

// watched is what Watch prints, line by line; end ends it.
func watched(t *testing.T, c *consoleRig) (next func() string, end func()) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pr, pw := io.Pipe()
	c.r.watched = true // nothing of the self-test's comes first
	go func() { c.r.Watch(ctx, pw, nil); pw.Close() }()
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		for sc := bufio.NewScanner(pr); sc.Scan(); {
			lines <- sc.Text()
		}
	}()
	return func() string {
		t.Helper()
		select {
		case l := <-lines:
			return l
		case <-time.After(10 * time.Second):
			t.Fatal("no line")
			return ""
		}
	}, cancel
}

func setGather(t *testing.T, d time.Duration) {
	was := gather
	gather = d
	t.Cleanup(func() { gather = was })
}

// Hosts that were blocked one after the other are one line, which names each once.
// What matters more doesn't wait for it: an address, an alarm, a question. When the
// console ends, what it still had is told.
func TestBlockedHostsTogether(t *testing.T) {
	setGather(t, time.Hour)
	c := newConsoleRig(t)
	next, end := watched(t, c)
	c.bus.Raise(blockedHost("crl3.digicert.com", "80"))
	c.bus.Raise(blockedHost("crl3.digicert.com", "443"))
	c.bus.Raise(blockedHost("s.symcb.com", "80"))
	c.bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "gateway", Kind: "a connection from the sandbox was blocked: an address", Dest: "169.254.169.254:80", ConsoleOnly: true})
	if l := next(); !strings.Contains(l, "destination=169.254.169.254:80") {
		t.Fatalf("an address waits: %s", l)
	}
	c.bus.Raise(alarm.Event{Face: "files", Kind: "known value written to a file", Path: "a.txt"})
	if l := next(); !strings.Contains(l, "ALARM") {
		t.Fatalf("an alarm waits: %s", l)
	}
	c.bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "approval", Approval: &store.Approval{N: 0, Type: "password", Host: "db.internal", Open: 1}})
	for l := next(); !strings.Contains(l, "QUESTION 0"); l = next() {
		if l != "" {
			t.Fatalf("a question waits: %s", l)
		}
	}
	c.bus.Raise(blockedHost("www.microsoft.com", "80"))
	c.bus.Raise(alarm.Event{Face: "files", Kind: "the last one"})
	for l := next(); !strings.Contains(l, "the last one"); l = next() { // the rest of the question
		if strings.Contains(l, "digicert") {
			t.Fatalf("told too early: %s", l)
		}
	}
	end()
	want := "NOTICE [gateway] connections from the sandbox to 3 hosts were blocked: they are not in the policy's allow list; " +
		"destinations=crl3.digicert.com, s.symcb.com, www.microsoft.com; to allow one, type: allow HOST"
	if l := next(); len(l) < 9 || l[9:] != want {
		t.Errorf("got %s\nwant %s", l, want)
	}
	if l := next(); l != "" {
		t.Errorf("more: %s", l)
	}
}

// After a while the line comes by itself. One host alone is told as ever, and what
// comes later has a line of its own.
func TestBlockedHostsAfterAWhile(t *testing.T) {
	setGather(t, 50*time.Millisecond)
	c := newConsoleRig(t)
	next, _ := watched(t, c)
	for _, host := range []string{"repo.jellyfin.org", "fonts.gstatic.com"} {
		c.bus.Raise(blockedHost(host, "443"))
		want := "NOTICE [gateway] a connection from the sandbox was blocked: the destination is not in the policy's allow list; destination=" +
			host + ":443; to allow it, type: allow " + host
		if l := next(); len(l) < 9 || l[9:] != want {
			t.Errorf("got %s\nwant %s", l, want)
		}
	}
}

// A long line names every host too, and two names together are no answer to a
// question, nor does one move the cursor.
func TestDescribeHosts(t *testing.T) {
	var es []alarm.Event
	for i := range 64 {
		es = append(es, blockedHost(strings.Repeat("a", 60)+string(rune('a'+i%26))+strings.Repeat("b", i/26)+".test", "443"))
	}
	l := describeHosts(es)
	for _, e := range es {
		if !strings.Contains(l, e.Allow) {
			t.Errorf("%s isn't named", e.Allow)
		}
	}
	l = describeHosts([]alarm.Event{blockedHost("x.approve", "443"), blockedHost("0.test", "443"), blockedHost("a\x1b[2J.test", "443")})
	if strings.Contains(l, "approve") || strings.Contains(l, "\x1b") || !strings.Contains(l, "to 3 hosts") {
		t.Error(l)
	}
}
