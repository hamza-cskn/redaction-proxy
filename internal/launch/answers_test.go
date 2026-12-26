package launch

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/console"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// asking is a launcher's console on a proxy's, with one secret in the store.
// ask is a request of the agent's to send it to a host.
func asking(t *testing.T) (r *Running, st *store.Store, secret string, ask func(host string) (denied bool)) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{1}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	secret = "sk_live_" + testkit.Entropy(24, 7)
	mk, err := st.Register(secret, marker.APIKey, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover", Key: "STRIPE_API_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	bus := alarm.New(alarm.Config{Log: slog.New(slog.DiscardHandler)})
	st.OnQueue = func(a store.Approval) {
		bus.Raise(alarm.Event{Severity: alarm.Notice, Face: "approval", Kind: "a request waits for your approval", MarkerID: a.ID, Approval: &a, ConsoleOnly: true})
	}
	h := &console.Handler{Token: "t", Alarms: bus, Approvals: st}
	r = proxyAt(t, h.ServeHTTP, nil)
	id := marker.FindAll(mk)[0].ID
	return r, st, secret, func(host string) bool {
		return st.Queue(store.Approval{ID: id, Host: host, Position: "auth", Reason: "r"})
	}
}

// Only "approve" or "deny" with a question's number decides one. What people
// type else when they are asked something says what to type, and decides
// nothing: with one question open, too, which can be another by then.
func TestAnswers(t *testing.T) {
	r, st, secret, ask := asking(t)
	decided := func() int { return len(st.Allowed()) + len(st.Denied()) }
	words := []string{"y", "Y", "yes", "Yes!", "yes 0", "ok", "okay", "n", "no", "approve", "deny", "Approve", "approve it", "approve all", "approve *", "deny -1",
		"approve 0 1", "approve 0,1", "approve 0-1", "approve 0.1", "approve x0", "approve 0x0", "allow 0", "allow #0", "approved 0", "Denied", "approve 7", "approve 99999999999999999999"}
	for _, w := range words {
		if got := r.Command(w); got != "Nothing was decided. No question waits for an answer." && (w != "approve 7" || got != "Nothing was decided: there is no question 7. No question waits for an answer.") {
			t.Errorf("nothing asked, %q: %s", w, got)
		}
	}
	ask("registry.npmjs.org")
	for _, w := range append(words, "", " ", "0", "yes to all") {
		got := r.Command(w)
		if len(st.Pending()) != 1 || decided() != 0 {
			t.Fatalf("%q decided a question", w)
		}
		if strings.TrimSpace(w) != "" && !strings.HasPrefix(got, "Nothing was decided") && !strings.Contains(got, "is no command here") {
			t.Errorf("%q: %s", w, got)
		}
		if strings.HasPrefix(got, "Nothing was decided") && !strings.HasSuffix(got, "Type the answer with its number: deny 0 or approve 0") {
			t.Errorf("%q: %s", w, got)
		}
	}
	// Several: which ones.
	for i := range 12 {
		ask(fmt.Sprintf("%d.example", i))
	}
	if got := r.Command("approve"); got != `Nothing was decided. Type the answer with its number, such as deny 0. 13 questions wait: 0, 1, 2, 3, 4, 5, 6, 7, 8, 9. "list" shows them` || decided() != 0 {
		t.Errorf("several: %s", got)
	}

	what := "send your secret STRIPE_API_KEY (in .env) to registry.npmjs.org"
	if got := r.Command("Approve #0"); got != "Allowed: the agent may "+what+", now and at later starts.\nTell the agent to try again. To take it back: deny 0" || len(st.Allowed()) != 1 {
		t.Errorf("a yes: %s", got)
	}
	if got := r.Command("deny 0"); !strings.HasPrefix(got, "Denied: the agent may not "+what+".") || len(st.Allowed()) != 0 || len(st.Denied()) != 1 {
		t.Errorf("a yes that is taken back: %s", got)
	}
	if got := r.Command("\"deny 1\"."); !strings.HasPrefix(got, "Denied: ") || !strings.Contains(got, " to 0.example.") || !strings.HasSuffix(got, "To take it back: approve 1") {
		t.Errorf("a no: %s", got)
	}
	// What was decided can still be looked at.
	if got := r.Command("show approval 0"); !strings.HasSuffix(got, ":\n"+secret) {
		t.Errorf("show: %s", got)
	}
	// The agent tries on: nobody is asked, and the list says how often.
	r.Command("approve 2")
	for range 4 {
		if !ask("registry.npmjs.org") {
			t.Fatal("asked again")
		}
	}
	got := r.Command("list")
	testkit.AssertNoLeak(t, got, "the list", secret)
	for _, want := range []string{
		"QUESTION 3: may the agent " + strings.ReplaceAll(what, "registry.npmjs.org", "2.example") + "?\nIt looks like a Stripe key: those belong to api.stripe.com, not there.\n  deny 3 ",
		"\n  approve 5 ",
		"\nQUESTION 6: may the agent " + strings.ReplaceAll(what, "registry.npmjs.org", "5.example") + "?\nIt looks like a Stripe key: those belong to api.stripe.com, not there.\nQUESTION 7: ",
		"\nDenied, until the sandbox stops (\"approve N\" takes it back):\n  0: " + what + " (tried 5 times)\n  1: ",
		"\nAllowed, at later starts too (\"deny N\" takes it back):\n  2: ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the list has no %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "approve 6 ") || strings.Contains(got, "more, which show") {
		t.Errorf("the list:\n%s", got)
	}
}

// The first questions stay on the screen, whatever the agent asks after
// them, and few of them ring.
func TestQuestionsWithoutEnd(t *testing.T) {
	r, _, _, ask := asking(t)
	r.Back = "Ctrl-b, then the arrow key down"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out := make(chan string, 100)
	rang := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Watch(ctx, writer(func(s string) { out <- s }), func(alarm.Event) { rang++ })
	}()
	next := func() string {
		select {
		case s := <-out:
			return s
		case <-ctx.Done():
			t.Fatal("nothing was asked")
			return ""
		}
	}
	for i := range 11 {
		ask(fmt.Sprintf("%d.example", i))
		got := next()
		switch {
		case i < 3:
			if !strings.HasPrefix(got, fmt.Sprintf("\nQUESTION %d: may the agent send your secret STRIPE_API_KEY (in .env) to %d.example?\n", i, i)) ||
				!strings.Contains(got, fmt.Sprintf("\n  approve %d ", i)) || !strings.HasSuffix(got, " From OpenCode you get here with Ctrl-b, then the arrow key down; the same keys lead back.\n") {
				t.Errorf("question %d:%s", i, got)
			}
		case i < 10:
			if want := fmt.Sprintf("\nIt looks like a Stripe key: those belong to api.stripe.com, not there.\n%d questions wait. To answer them, type: list\n", i+1); !strings.HasPrefix(got, fmt.Sprintf("\nQUESTION %d: ", i)) || !strings.HasSuffix(got, want) {
				t.Errorf("question %d:%s", i, got)
			}
		default:
			if got != "\nThe agent asks for more and more, so further questions show only when you type \"list\". Ctrl-C stops the agent.\n" {
				t.Errorf("question %d:%s", i, got)
			}
		}
	}
	for i := range 20 {
		ask(fmt.Sprintf("more-%d.example", i))
	}
	if got := r.Command("list"); !strings.HasSuffix(got, "\nAnd 21 more, which show once these are answered.") || strings.Count(got, "QUESTION") != 10 {
		t.Errorf("the list:\n%s", got)
	}
	for i := range 28 { // three are left
		r.Command(fmt.Sprint("deny ", i))
	}
	ask("last.example")
	if got := next(); !strings.HasPrefix(got, "\nQUESTION 31: ") || !strings.HasSuffix(got, "4 questions wait. To answer them, type: list\n") {
		t.Errorf("asked in between, or not after: %s", got)
	}
	cancel()
	<-done
	if rang != 3 {
		t.Errorf("it rang %d times", rang)
	}
}

type writer func(string)

func (w writer) Write(p []byte) (int, error) { w(string(p)); return len(p), nil }
