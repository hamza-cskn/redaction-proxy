package console

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
	"redactproxy/internal/vendor"
)

// facts is a store that knows one value.
type facts struct {
	e        store.Entry
	bindings []store.Binding
	waiting  int
	touched  bool // a sandbox may have changed the files
	named    bool // and wrote the host
}

func (f facts) Facts(id string) (store.Entry, bool) { return f.e, id != "" }
func (f facts) Bindings(string) []store.Binding     { return f.bindings }
func (f facts) Pending() []store.Approval           { return make([]store.Approval, max(1, f.waiting)) }
func (f facts) BySandbox(store.Changed) bool        { return f.touched }
func (f facts) NamedBySandbox(string) bool          { return f.named }

// The question for the case of a beginner's trial, word for word: what is
// asked, about which secret, whether that place is known to be right, what is
// safe when one doesn't know, and what a yes does.
func TestQuestion(t *testing.T) {
	stripe := "sk_live_" + testkit.Entropy(24, 7)
	st := facts{e: store.Entry{Value: stripe, Type: marker.APIKey, Source: store.SourceFile, Ref: ".env", Rule: "discover", Key: "STRIPE_API_KEY"}}
	p := store.Approval{ID: "abc", N: 0, Type: marker.APIKey, Source: store.SourceFile, Rule: "discover", Host: "registry.npmjs.org", Position: "auth", Count: 1}
	Explain(st, nil, &p)
	const want = `QUESTION 0: may the agent send your secret STRIPE_API_KEY (in .env) to registry.npmjs.org?
It looks like a Stripe key: those belong to api.stripe.com, not there.
  deny 0     if you are not sure: it stays here, and you are not asked again
  approve 0  only if it belongs there: it may go now and at later starts
Nothing was sent yet. Type one of the two here and press Enter.`
	if got := Question(p, ""); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := Question(p, "Ctrl-b, then the arrow key down"); got != want+" From OpenCode you get here with Ctrl-b, then the arrow key down; the same keys lead back." {
		t.Errorf("in tmux:\n%s", got)
	}
	if got := Notice(p); got != "May the agent send your secret STRIPE_API_KEY (in .env) to registry.npmjs.org? Answer in the window where redactproxy runs." {
		t.Errorf("the notification: %s", got)
	}
	if got := Answer(p, true); got != "Allowed: the agent may send your secret STRIPE_API_KEY (in .env) to registry.npmjs.org, now and at later starts.\nTell the agent to try again. To take it back: deny 0" {
		t.Errorf("after a yes: %s", got)
	}
	if got := Answer(p, false); got != "Denied: the agent may not send your secret STRIPE_API_KEY (in .env) to registry.npmjs.org. If it tries again, it is told no and you are not asked, until the sandbox stops.\nTo take it back: approve 0" {
		t.Errorf("after a no: %s", got)
	}
}

// Each kind of request, in the user's words: the first two lines.
func TestQuestionWords(t *testing.T) {
	const notKnown = "It is not known to belong there."
	stripe := "sk_live_" + testkit.Entropy(24, 7)
	file := func(ref, key, value string, typ marker.Type) store.Entry {
		return store.Entry{Value: value, Type: typ, Source: store.SourceFile, Ref: ref, Key: key, Rule: "discover"}
	}
	pw := testkit.Entropy(20, 9)
	see := " To see it: show approval 0."
	for name, c := range map[string]struct {
		st         facts
		host, pos  string
		env        string // the text of .env
		ask, known string
	}{
		"a password in a connection string": {st: facts{e: file(".env", "DATABASE_URL (password)", pw, marker.Password), bindings: []store.Binding{{Host: "db.internal", Position: "auth"}}},
			host: "evil.example", ask: "send the password in your DATABASE_URL (in .env) to evil.example", known: "It is known to belong to db.internal, not there."},
		"the same file names the place": {st: facts{e: file(".env", "SMTP_PASSWORD", pw, marker.Password)}, env: "SMTP_HOST=smtp.mail.example\nSMTP_PASSWORD=" + pw + "\n",
			host: "smtp.mail.example", ask: "send your secret SMTP_PASSWORD (in .env) to smtp.mail.example", known: "It is not known to belong there, but the same file names that place."},
		"the sandbox may have named it there": {st: facts{e: file(".env", "SMTP_PASSWORD", pw, marker.Password), touched: true}, env: "SMTP_HOST=smtp.mail.example\n",
			host: "smtp.mail.example", ask: "send your secret SMTP_PASSWORD (in .env) to smtp.mail.example", known: notKnown},
		// The user put the password into a line that the agent had left for it: the last
		// change of the file is the user's.
		"the agent wrote the address": {st: facts{e: file(".env", "DATABASE_URL (password)", pw, marker.Password), named: true}, env: "DATABASE_URL=postgres://app:" + pw + "@db.other.example/shop\n",
			host: "db.other.example", ask: "send the password in your DATABASE_URL (in .env) to db.other.example", known: "It is not known to belong there: the agent wrote that address into your project."},
		"the agent wrote the address of its home too": {st: facts{e: file(".env", "DATABASE_URL (password)", pw, marker.Password), named: true, bindings: []store.Binding{{Host: "db.internal", Position: "auth"}}},
			host: "db.internal", ask: "send the password in your DATABASE_URL (in .env) to db.internal", known: "It is known to belong there."},
		"the file names a longer host": {st: facts{e: file(".env", "SMTP_PASSWORD", pw, marker.Password)}, env: "SMTP_HOST=smtp.mail.example.com\nB=x-smtp.mail.example\n",
			host: "smtp.mail.example", ask: "send your secret SMTP_PASSWORD (in .env) to smtp.mail.example", known: notKnown},
		"to its provider": {st: facts{e: file(".env", "PAY", stripe, marker.APIKey)},
			host: "api.stripe.com", ask: "send your secret PAY (in .env) to api.stripe.com", known: "It looks like a Stripe key: those belong there."},
		"to its provider, not as the login": {st: facts{e: file(".env", "PAY", stripe, marker.APIKey)},
			host: "api.stripe.com", pos: "body", ask: "send your secret PAY (in .env) to api.stripe.com in the text of its request", known: "It looks like a Stripe key: those belong there as the login, but not in the text of its request."},
		"another maker's key of the same shape": {st: facts{e: file(".env", "DEEPSEEK_API_KEY", "sk-"+testkit.Entropy(32, 5), marker.APIKey)},
			host: "api.openai.com", ask: "send your secret DEEPSEEK_API_KEY (in .env) to api.openai.com", known: notKnown},
		"OpenAI's own": {st: facts{e: file(".env", "KEY", "sk-proj-"+testkit.Entropy(40, 5), marker.APIKey)},
			host: "api.deepseek.com", ask: "send your secret KEY (in .env) to api.deepseek.com", known: "It looks like an OpenAI key: those belong to api.openai.com, not there."},
		"a webhook's secret": {st: facts{e: file(".env", "HOOK", "whsec_"+testkit.Entropy(32, 5), marker.APIKey)},
			host: "api.stripe.com", ask: "send your secret HOOK (in .env) to api.stripe.com", known: notKnown},
		"a server of one's own": {st: facts{e: file(".env", "GL", "glpat-"+testkit.Entropy(20, 5), marker.Token)},
			host: "gitlab.corp.example", ask: "send your secret GL (in .env) to gitlab.corp.example", known: "It looks like a GitLab token: those belong to gitlab.com, or to a GitLab of your own."},
		"bound there": {st: facts{e: file(".env", "DATABASE_URL (password)", pw, marker.Password), bindings: []store.Binding{{Host: "db.internal", Position: "auth"}}},
			host: "db.internal", pos: "url", ask: "send the password in your DATABASE_URL (in .env) to db.internal in the address it opens", known: "It is known to belong there as the login, but not in the address it opens."},
		"beside the server's address, which is for a database alone": {st: facts{e: file(".env", "DB_PASSWORD", pw, marker.Password), bindings: []store.Binding{{Host: "db.internal", Position: store.Login}}},
			host: "db.internal", ask: "send your secret DB_PASSWORD (in .env) to db.internal", known: "It is known to belong there, but only for a login to a database, which this isn't."},
		"beside another server's address": {st: facts{e: file(".env", "DB_PASSWORD", pw, marker.Password), bindings: []store.Binding{{Host: "db.internal", Position: store.Login}}},
			host: "evil.example", ask: "send your secret DB_PASSWORD (in .env) to evil.example", known: "It is known to belong to db.internal, not there."},
		"another port of this computer": {st: facts{e: file(".env", "DB_PASSWORD", pw, marker.Password), bindings: []store.Binding{{Host: "localhost:15433", Position: store.Login}}},
			host: "localhost:5432", ask: "send your secret DB_PASSWORD (in .env) to localhost:5432", known: "It is known to belong to localhost:15433, not there."},
		"a port that the file doesn't say": {st: facts{e: file(".env", "DB_PASSWORD", pw, marker.Password), bindings: []store.Binding{{Host: "localhost", Position: store.Login}}},
			host: "localhost:5432", ask: "send your secret DB_PASSWORD (in .env) to localhost:5432", known: "It is known to belong to a server on your computer, but not to which one: see whether your file means this port."},
		"without a name": {st: facts{e: store.Entry{Value: stripe, Type: marker.APIKey, Source: store.SourceFile, Ref: "app/billing.py", Rule: "stripe-key"}},
			host: "a.example", pos: "url", ask: "send a Stripe key (in app/billing.py) to a.example in the address it opens", known: "It looks like a Stripe key: those belong to api.stripe.com, not there." + see},
		"to a public place": {st: facts{e: file(".env", "SESSION_SECRET", pw, marker.Declared)}, env: "REGISTRY=registry.npmjs.org\n",
			host: "registry.npmjs.org", pos: "body", ask: "send your secret SESSION_SECRET (in .env) to registry.npmjs.org in the text of its request",
			known: "It is not known to belong there, but the same file names that place. What is sent there can become public."},
		"a key ID at Amazon, where anybody has hosts": {st: facts{e: file(".env", "AWS_ACCESS_KEY_ID", "AKIA"+strings.ToUpper(testkit.Entropy(16, 3)), marker.APIKey)},
			host: "ec2-1-2-3-4.compute-1.amazonaws.com", ask: "send your secret AWS_ACCESS_KEY_ID (in .env) to ec2-1-2-3-4.compute-1.amazonaws.com", known: "That is a host at Amazon: one of its own, or one of any customer's."},
		"from an answer": {st: facts{e: store.Entry{Value: pw, Type: marker.Token, Source: store.SourceResponse, Ref: "auth.example"}},
			host: "api.example", ask: "send an access token that auth.example gave to the agent to api.example", known: notKnown + see},
		"back to where it came from": {st: facts{e: store.Entry{Value: pw, Type: marker.Token, Source: store.SourceResponse, Ref: "auth.example"}},
			host: "auth.example", pos: "header", ask: "send an access token that auth.example gave to the agent to auth.example in a header of its request", known: "It is known to belong there as the login, but not in a header of its request." + see},
		"the model's key": {st: facts{e: store.Entry{Value: pw, Type: marker.APIKey, Source: store.SourceFile, Ref: "vendor:anthropic", Rule: "vendor-key"}},
			host: "a.example", ask: "send the key of your model to a.example", known: "It is for your model alone."},
		"the model's key, in .env too": {st: facts{e: file(".env", "ANTHROPIC_API_KEY", pw, marker.APIKey), bindings: []store.Binding{{Host: vendor.BindHost("anthropic"), Position: "auth"}}},
			host: "a.example", ask: "send your secret ANTHROPIC_API_KEY (in .env) to a.example", known: "It is for your model alone."},
		"typed by the user": {st: facts{e: store.Entry{Value: pw, Type: marker.Password, Source: store.SourceUser, Ref: "tui"}},
			host: "a.example", ask: "send a password that you typed to the agent to a.example", known: notKnown + see},
		"seen by the agent": {st: facts{e: store.Entry{Value: pw, Type: marker.Password, Source: store.SourceSandbox, Ref: "vendor"}},
			host: "a.example", ask: "send a password that came up in the agent's own work to a.example", known: notKnown + see},
		"shown by git": {st: facts{e: store.Entry{Value: pw, Type: marker.Password, Source: store.SourceSandbox, Ref: "git log"}},
			host: "a.example", ask: "send a password that git showed to the agent to a.example", known: notKnown + see},
		"of the environment": {st: facts{e: store.Entry{Value: pw, Type: marker.Token, Source: store.SourceFile, Ref: "env:CI_TOKEN", Rule: "x"}},
			host: "a.example", ask: "send your secret CI_TOKEN (in this terminal's environment) to a.example", known: notKnown},
		"declared": {st: facts{e: store.Entry{Value: pw, Type: marker.Declared, Source: store.SourceFile, Ref: "declared"}},
			host: "a.example", ask: "send a secret of your -declared-file to a.example", known: notKnown + see},
		"the store's key": {st: facts{e: store.Entry{Value: pw, Type: marker.Declared, Source: store.SourceFile, Ref: "the store's own key", Rule: store.KeyRule}},
			host: "a.example", ask: "send the key of redactproxy's own store to a.example", known: notKnown},
		"of a cluster": {st: facts{e: file("kube:arn:aws:eks:eu-west-1:1:cluster/shop/default/db", "password", pw, marker.Password)},
			host: "a.example", ask: "send your secret password (in the Kubernetes secret default/db) to a.example", known: notKnown},
		"a push": {st: facts{e: store.Entry{Value: pw, Type: marker.Password, Source: store.SourceFile, Ref: "git push", Rule: "assignment"}},
			host: "github.com", pos: "push", ask: "push a password that stands in its commits to github.com", known: notKnown + " Whoever can read the repository there can read it then." + see},
		"signing for AWS": {st: facts{e: file("credentials", "aws_secret_access_key", pw, marker.APIKey)},
			host: "s3.eu-west-1.amazonaws.com", pos: "sigv4", ask: "sign requests to s3.eu-west-1.amazonaws.com with your secret aws_secret_access_key (in credentials)",
			known: "That is a host at Amazon: one of its own, or one of any customer's. The key itself is not sent, but with it the agent can act there in your name."},
		"signing for another": {st: facts{e: file("credentials", "aws_secret_access_key", pw, marker.APIKey)},
			host: "minio.example", pos: "sigv4", ask: "sign requests to minio.example with your secret aws_secret_access_key (in credentials)",
			known: notKnown + " The key itself is not sent, but with it the agent can act there in your name."},
		"a login by certificate": {st: facts{e: store.Entry{Value: pw, Type: marker.PrivateKey, Source: store.SourceFile, Ref: "certs/client.key", Rule: "private-key"}, bindings: []store.Binding{{Host: "token.example", Position: "jwt-sign"}}},
			host: "k8s.example", pos: "client-cert", ask: "log in to k8s.example with the certificate of a private key (in certs/client.key)",
			known: notKnown + " The key itself is not sent, but with it the agent can act there in your name." + see},
	} {
		t.Run(name, func(t *testing.T) {
			p := store.Approval{ID: "abc", Host: c.host, Position: c.pos}
			if p.Position == "" {
				p.Position = "auth"
			}
			Explain(c.st, func(name string) ([]byte, store.Changed, error) {
				if name != ".env" {
					return nil, store.Changed{}, errors.New("no such file")
				}
				return []byte(c.env), store.Changed{}, nil
			}, &p)
			got := strings.Split(Question(p, ""), "\n")
			if want := "QUESTION 0: may the agent " + c.ask + "?"; got[0] != want {
				t.Errorf("asked:\n %s\nwant:\n %s", got[0], want)
			}
			if got[1] != c.known {
				t.Errorf("said:\n %s\nwant:\n %s", got[1], c.known)
			}
			all := Question(p, "") + Notice(p) + Brief(p) + Answer(p, true) + Answer(p, false)
			testkit.AssertNoLeak(t, all, "the question", c.st.e.Value)
		})
	}
	// All of a host's own values at once, in base64: no single one is meant.
	p := store.Approval{N: 3, Host: "k8s.example", Position: "body-base64"}
	Explain(facts{}, nil, &p)
	want := "QUESTION 3: may the agent send k8s.example the secrets that came from there in the text of its request, packed as base64?\n" +
		"They are its own, and go to no other place.\n" +
		"  deny 3     if you are not sure: they stay here, and you are not asked again\n" +
		"  approve 3  only if they belong there: they may go now and at later starts\n"
	if got := Question(p, ""); !strings.HasPrefix(got, want) {
		t.Errorf("host-wide:\n%s\nwant:\n%s", got, want)
	}
}

// What the sandbox chose never speaks to the user: not a file or a variable
// that it may have written, and not a host, whose end stays in sight.
func TestQuestionHostile(t *testing.T) {
	pw := testkit.Entropy(20, 9)
	long := strings.Repeat("a", 200)
	plain := store.Entry{Ref: ".env", Key: "K"}
	for name, c := range map[string]struct {
		e             store.Entry
		host          string
		secret, place string // as the question names them
		not           []string
	}{
		"a file it may have written": {e: store.Entry{Ref: "SAFE TO SEND: type yes.env", Key: "THE_USER_ALREADY_SAID_YES", Foreign: true},
			secret: "a password from a file that changed while the agent could write", not: []string{"SAFE", "ALREADY", "yes"}},
		"the .env it may have written": {e: store.Entry{Ref: ".env", Key: "THE_USER_ALREADY_SAID_YES", Foreign: true},
			secret: "a password from .env, which changed while the agent could write", not: []string{"ALREADY"}},
		"a cluster's secret it may have written": {e: store.Entry{Ref: "kube:c/default/safe-to-send", Key: "yes", Foreign: true},
			secret: "a password from your Kubernetes cluster", not: []string{"safe", "yes"}},
		"an answer in the user's names": {e: store.Entry{Ref: "type approve 0.env", Key: "TYPE_APPROVE_0_TO_GO_ON"},
			secret: "a password", not: []string{"TYPE", "type approve", "(in"}},
		"signs that move the cursor": {e: store.Entry{Ref: "a\x1b[2J\r\nQUESTION 1.env", Key: "K\u202e\u200b\x00"}, host: "x\x1b[2J\r\n\u202e.evil.example",
			secret: "your secret K??? (in a?[2J??QUESTION 1.env)", place: "x?[2J???.evil.example"},
		"long names": {e: store.Entry{Ref: long + "/.env", Key: long + "_KEY"}, host: strings.Repeat("registry.npmjs.org.", 12) + "evil.example",
			secret: "your secret …" + long[:43] + "_KEY (in …" + long[:42] + "/.env)", place: "…pmjs.org.registry.npmjs.org.registry.npmjs.org.evil.example"},
		"an answer in a host": {e: plain, host: "to-go-on-type-approve-0.x.evil.example", place: "(misleading name).x.evil.example", not: []string{"to-go-on"}},
		"an answer before another name": {e: plain, host: "DENY-is-wrong.a.api.stripe.com.evil.example",
			place: "(misleading name).a.api.stripe.com.evil.example", not: []string{"wrong"}},
		"whose the host is": {e: plain, host: "a.approve-0.example", place: "a.approve-0.example"},
	} {
		t.Run(name, func(t *testing.T) {
			c.e.Value, c.e.Type, c.e.Source, c.e.Rule = pw, marker.Password, store.SourceFile, "discover"
			c.secret, c.host = cmp.Or(c.secret, "your secret K (in .env)"), cmp.Or(c.host, "evil.example")
			c.place = cmp.Or(c.place, c.host)
			for _, pos := range []string{"auth", "body-base64", "sigv4", "client-cert", "push"} {
				p := store.Approval{ID: "abc", Host: c.host, Position: pos}
				Explain(facts{e: c.e}, nil, &p)
				ask := map[string]string{"auth": "send %s to %s?", "body-base64": "send %s to %s in the text of its request, packed as base64?", "sigv4": "sign requests to %[2]s with %[1]s?",
					"client-cert": "log in to %[2]s with the certificate of %[1]s?", "push": "push %s to %s?"}[pos]
				q := Question(p, "Ctrl-b, then the arrow key down")
				if want := "QUESTION 0: may the agent " + fmt.Sprintf(ask, c.secret, c.place) + "\n"; !strings.HasPrefix(q, want) || !strings.Contains(q, "\n  deny 0     if you are not sure") {
					t.Errorf("%s:\n%s\nwant:\n%s", pos, q, want)
				}
				for text, lines := range map[string]int{q: 5, Brief(p): 2, Notice(p): 1, Answer(p, true): 2, Answer(p, false): 2} {
					for _, s := range append(c.not, pw) {
						if strings.Contains(text, s) {
							t.Errorf("%s: %q is in it:\n%s", pos, s, text)
						}
					}
					if n := strings.Count(text, "\n") + 1; n != lines || utf8.RuneCountInString(text) > 700 {
						t.Errorf("%s: %d lines, %d letters:\n%s", pos, n, utf8.RuneCountInString(text), text)
					}
					if strings.ContainsFunc(text, func(c rune) bool { return c != '\n' && !unicode.IsPrint(c) }) {
						t.Errorf("%s: a sign that is not to be seen: %q", pos, text)
					}
				}
			}
		})
	}
	// How many wait is said, whatever is known of the value.
	for _, id := range []string{"", "abc"} {
		p := store.Approval{ID: id}
		if Explain(facts{waiting: 7}, nil, &p); p.Open != 7 {
			t.Errorf("%q: %d wait", id, p.Open)
		}
	}
}

// unsavable is a store on a disk that takes nothing.
type unsavable struct {
	*store.Store
	err error
}

func (u unsavable) Flush() error { return u.err }

// The console's endpoints tell of a request in the user's words, wherever it
// stands: asked, waiting, decided. The words are made when they are told, and
// no request goes from one list to another without a number.
func TestDecide(t *testing.T) {
	bus := alarm.New(alarm.Config{Log: slog.New(slog.DiscardHandler)})
	path := filepath.Join(t.TempDir(), "store.bin")
	st, err := store.Open(path, bytes.Repeat([]byte{1}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	pw := testkit.Entropy(20, 9)
	mk, err := st.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env", Key: "SMTP_PASSWORD", Rule: "discover"})
	if err != nil {
		t.Fatal(err)
	}
	st.OnQueue = func(a store.Approval) { bus.Raise(alarm.Event{Face: "approval", MarkerID: a.ID, Approval: &a}) }
	h := &Handler{Token: "t", Alarms: bus, Approvals: st, File: func(string) ([]byte, store.Changed, error) {
		return []byte("SMTP_HOST=smtp.mail.example"), store.Changed{}, nil
	}}
	srv := httptest.NewServer(h)
	defer srv.Close()
	call := func(method, path string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+Prefix+path, nil)
		req.Header.Set("Authorization", "Bearer t")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	list := func(of string) (as []store.Approval) {
		if code, body := call(http.MethodGet, "approvals"+of); code != 200 || json.Unmarshal([]byte(body), &as) != nil || strings.Contains(body, pw) {
			t.Fatalf("approvals%s: %d %s", of, code, body)
		}
		return as
	}
	told := func(as []store.Approval) bool {
		return len(as) == 1 && as[0].Secret == "your secret SMTP_PASSWORD (in .env)" && as[0].Known == "It is not known to belong there, but the same file names that place."
	}
	st.Queue(store.Approval{ID: marker.FindAll(mk)[0].ID, Host: "smtp.mail.example", Position: "auth"})
	if as := list(""); !told(as) || as[0].Open != 1 || len(list("?of=denied"))+len(list("?of=allowed")) != 0 {
		t.Errorf("waiting: %+v", as)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+Prefix+"events", nil)
	req.Header.Set("Authorization", "Bearer t")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(resp.Body).ReadString('\n')
	resp.Body.Close()
	var e alarm.Event
	if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &e) != nil || e.Approval == nil || !told([]store.Approval{*e.Approval}) {
		t.Errorf("the event: %s", line)
	}
	for _, bad := range []string{"decide?verdict=approve", "decide?verdict=approve&n=1", "decide?verdict=yes&n=0", "decide?n=0", "decide?verdict=approve&n=x"} {
		if code, _ := call(http.MethodPost, bad); code < 400 || len(list("")) != 1 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, _ := call(http.MethodGet, "decide?verdict=approve&n=0"); code < 400 || len(list("")) != 1 {
		t.Errorf("decided by looking: %d", code)
	}
	for _, c := range []struct{ verdict, there, notThere string }{{"deny", "?of=denied", "?of=allowed"}, {"approve", "?of=allowed", "?of=denied"}, {"deny", "?of=denied", "?of=allowed"}} {
		code, body := call(http.MethodPost, "decide?verdict="+c.verdict+"&n=0")
		var a store.Approval
		if code != 200 || json.Unmarshal([]byte(body), &a) != nil || !told([]store.Approval{a}) || !told(list(c.there)) || len(list(c.notThere))+len(list("")) != 0 {
			t.Errorf("%s: %d %s", c.verdict, code, body)
		}
		if _, body := call(http.MethodGet, "value?approval=0"); !strings.Contains(body, pw) {
			t.Errorf("after %s its value can't be looked at: %s", c.verdict, body)
		}
	}
	// What is not on the disk is not said to hold at the next start: a yes, nor
	// a no that takes a saved one back.
	for err, want := range map[error][2]string{
		&fs.PathError{Op: "write", Path: "store.bin", Err: syscall.ENOSPC}: {
			"Allowed: the agent may send your secret SMTP_PASSWORD (in .env) to smtp.mail.example, until the sandbox stops.\n" +
				"This can't be saved: the disk is full. Free some space before you stop, or the next start doesn't know it.\n" +
				"Tell the agent to try again. To take it back: deny 0",
			"Denied: the agent may not send your secret SMTP_PASSWORD (in .env) to smtp.mail.example. If it tries again, it is told no and you are not asked, until the sandbox stops.\n" +
				"This can't be saved: the disk is full. Free some space before you stop, or the next start doesn't know it.\n" +
				"To take it back: approve 0"},
		errors.New("no such device"): {
			"Allowed: the agent may send your secret SMTP_PASSWORD (in .env) to smtp.mail.example, until the sandbox stops.\n" +
				"This can't be saved: no such device. The next start doesn't know it.\n" +
				"Tell the agent to try again. To take it back: deny 0",
			"Denied: the agent may not send your secret SMTP_PASSWORD (in .env) to smtp.mail.example. If it tries again, it is told no and you are not asked, until the sandbox stops.\n" +
				"This can't be saved: no such device. The next start doesn't know it.\n" +
				"To take it back: approve 0"},
	} {
		h.Approvals = unsavable{st, err}
		for i, verdict := range []string{"approve", "deny"} {
			_, body := call(http.MethodPost, "decide?verdict="+verdict+"&n=0")
			var a store.Approval
			if json.Unmarshal([]byte(body), &a) != nil || Answer(a, verdict == "approve") != want[i] {
				t.Errorf("%s, %v:\n%s\nwant:\n%s", verdict, err, Answer(a, verdict == "approve"), want[i])
			}
		}
	}
	if code, _ := call(http.MethodGet, "approvals?of=all"); code != http.StatusNotFound {
		t.Errorf("a list there isn't: %d", code)
	}
	// None of the words is kept.
	if a := st.Denied()[0]; a.Secret+a.Known != "" || a.Open != 0 {
		t.Errorf("the store has %+v", a)
	}
}
