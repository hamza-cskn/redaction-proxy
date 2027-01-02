package launch

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"redactproxy/internal/alarm"
	"redactproxy/internal/console"
	"redactproxy/internal/database"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
)

// seq is the number of the proxy's last event; 0 if the console doesn't
// say.
func (r *Running) seq() uint64 {
	var s struct{ Seq uint64 }
	r.read(context.Background(), "status", &s)
	return s.Seq
}

// Watch prints the proxy's alarms and notices until ctx is done, and calls
// notify for each alarm and each request that waits for approval. It
// reconnects when the stream drops. A sandbox that is gone ends it too, with
// an error that says so: nothing would ever be printed here again. A second
// call goes on where the first one was.
func (r *Running) Watch(ctx context.Context, out io.Writer, notify func(alarm.Event)) error {
	hosts := &together{out: out}
	defer hosts.tell()
	out = hosts
	if !r.proxied {
		go r.watchProposals(ctx, out)
	}
	// The connections the gateway blocked before the console opened are
	// the self-test's, dialed on purpose: no news.
	if !r.watched {
		r.watched, r.quiet = true, r.seq()
	}
	silent, said, flood := 0, "", false
	tell := func(e alarm.Event) {
		p := e.Approval
		if e.Allow != "" {
			hosts.add(e)
		} else if p == nil {
			fmt.Fprintln(out, Describe(e))
		} else if text := r.question(*p, &flood); text != "" {
			fmt.Fprintln(out, text)
		}
		if (e.Severity == alarm.Alarm || p != nil && p.Open <= atOnce) && notify != nil {
			notify(e)
		}
	}
	for ctx.Err() == nil {
		resp, err := r.console(ctx, http.MethodGet, fmt.Sprintf("events?after=%d", r.after))
		if silent++; err == nil {
			if resp.StatusCode == http.StatusOK {
				silent, said = 0, ""
			}
			r.follow(resp.Body, tell)
			resp.Body.Close()
		}
		if silent >= 3 {
			why, gone := r.silence(ctx)
			if ctx.Err() == nil && gone {
				return errors.New(why)
			} else if ctx.Err() == nil && why != said {
				fmt.Fprintln(out, why)
				said = why
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(again):
		}
	}
	return nil
}

// follow hands over the events of the proxy's stream until that ends.
func (r *Running) follow(stream io.Reader, tell func(alarm.Event)) {
	for sc := bufio.NewScanner(stream); sc.Scan(); {
		data, ok := strings.CutPrefix(sc.Text(), "data: ")
		var e alarm.Event
		if !ok || json.Unmarshal([]byte(data), &e) != nil {
			continue
		}
		r.after = e.Seq
		if e.Face != "gateway" || e.Seq > r.quiet {
			tell(e)
		}
	}
}

// again is how long the console waits before it asks for the events anew.
var again = 2 * time.Second

// silence is why the proxy doesn't answer its console, and whether it is
// gone for good.
func (r *Running) silence(ctx context.Context) (why string, gone bool) {
	if r.proxied { // it is this very program
		return "The proxy doesn't answer at the moment. This window tries on.", false
	}
	out, err := r.dc.compose(ctx, nil, "ps", "-q", "proxy")
	switch {
	case err != nil:
		return "Docker doesn't answer, so the sandbox can't work: start Docker again. This window waits for it.", false
	case strings.TrimSpace(out) != "":
		return "The proxy doesn't answer at the moment. This window tries on.", false
	}
	log, _ := r.dc.compose(ctx, nil, "logs", "--no-color", "--tail", "50", "proxy")
	if why := proxyError(log); why != "" {
		return "the proxy stopped, and the sandbox with it: " + why, true
	}
	return "the sandbox was stopped, by Docker or from another window", true
}

// console calls the proxy's console.
func (r *Running) console(ctx context.Context, method, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d/__redactproxy/%s", r.HostPort, path), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.ConsoleToken)
	return http.DefaultClient.Do(req)
}

// read reads into v what the console has at path.
func (r *Running) read(ctx context.Context, path string, v any) error {
	resp, err := r.console(ctx, http.MethodGet, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the console says %s", resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// say calls the console and returns the answer's text, and whether the call
// did what was asked.
func (r *Running) say(method, path string) (string, bool) {
	resp, err := r.console(context.Background(), method, path)
	if err != nil {
		return err.Error(), false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return strings.TrimSpace(string(b)), resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent
}

// Commands is the console's help line. What was replaced without an event
// has no number: an address in a settings file.
const Commands = "You can type: list, approve N, deny N, show N, fp N (or show and fp with what stands in a value's place), allow HOST[:PORT], databases, deny HOST:PORT, resume, stop. Ctrl-C stops everything too."

// ProxiedCommands is the help line where there is no sandbox.
const ProxiedCommands = "You can type: list, show N, fp N (or show and fp with what the model sees in a value's place), resume, stop. Ctrl-C stops it too."

// proxiedCommand is Command where there is no sandbox: nothing asks for approval.
func (r *Running) proxiedCommand(f []string) string {
	switch {
	case f[0] == "list" && len(f) == 1:
		return cmp.Or(strings.TrimSpace(r.alarms()), "nothing was hidden yet in what the agent sent")
	case f[0] == "fp" && len(f) == 2:
		if body, ok := r.say(http.MethodPost, "exempt?"+valueQuery(f[1])); !ok {
			return clean(body)
		}
		return "that value is no longer treated as a secret: the model gets it as it is from now on"
	case f[0] == "show" && len(f) == 2:
		return r.show(valueQuery(f[1]))
	case f[0] == "resume" && len(f) == 1:
		if body, ok := r.say(http.MethodPost, "resume"); !ok {
			return clean(body)
		}
		return "resumed"
	case f[0] == "help" || f[0] == "?":
		return ProxiedCommands
	}
	return "\"" + clean(f[0]) + "\" is no command here, or is typed another way. " + ProxiedCommands
}

// Command runs one console command the user typed. It returns what to
// print.
func (r *Running) Command(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	if r.proxied {
		return r.proxiedCommand(f)
	}
	if len(f) == 2 && word(f[0]) == "deny" {
		if a, err := database.Parse(f[1]); err == nil {
			return r.closeDatabase(a)
		}
	}
	switch {
	case isAnswer(f):
		return r.answer(f)
	case f[0] == "databases" && len(f) == 1:
		return r.allDatabases()
	case f[0] == "list" && len(f) == 1:
		return strings.TrimSpace(r.questions() + r.alarms())
	case f[0] == "fp" && len(f) == 2:
		if body, ok := r.say(http.MethodPost, "exempt?"+valueQuery(f[1])); !ok {
			return clean(body)
		}
		return "that value is no longer treated as a secret: it is not hidden again, from the sandbox and the model either, and its markers stay as they are"
	case f[0] == "show" && (len(f) == 2 || len(f) == 3 && f[1] == "approval"):
		if len(f) == 3 {
			return r.show("approval=" + url.QueryEscape(f[2]))
		}
		return r.show(valueQuery(f[1]))
	case f[0] == "allow" && len(f) == 2:
		return r.allow(f[1])
	case f[0] == "resume" && len(f) == 1:
		if body, ok := r.say(http.MethodPost, "resume"); !ok {
			return clean(body)
		}
		return "resumed"
	case f[0] == "help" || f[0] == "?":
		return Commands
	case slices.Contains([]string{"list", "show", "fp", "allow", "resume", "databases"}, f[0]):
		return "\"" + f[0] + "\" is typed another way. " + Commands
	}
	return "\"" + clean(f[0]) + "\" is no command here. " + Commands
}

// valueQuery names a value in a query: an event's number, or a marker ID, a
// marker or a stand-in.
func valueQuery(s string) string {
	if _, err := strconv.ParseUint(s, 10, 64); err == nil && len(s) < marker.IDLen {
		return "n=" + s
	}
	return "id=" + url.QueryEscape(s)
}

// alarms is the second part of "list": the last events about values.
func (r *Running) alarms() string {
	var es []alarm.Event
	if r.read(context.Background(), "alarms", &es) != nil || len(es) == 0 {
		return ""
	}
	const last = 20
	head := "alarms and notices about values"
	if len(es) > last {
		head += fmt.Sprintf(" (the last %d of %d)", last, len(es))
		es = es[len(es)-last:]
	}
	var b strings.Builder
	b.WriteString(head + ":\n")
	for _, e := range es {
		b.WriteString(Describe(e) + "\n")
	}
	return b.String()
}

// show is the answer to "show", for the value that the query names.
func (r *Running) show(query string) string {
	body, ok := r.say(http.MethodGet, "value?"+query)
	var v console.Value
	if !ok || json.Unmarshal([]byte(body), &v) != nil {
		return clean(body)
	}
	// The value as it is, unless it could draw on the terminal.
	if strings.ContainsFunc(v.Value, func(c rune) bool { return !unicode.IsPrint(c) }) {
		v.Value = strconv.Quote(v.Value)
	}
	return "a " + clean(v.Type) + " value, " + clean(v.Origin) + ":\n" + v.Value
}

// allow is the answer to "allow", for the entry as it was typed.
func (r *Running) allow(typed string) string {
	body, ok := r.say(http.MethodPost, "allow?entry="+url.QueryEscape(typed))
	if !ok {
		return "not allowed: " + clean(body)
	}
	// The launcher opens what the user typed, and nothing that the proxy says instead.
	a, _ := database.Parse(typed)
	if s := (database.State{}); json.Unmarshal([]byte(body), &s) == nil && s.Open {
		if s.Address != a {
			return "not allowed: the proxy answered for another address"
		}
		return r.openDatabase(s)
	}
	// The proxy took the entry: it is a valid one.
	entry := strings.ToLower(typed)
	if err := rememberAllow(r.stateDir, entry); err != nil {
		why := clean(err.Error())
		if t, ok := Full(err).(*Trouble); ok {
			why = t.Cause
		}
		return fmt.Sprintf("the sandbox may now reach %s, until the sandbox stops: it could not be remembered (%s). "+
			"To keep it, add %q to \"allow\" in your policy file.", entry, why, entry)
	}
	return fmt.Sprintf("the sandbox may now reach %s. It is remembered for this project's next launches (launch -forget drops it).", entry)
}

// clean is text for the console that may hold the sandbox's: a path, a
// host. Nothing in it moves the cursor or starts a line, and it is cut to
// a length.
func clean(s string) string { return cleanTo(200, s) }

// own is that length for a sentence of the proxy's own that has a host in it twice.
const own = 700

func cleanTo(max int, s string) string {
	cut := false
	if len(s) > max {
		s, cut = s[:max], true
	}
	s = strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return '?'
		}
		return c
	}, s)
	if cut {
		s += "…"
	}
	return s
}

// Describe is one line for the console: when, what happened, what kind of
// value it is about and where that was first found, where it happened,
// what the proxy did, and what the user can type. It never holds a value.
func Describe(e alarm.Event) string {
	if e.Approval != nil {
		return console.Notice(*e.Approval)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %-6s", e.Time.Local().Format("15:04:05"), strings.ToUpper(string(e.Severity)))
	if e.MarkerID != "" {
		fmt.Fprintf(&b, " #%d", e.Seq)
	}
	fmt.Fprintf(&b, " [%s] %s", clean(e.Face), clean(e.Kind))
	if e.Type != "" {
		b.WriteString(": a " + clean(e.Type) + " value")
		if e.Origin != "" {
			b.WriteString(", " + clean(e.Origin))
		}
	}
	for _, kv := range [][2]string{{"path", e.Path}, {"destination", e.Dest}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "; %s=%s", kv[0], gateway.Quiet(clean(kv[1])))
		}
	}
	if e.Detail != "" {
		b.WriteString("; " + gateway.Quiet(clean(e.Detail)))
	}
	if e.Count > 1 {
		fmt.Fprintf(&b, "; %d times", e.Count)
	}
	switch {
	case e.MarkerID == "":
	case e.OfMarker:
		fmt.Fprintf(&b, ". \"show %d\" prints the value (marker %s)", e.Seq, clean(e.MarkerID))
	case e.TooLarge:
		fmt.Fprintf(&b, ". It is too large to show; \"fp %d\" says it is no secret (ID %s)", e.Seq, clean(e.MarkerID))
	default:
		fmt.Fprintf(&b, ". \"show %d\" prints the value, \"fp %d\" says it is no secret (marker %s)", e.Seq, e.Seq, clean(e.MarkerID))
	}
	return b.String()
}
