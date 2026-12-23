package launch

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/console"
	"redactproxy/internal/store"
)

// asked are the requests for approval that wait, or those the user has said
// no ("denied") or yes ("allowed") to; false: the proxy doesn't say.
func (r *Running) asked(of string) (ps []store.Approval, ok bool) {
	resp, err := r.console(http.MethodGet, "approvals?of="+of)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	ok = resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&ps) == nil
	return ps, ok
}

const silent = "The proxy doesn't answer."

// So many questions are put whole, and so many at all while others wait: an
// agent that asks without end doesn't push the first ones off the screen.
const atOnce, atMost = 3, 10

// question is what the console prints for a new request; "" for one too many.
func (r *Running) question(p store.Approval, flood *bool) string {
	was := *flood
	*flood = p.Open > atMost
	switch {
	case *flood && was:
		return ""
	case *flood:
		return "\nThe agent asks for more and more, so further questions show only when you type \"list\". Ctrl-C stops the agent."
	case p.Open > atOnce:
		return fmt.Sprintf("\n%s\n%d questions wait. To answer them, type: list", console.Brief(p), p.Open)
	}
	return "\n" + console.Question(p, r.Back)
}

// answer carries out "approve N" or "deny N". A line that says yes or no to
// nothing in particular decides nothing, even while one question is open: it
// could be another than the one the user has read, when that was decided in
// another window and the next came while they typed.
func (r *Running) answer(f []string) string {
	verdict, number := word(f[0]), ""
	if len(f) == 2 {
		number = word(f[1])
	}
	n, err := strconv.Atoi(number)
	if err != nil || n < 0 || verdict != "approve" && verdict != "deny" {
		return "Nothing was decided. " + r.whichOne()
	}
	resp, err := r.console(http.MethodPost, "decide?verdict="+verdict+"&n="+url.QueryEscape(number))
	if err != nil {
		return "Nothing was decided. " + silent
	}
	defer resp.Body.Close()
	var p store.Approval
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&p) != nil {
		return fmt.Sprintf("Nothing was decided: there is no question %d. %s", n, r.whichOne())
	}
	return console.Answer(p, verdict == "approve")
}

// whichOne says what to type to answer, with the numbers there are.
func (r *Running) whichOne() string {
	ps, ok := r.asked("")
	switch {
	case !ok:
		return silent
	case len(ps) == 0:
		return "No question waits for an answer."
	case len(ps) == 1:
		return fmt.Sprintf("Type the answer with its number: deny %d or approve %d", ps[0].N, ps[0].N)
	}
	var ns []string
	for _, p := range ps[:min(len(ps), 10)] {
		ns = append(ns, strconv.Itoa(p.N))
	}
	return fmt.Sprintf("Type the answer with its number, such as deny %s. %d questions wait: %s. \"list\" shows them", ns[0], len(ps), strings.Join(ns, ", "))
}

// isAnswer reports whether a line is meant for a question: the two answers,
// and what one types when asked for a yes or a no.
func isAnswer(f []string) bool {
	switch word(f[0]) {
	case "approve", "deny", "approved", "denied":
		return true
	case "yes", "y", "no", "n", "ok", "okay":
		return len(f) <= 2
	case "allow": // it takes a host
		return len(f) == 2 && strings.Trim(f[1], "#0123456789") == ""
	}
	return false
}

// word is a word of an answer without what people type around it: "Approve
// #0."
func word(s string) string { return strings.ToLower(strings.Trim(s, "#.,:;!()\"'`")) }

// questions is the first part of "list": what waits, and what was decided.
func (r *Running) questions() string {
	var b strings.Builder
	ps, ok := r.asked("")
	if !ok {
		return silent + "\n"
	}
	for i, p := range ps {
		if i == atMost {
			fmt.Fprintf(&b, "And %d more, which show once these are answered.\n", len(ps)-i)
			break
		}
		if i < atOnce {
			b.WriteString(console.Question(p, "") + "\n")
		} else {
			b.WriteString(console.Brief(p) + "\n")
		}
		if p.Count > 1 {
			fmt.Fprintf(&b, "The agent has tried it %d times.\n", p.Count)
		}
	}
	if len(ps) == 0 {
		b.WriteString("No question waits for an answer.\n")
	}
	for _, d := range []struct{ of, head, other string }{
		{"denied", "Denied, until the sandbox stops", "approve"},
		{"allowed", "Allowed, at later starts too", "deny"},
	} {
		as, _ := r.asked(d.of)
		slices.SortFunc(as, func(a, b store.Approval) int { return a.N - b.N })
		if len(as) > 0 {
			fmt.Fprintf(&b, "%s (\"%s N\" takes it back):\n", d.head, d.other)
		}
		for _, p := range as {
			times := ""
			if d.of == "denied" && p.Count > 1 {
				times = fmt.Sprintf(" (tried %d times)", p.Count)
			}
			fmt.Fprintf(&b, "  %d: %s%s\n", p.N, console.Deed(p), times)
		}
	}
	return b.String()
}
