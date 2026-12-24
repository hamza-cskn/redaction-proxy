package launch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"redactproxy/internal/database"
	"redactproxy/internal/gateway"
)

// localPorts are the ports of this computer that the proxy may reach (database.Relay): of the
// databases that the user opened here, on the command line of an earlier launch or in their
// policy file. The launcher keeps them itself and never asks the proxy, which has the
// sandbox's connections: nothing that got hold of that one reaches more.
type localPorts struct {
	console uint16 // the proxy's own, on this computer
	mu      sync.Mutex
	open    map[uint16]bool
}

func (l *localPorts) set(entry string, open bool) {
	if a, err := database.Parse(entry); err == nil && a.Host == database.Local {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.open[a.Port] = open
	}
}

func (l *localPorts) may(port uint16) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open[port] && port != l.console && !slices.Contains(database.Dockers, port)
}

// databases asks the proxy which databases are open, and which the files name.
func (r *Running) databases() ([]database.State, error) {
	resp, err := r.console(http.MethodGet, "databases")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the console says %s", resp.Status)
	}
	var out []database.State
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

// listenInside starts what has those databases on the sandbox's own loopback
// (database.Listen).
func (d docker) listenInside(ctx context.Context) error {
	if out, err := d.compose(ctx, nil, "exec", "-d", "-T", "sandbox", "redactproxy-selftest", "databases"); err != nil {
		return errors.New(lastLine(out, err))
	}
	return nil
}

// closedHere are the databases on this computer that the files name and that aren't open.
func closedHere(all []database.State) (out []database.Named) {
	for _, s := range all {
		if !s.Open && s.Host == database.Local {
			out = append(out, s.Named)
		}
	}
	return out
}

// askDatabases asks the user, in one question, whether the sandbox may use the databases on
// this computer that the files named before any sandbox ran (Saved.Unasked): what one wrote
// asks nothing. A yes does what "allow" does. It returns those of all that are left to tell
// of. Where nobody can answer, that is all of them, and the next launch asks. So it does
// after a launch that ended at the question, or before it.
func (r *Running) askDatabases(ctx context.Context, d Deps, all []database.State, named []database.Named) (rest []database.State, err error) {
	open := func(n database.Named) bool {
		return slices.ContainsFunc(all, func(s database.State) bool { return s.Open && s.Address == n.Address })
	}
	named = slices.DeleteFunc(slices.Clone(named), open)
	if len(named) == 0 || d.Ask == nil {
		return all, nil
	}
	named = named[:min(len(named), atStart)]
	q := "\nThis project's files name a database on your computer:\n"
	if len(named) > 1 {
		q = "\nThis project's files name databases on your computer:\n"
	}
	for _, n := range named {
		q += fmt.Sprintf("  %s (%s), in %s\n", n, clean(string(n.Kind)), gateway.Quiet(cleanTo(80, n.File)))
	}
	yes := d.Ask(q + "The app may need it to run. With a yes the agent can read and change what is in there, whichever project it belongs to. With an administrator's login it can also run programs on your computer. " +
		"If you don't know the address, or didn't write these files, say no.\nLet the agent use it?")
	if err := ctx.Err(); err != nil { // that was no answer
		return nil, err
	}
	for _, n := range named {
		if yes {
			fmt.Fprintln(d.Log, r.Command("allow "+n.String()))
		} else {
			fmt.Fprintf(d.Log, "%s stays closed. If the app needs it after all, type: allow %s\n", n, n)
		}
	}
	if s, err := readSaved(r.stateDir); err == nil {
		s.Unasked = nil
		if err := s.save(r.stateDir); err != nil {
			fmt.Fprintf(d.Log, "warning: your answer couldn't be saved, so the next launch asks again (%s)\n", clean(err.Error()))
		}
	}
	return slices.DeleteFunc(all, func(s database.State) bool {
		return slices.ContainsFunc(named, func(n database.Named) bool { return n.Address == s.Address })
	}), nil
}

// atStart is how many databases the launcher names, one a line.
const atStart = 5

// sayDatabases tells the user of the databases: those on this computer first, which most
// projects mean.
func sayDatabases(w io.Writer, all []database.State) {
	slices.SortStableFunc(all, func(a, b database.State) int { return rank(a) - rank(b) })
	for i, s := range all {
		if i == atStart {
			fmt.Fprintf(w, "There are %d more. To see them all, type: databases\n", len(all)-i)
			return
		}
		fmt.Fprintln(w, cleanTo(own, s.Say()))
	}
}

func rank(s database.State) int {
	if s.Host == database.Local {
		return 0
	}
	return 1
}

// allDatabases is the answer to "databases".
func (r *Running) allDatabases() string {
	all, err := r.databases()
	if err != nil {
		return silent
	} else if len(all) == 0 {
		return "No database is open to the sandbox. To open one, type: allow HOST:PORT"
	}
	var b strings.Builder
	for _, s := range all {
		b.WriteString(cleanTo(own, s.Say()) + "\n")
	}
	return strings.TrimSpace(b.String())
}

// openDatabase does what remains when the proxy took the user's word on s: the way to this
// computer, and the project's next launches.
func (r *Running) openDatabase(s database.State) string {
	r.ports.set(s.String(), true)
	next := ", in this project's next launches too"
	if err := rememberDatabase(r.stateDir, s.String(), true); err != nil {
		next = " until it stops: that could not be remembered (" + clean(err.Error()) + ")"
	}
	line := fmt.Sprintf("the sandbox can now use the database at %s%s. To close it, type: deny %s", s, next, s)
	if s.Host == database.Local && !s.Up {
		line += ". If it doesn't run yet, start it now"
	}
	return line
}

// closeDatabase is the answer to "deny HOST:PORT", for a, which was typed so.
func (r *Running) closeDatabase(a database.Address) string {
	r.ports.set(a.String(), false)
	forgot := rememberDatabase(r.stateDir, a.String(), false)
	resp, err := r.console(http.MethodPost, "deny?entry="+a.String())
	if err != nil {
		return "not closed: " + clean(err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		return "not closed: " + clean(strings.TrimSpace(string(b)))
	}
	line := fmt.Sprintf("the sandbox can't use the database at %s any more. To open it again, type: allow %s", a, a)
	if a.Host != database.Local {
		line += ". If your policy file has the host in \"allow\" and \"uninspected\", the sandbox reaches it by that still"
	}
	if errors.Is(forgot, errNotRemembered) {
		line += ". Your policy file opens it at the next launch: take it out of \"databases\" there"
	} else if forgot != nil {
		line += ". The next launch opens it again: that could not be saved (" + clean(forgot.Error()) + ")"
	}
	return line
}
