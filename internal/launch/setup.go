package launch

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/store"
	"redactproxy/internal/tools"
)

// What a project's files ask for that is closed, the launcher asks about once,
// together, before anything is built: the hosts that its package files take
// packages from, the settings files that git ignores, the databases on this
// computer. The answer is kept in launch.json, outside the workspace, and no
// later start asks again, unless the files ask for something new.
//
// The files are the project's, and an agent may have written them. So nothing
// opens by what they say: each line is a name, the file that has it and the
// launcher's own words, and a person answers. Enter is a no. A line whose file
// changed while a sandbox could write is asked for by its number alone.

// The kinds of what is asked, as launch.json has them in Saved.Closed.
const (
	askHost     = "host"
	askFile     = "file"
	askDatabase = "database"
	askAllow    = "allow"
	askShown    = "shown"
)

// maxAsked is how many lines of a kind one start asks about. The rest is
// counted, stays closed, and is asked at the next.
const maxAsked = 12

// asked is one line of the question.
type asked struct {
	kind, key string
	say       string // what stands behind the name: the launcher's words and a file's name
	late      bool   // its file changed while a sandbox could write
}

func (a asked) id() string { return a.kind + " " + a.key }

// shown is a name of the project's, for the user to read: without what a
// terminal obeys and without an answer in it. One with a blank is in quotes,
// so that it can't read as a sentence of the launcher's.
func shown(name string) string {
	name = gateway.Quiet(cleanTo(100, name))
	if strings.ContainsAny(name, " \t") {
		return strconv.Quote(name)
	}
	return name
}

// closed returns what the project's files ask for and policy doesn't open,
// without what the user left closed before (all: with it), and how many lines
// more there are than one start asks about. wrote says whether a sandbox can
// have made a file's last change.
func (cfg *Config) closed(ctx context.Context, policy gateway.PolicyConfig, saved *Saved, wrote func(store.Changed) bool, all bool) (out []asked, more int, notes []string) {
	parsed, err := gateway.ParsePolicy(policy)
	if err != nil {
		return nil, 0, nil
	}
	late := func(file string) bool {
		fi, err := os.Stat(filepath.Join(cfg.Workspace, filepath.FromSlash(file)))
		return err != nil || wrote(store.ChangedOf(fi))
	}
	var of []asked
	add := func(a asked) {
		switch {
		case !all && slices.Contains(saved.Closed, a.id()):
		case slices.ContainsFunc(of, func(b asked) bool { return b.key == a.key }):
		case len(of) == maxAsked:
			more++
		default:
			of = append(of, a)
		}
	}
	next := func() { out, of = append(out, of...), nil }

	hosts, _ := tools.Hosts(cfg.Workspace)
	for _, h := range hosts {
		if !parsed.Allowed(h.Name, 443) {
			add(asked{kind: askHost, key: h.Name, say: h.What + " in " + shown(h.File), late: late(h.File)})
		}
	}
	// What the project's own file of proposals asks for. An agent can write
	// that file, and then all of its lines are that agent's.
	proposed := readProposals(cfg.Workspace)
	proposedLate := len(proposed.Downloads)+len(proposed.Allow)+len(proposed.IgnoredFiles)+len(proposed.Shown) > 0 && late(ProposalFile)
	for _, h := range proposed.Downloads {
		if !parsed.Allowed(h, 443) {
			add(asked{kind: askHost, key: h, say: ProposalFile + " asks for it", late: proposedLate})
		}
	}
	next()
	ignored := ignoredSettings(ctx, cfg.Workspace)
	for f := range ignoredBy(ctx, cfg.Workspace, proposed.IgnoredFiles) {
		if settingsText(cfg.Workspace, f) && !slices.ContainsFunc(ignored, func(i IgnoredFile) bool { return i.Path == f }) {
			ignored = append(ignored, IgnoredFile{Path: f, By: ProposalFile})
		}
	}
	slices.SortFunc(ignored, func(a, b IgnoredFile) int { return strings.Compare(a.Path, b.Path) })
	// The ignored files that the sandbox may get, now or by an earlier yes.
	letOrAsked := slices.Clone(saved.IgnoredFiles)
	for _, f := range ignored {
		if slices.Contains(saved.IgnoredFiles, f.Path) {
			continue
		}
		letOrAsked = append(letOrAsked, f.Path)
		say := shown(f.By) + " names it"
		if f.Template {
			say = "beside its template " + shown(f.By)
		}
		if fsproj.LetAsCode(f.Path) && !cfg.Paranoid {
			say += "; it is code: its code stays, and a weak password under a name that says nothing can show"
		}
		add(asked{kind: askFile, key: f.Path, say: say, late: late(f.By)})
	}
	next()
	open := map[string]bool{}
	for _, e := range policy.Databases {
		if a, err := database.Parse(e); err == nil {
			open[a.String()] = true
		}
	}
	for _, n := range namedDatabases(ctx, cfg.Workspace, letOrAsked) {
		if n.Host == database.Local && !open[n.String()] && int(n.Port) != cfg.HostPort && !slices.Contains(database.Dockers, n.Port) {
			add(asked{kind: askDatabase, key: n.String(), say: "(" + string(n.Kind) + ") in " + shown(n.File), late: wrote(n.changed)})
		}
	}
	next()
	for _, h := range proposed.Allow {
		if !allowed(parsed, h) {
			add(asked{kind: askAllow, key: h, say: ProposalFile + " asks for it", late: proposedLate})
		}
	}
	next()
	// Last, and not in paranoid mode: there nothing is shown as it is.
	if shown := slices.DeleteFunc(slices.Clone(proposed.Shown), func(p string) bool { return slices.Contains(saved.ShownPaths, p) }); len(shown) > 0 && !cfg.Paranoid {
		counts, err := discover.CountShown(cfg.Workspace, shown)
		for i, p := range shown {
			say := "how many files, can't be counted"
			if err == nil && counts[i] == 0 {
				say = "no file now"
			} else if err == nil {
				say = count(counts[i], "file")
			}
			add(asked{kind: askShown, key: p, say: say, late: proposedLate})
		}
	}
	next()
	// What a sandbox may have written comes last, under words of its own.
	slices.SortStableFunc(out, func(a, b asked) int {
		switch {
		case a.late == b.late:
			return 0
		case b.late:
			return -1
		}
		return 1
	})
	return out, more, proposed.Notes
}

// The launcher's words for each kind: what it is, and what a yes opens.
var askedAs = map[string]string{
	askHost: "Hosts to download from. Open, a program in the sandbox can download from one (GET, over HTTPS) and\n" +
		"send nothing there.",
	askFile: "Settings files that git ignores, so the sandbox doesn't have them. Open, the agent gets one as it gets\n" +
		"your .env: its secrets are stand-ins, and what the agent changes in it reaches your file.",
	askDatabase: "Databases on your computer. Open, the agent can read and change what is in there, whichever project it\n" +
		"belongs to. With an administrator's login it can also run programs on your computer.",
	askAllow: "Hosts to open for everything. Open, a program in the sandbox can send there too, and so what the agent\n" +
		"read in your project can go there. A secret of yours goes only where it belongs, as before.",
	askShown: "Files that the agent reads as they are, with the real values in them: its redactproxy.json asks for\n" +
		"that (\"" + exemptionKey + "\"). " + detect.ShownPrice,
}

// lateAs says the kind in a line that the agent may have written.
var lateAs = map[string]string{askHost: "a host, for downloads", askFile: "a settings file that git ignores", askDatabase: "a database on your computer",
	askAllow: "a host, for everything, sending too", askShown: "files that the agent reads as they are, real values too"}

const (
	askedLate = "Written or changed while the agent worked. Look at these before you open one: \"y\" leaves them closed,\n" +
		"and only a number opens one."
	askedHow = "Open them?  y: all   1 3: only these   Enter: none"
)

// block is the question: every line with its number, under its kind's words.
// again: it is "redactproxy setup" that asks, not a start.
func block(items []asked, more int, again bool, notes []string) string {
	var b strings.Builder
	things := "things that are"
	if len(items) == 1 {
		things = "one thing that is"
	}
	before := "Before the sandbox starts. "
	if again {
		before = ""
	}
	fmt.Fprintf(&b, "\n%sThis project's files ask for %s closed:\n", before, things)
	width := 0
	for _, a := range items {
		width = max(width, len(shown(a.key)))
	}
	heading := ""
	for i, a := range items {
		h := askedAs[a.kind]
		if a.late {
			h = askedLate
		}
		if h != heading {
			fmt.Fprintf(&b, "\n%s\n", h)
			heading = h
		}
		say := a.say
		if a.late { // these stand under no kind's words
			say = lateAs[a.kind] + ": " + say
		}
		fmt.Fprintf(&b, "  %-2d %-*s   %s\n", i+1, width, shown(a.key), say)
	}
	if more > 0 {
		fmt.Fprintf(&b, "\nThere are %d more, which stay closed: the next start asks about them.\n", more)
	}
	if len(notes) > 0 {
		b.WriteString("\n" + strings.Join(notes, "\n") + "\n")
	}
	b.WriteString("\nIf you didn't write these files and don't know a name, leave it closed: \"redactproxy setup\" asks again.\n")
	return b.String()
}

// chosenOf reads which of n lines the user chose: all means every line that
// isn't late. ok is false for what is no answer.
func chosenOf(typed string, items []asked) (chosen []bool, ok bool) {
	chosen = make([]bool, len(items))
	fields := strings.FieldsFunc(strings.ToLower(typed), func(c rune) bool { return c == ' ' || c == ',' || c == '\t' })
	switch {
	case len(fields) == 0, len(fields) == 1 && (fields[0] == "n" || fields[0] == "no" || fields[0] == "none"):
		return chosen, true
	case len(fields) == 1 && (fields[0] == "y" || fields[0] == "yes" || fields[0] == "all"):
		for i, a := range items {
			chosen[i] = !a.late
		}
		return chosen, true
	}
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > len(items) {
			return nil, false
		}
		chosen[n-1] = true
	}
	return chosen, true
}

// setup asks about what is closed, remembers the answer, and opens in policy
// what the user opened now or at an earlier start. Where nobody can answer it
// says what is closed, and the start goes on with all of it closed.
func (cfg *Config) setup(ctx context.Context, d Deps, policy *gateway.PolicyConfig, saved *Saved, wrote func(store.Changed) bool, all bool) error {
	// What they opened at an earlier start is open.
	if err := cfg.open(d, policy, saved); err != nil {
		return err
	}
	items, more, notes := cfg.closed(ctx, *policy, saved, wrote, all)
	if err := ctx.Err(); err != nil {
		return err
	}
	switch {
	case len(items) == 0:
		if !all {
			saved.sayOpened(d)
		}
	case d.Line == nil:
		fmt.Fprint(d.Log, block(items, more, all, notes)+"Nobody is here to answer, so all of it stays closed. To answer: redactproxy setup\n\n")
	default:
		chosen, ok := chosenOf(d.Line(ctx, block(items, more, all, notes)+askedHow), items)
		for tries := 0; !ok && tries < 2 && ctx.Err() == nil; tries++ {
			chosen, ok = chosenOf(d.Line(ctx, "That is no answer. "+askedHow), items)
		}
		if err := ctx.Err(); err != nil { // that was no answer
			return err
		}
		if !ok {
			chosen = make([]bool, len(items))
		}
		if err := cfg.answered(d, saved, items, chosen); err != nil {
			return err
		}
	}
	d.Log = io.Discard // what is left out was said above
	return cfg.open(d, policy, saved)
}

// answered remembers which lines the user opened and which not, and says it.
func (cfg *Config) answered(d Deps, saved *Saved, items []asked, chosen []bool) error {
	said := map[string][]string{}
	var left []string
	for i, a := range items {
		saved.Closed = slices.DeleteFunc(saved.Closed, func(id string) bool { return id == a.id() })
		if !chosen[i] {
			saved.Closed = append(saved.Closed, a.id())
			left = append(left, shown(a.key))
			continue
		}
		said[a.kind] = append(said[a.kind], shown(a.key))
		switch a.kind {
		case askHost:
			saved.Downloads = append(saved.Downloads, a.key)
		case askAllow:
			saved.Allow = append(saved.Allow, a.key)
		case askShown:
			saved.ShownPaths = append(saved.ShownPaths, a.key)
		case askFile:
			saved.IgnoredFiles = append(saved.IgnoredFiles, a.key)
		case askDatabase:
			saved.Databases = append(saved.Databases, a.key)
			saved.Unasked = slices.DeleteFunc(saved.Unasked, func(n database.Named) bool { return n.String() == a.key })
		}
	}
	for _, k := range []struct{ kind, words string }{{askHost, "Open for downloads: "}, {askAllow, "Open for everything: "}, {askFile, "The sandbox gets: "}, {askShown, "The agent reads as they are: "}, {askDatabase, "The sandbox can use the database at: "}} {
		if len(said[k.kind]) > 0 {
			fmt.Fprintln(d.Log, k.words+strings.Join(said[k.kind], ", ")+".")
		}
	}
	switch {
	case len(said) == 0:
		fmt.Fprintln(d.Log, "All of it stays closed. Where the project needs one of them, the console says what was refused and what to type; \"redactproxy setup\" asks again.")
	case len(left) > 0:
		fmt.Fprintln(d.Log, "Left closed: "+strings.Join(left, ", ")+".")
	}
	if len(said) > 0 {
		fmt.Fprintln(d.Log, "Kept for this project. \"redactproxy setup\" shows it again and takes it back.")
	}
	fmt.Fprintln(d.Log)
	return saved.save(cfg.StateDir)
}

// sayOpened is the one line of a start that asks nothing, of what the user
// opened at an earlier one.
func (s *Saved) sayOpened(d Deps) {
	var parts []string
	if n := len(s.Downloads); n > 0 {
		parts = append(parts, count(n, "host")+" for downloads")
	}
	if n := len(s.IgnoredFiles); n > 0 {
		parts = append(parts, count(n, "ignored settings file"))
	}
	if n := len(s.ShownPaths); n > 0 {
		parts = append(parts, count(n, "path")+" of files that the agent reads as they are")
	}
	if len(parts) > 0 {
		fmt.Fprintf(d.Log, "As you set it up: %s (\"redactproxy setup\" shows them).\n", strings.Join(parts, ", "))
	}
}

// open adds to policy what the user opened at this start's question or an
// earlier one, and gives the proxy the ignored files that they let in.
func (cfg *Config) open(d Deps, policy *gateway.PolicyConfig, saved *Saved) error {
	changed := false
	for _, h := range saved.Downloads {
		if _, err := gateway.ParsePolicy(gateway.PolicyConfig{Downloads: []string{h}}); err != nil || !tools.HostName(h) {
			fmt.Fprintf(d.Log, "warning: a remembered host for downloads is left out: %s\n", shown(h))
		} else if !slices.Contains(policy.Downloads, h) {
			policy.Downloads, changed = append(policy.Downloads, h), true
		}
	}
	if parsed, err := gateway.ParsePolicy(*policy); err == nil {
		for _, e := range saved.Allow {
			if _, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{e}}); err == nil && !allowed(parsed, e) && !slices.Contains(policy.Allow, e) {
				policy.Allow, changed = append(policy.Allow, e), true
			}
		}
	}
	for _, e := range saved.Databases {
		if _, err := database.Parse(e); err == nil && !slices.Contains(policy.Databases, e) {
			policy.Databases, changed = append(policy.Databases, e), true
		}
	}
	// A path that the project's file no longer has counts no more.
	if still := readProposals(cfg.Workspace).Shown; !cfg.Paranoid {
		for _, p := range saved.ShownPaths {
			if slices.Contains(still, p) && !slices.Contains(policy.Unredacted, p) && len(policy.Unredacted) < detect.MaxShownPaths {
				policy.Unredacted, changed = append(policy.Unredacted, p), true
			}
		}
	}
	cfg.let = nil
	for _, f := range saved.IgnoredFiles {
		if settingsText(cfg.Workspace, f) {
			cfg.let = append(cfg.let, f)
		}
	}
	if !changed {
		return nil
	}
	return cfg.writePolicy(*policy)
}

// Setup is "redactproxy setup": it says what the user opened at a start's
// question, asks again about all that is closed, what they left closed before
// too, and takes back what they name. show: it says it and asks nothing. While
// the project's sandbox runs it only shows: that one has its answers already.
func Setup(ctx context.Context, workspace, stateDir string, show bool, d Deps) error {
	cfg := Config{Workspace: workspace}
	var err error
	if cfg.StateDir, err = StateDirOr(stateDir, workspace); err != nil {
		return err
	}
	saved, err := readSaved(cfg.StateDir)
	if err != nil {
		return err
	}
	cfg.PolicyFile = saved.PolicyFile
	policy, err := cfg.policy()
	if err != nil {
		return err
	}
	cfg.Paranoid = policy.Mode == gateway.ModeParanoid
	for _, e := range saved.Allow {
		if _, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{e}}); err == nil {
			policy.Allow = append(policy.Allow, e)
		}
	}
	policy.Databases = append(policy.Databases, saved.Databases...)
	_, statErr := os.Stat(filepath.Join(cfg.StateDir, savedFile))
	started := statErr == nil
	running := false
	if started {
		out, err := docker{run: d.Run, project: projectOf(workspace)}.compose(ctx, nil, "ps", "-q")
		running = err != nil || strings.TrimSpace(out) != "" // not known: as if it ran
	}
	// Whether an agent wrote a file, the store knows. Where it can't be asked,
	// every file may be one's.
	wrote := func(store.Changed) bool { return running }
	if st, _, err := openKept(cfg.StateDir, d); err != nil {
		wrote = func(store.Changed) bool { return true }
	} else if st != nil && !running {
		st.SandboxGone(saved.Stopped)
		wrote = st.BySandbox
	}

	var open []string
	for _, k := range []struct {
		words string
		names []string
	}{{"Open for downloads", saved.Downloads}, {"Open for everything", saved.Allow}, {"Ignored settings files that the sandbox gets", saved.IgnoredFiles}, {"Databases that the sandbox can use", saved.Databases},
		{"Paths whose files the agent reads as they are, while " + ProposalFile + " has them", saved.ShownPaths}} {
		if len(k.names) > 0 {
			shownNames := make([]string, len(k.names))
			for i, n := range k.names {
				shownNames[i] = shown(n)
			}
			fmt.Fprintf(d.Log, "%s: %s.\n", k.words, strings.Join(shownNames, ", "))
			open = append(open, k.names...)
		}
	}
	if len(open) == 0 {
		fmt.Fprintln(d.Log, "Nothing is open that a start of this project asked about.")
	}
	ask := !show && !running && started && d.Line != nil
	if !ask {
		if items, more, notes := cfg.closed(ctx, policy, &saved, wrote, true); len(items) > 0 {
			fmt.Fprint(d.Log, block(items, more, true, notes))
		} else {
			fmt.Fprintln(d.Log, strings.Join(append(notes, "This project's files ask for nothing that is closed."), "\n"))
		}
		switch {
		case show:
		case running:
			fmt.Fprintln(d.Log, "The sandbox of this project runs, with the answers it started with. To change them, stop it first: Ctrl-C in its window, or redactproxy stop.")
		case !started:
			fmt.Fprintln(d.Log, "This project wasn't started yet. Its first start asks this: redactproxy")
		default:
			fmt.Fprintln(d.Log, "Nobody is here to answer: run it in a terminal.")
		}
		return ctx.Err()
	}
	if items, _, notes := cfg.closed(ctx, policy, &saved, wrote, true); len(items) == 0 {
		fmt.Fprintln(d.Log, strings.Join(append(notes, "This project's files ask for nothing that is closed."), "\n"))
	} else if err := cfg.setup(ctx, d, &policy, &saved, wrote, true); err != nil {
		return err
	}
	if len(open) == 0 {
		return nil
	}
	name := strings.TrimSpace(d.Line(ctx, "To take one back, type its name as it stands above. Enter: all of it stays"))
	if err := ctx.Err(); err != nil || name == "" {
		return err
	}
	kind := ""
	for _, k := range []struct {
		kind string
		of   *[]string
	}{{askHost, &saved.Downloads}, {askAllow, &saved.Allow}, {askFile, &saved.IgnoredFiles}, {askDatabase, &saved.Databases}, {askShown, &saved.ShownPaths}} {
		if slices.Contains(*k.of, name) {
			*k.of = slices.DeleteFunc(*k.of, func(n string) bool { return n == name })
			kind = k.kind
		}
	}
	if kind == "" {
		fmt.Fprintf(d.Log, "Nothing that is open has that name: %s. Nothing changed.\n", shown(name))
		return nil
	}
	saved.Closed = append(saved.Closed, asked{kind: kind, key: name}.id())
	if err := saved.save(cfg.StateDir); err != nil {
		return err
	}
	fmt.Fprintf(d.Log, "Closed again from the next start on: %s.\n", shown(name))
	return nil
}
