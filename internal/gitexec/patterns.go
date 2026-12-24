package gitexec

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

// A pattern asks git which names match it, and git has the real ones. Where the
// sandbox sees certs/<marker>.pem, "git ls-files 'certs/1*'" would say whether
// the address in that name begins with a 1, the next pattern its second digit.
// So a name with something hidden in it is matched as the sandbox knows it.
//
// The matching is git's all the same, and it is told by name what it can't know:
// each hidden name for which the pattern leaves it open, as something to take or
// to leave out. It is not asked whether the real name matches: a refusal, or a
// complaint that nothing did, would tell as much as a list. A plain path stays as
// it is. It has to have a whole part of a name right, and who has that knew it.

// name is a file's or a ref's.
type name struct {
	real string
	// Of one with something hidden in it: its bytes with a hole for each hidden
	// part, and what the sandbox sees.
	parts []rune
	shown string
}

// known is the name that the sandbox knows.
func (n name) known() string {
	if n.shown != "" {
		return n.shown
	}
	return n.real
}

// names remembers what was found out about names, for the next command: a
// history has tens of thousands.
type names struct {
	mu     sync.Mutex
	hidden map[string][][2]int // what is hidden in one part of a path
	seen   uint64              // the store's version at that time
	past   map[string]*past    // by repository
	wait   time.Duration       // for the names of a history
}

// past is the names of all files in the history before some commits.
type past struct {
	tips  []string
	files map[string]bool
}

// pathspec is an argument that names files.
type pathspec struct {
	arg  string // as it was given
	not  bool   // :!x leaves out what x takes
	fold bool   // :(icase)x
	path string // from the repository's root
	glob glob   // nil for a plain path
}

// newPathspec reads a, which policy.go let through. prefix is the directory that
// git runs in, "" or with a slash at its end.
func newPathspec(prefix, a string) pathspec {
	p := pathspec{arg: a}
	a, p.fold = strings.CutPrefix(a, ":(icase)")
	if !p.fold && strings.HasPrefix(a, ":") {
		for a = a[1:]; a != "" && strings.IndexByte("!^/", a[0]) >= 0; a = a[1:] {
			if a[0] == '/' {
				prefix = ""
			} else {
				p.not = true
			}
		}
		a = strings.TrimPrefix(a, ":")
	}
	dir := strings.HasSuffix(a, "/")
	if a = filepath.Clean(a); a == "." {
		a, dir = "", false
	}
	if dir {
		a += "/"
	}
	p.path = prefix + a
	if isGlob(a) || p.fold {
		p.glob = newGlob(prefix, a, p.fold)
	}
	return p
}

// takes reports whether git takes file for one that p names.
func (p pathspec) takes(file string) bool {
	in := strings.HasPrefix
	if p.fold {
		in = func(s, prefix string) bool {
			return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
		}
	}
	if p.path == "" || in(file, p.path) && (len(file) == len(p.path) || strings.HasSuffix(p.path, "/") || file[len(p.path)] == '/') {
		return true
	}
	return p.glob.matches(runes(file), false)
}

// open reports whether it depends on what is hidden in n if p takes it.
func (p pathspec) open(n name) bool {
	return n.parts != nil && !p.glob.matches(n.parts, false) && p.glob.matches(n.parts, true)
}

// valued are the options whose value can be the next argument, of the commands
// that take a pattern. policy.go checks that one like any other argument.
var valued = map[string][]string{
	"log":      {"--author", "--since", "--until", "--after", "--before", "--date", "--max-count", "--skip", "-n", "--diff-filter"},
	"diff":     {"--diff-filter"},
	"commit":   {"-m", "-am", "--message"},
	"stash":    {"-m", "--message"},
	"restore":  {"-s", "--source"},
	"checkout": {"-b", "-B"},
	"branch":   {"--format", "--sort", "--contains", "--merged", "--no-merged"},
	"tag":      {"-m", "--sort"},
}

func init() { valued["show"], valued["rev-list"] = valued["log"], valued["log"] }

// takesRevs are the commands with pathspecs that take revisions before them.
var (
	takesRevs  = []string{"log", "show", "diff", "rev-list", "checkout", "reset"}
	takesPaths = append([]string{"status", "ls-files", "add", "commit", "rm", "restore", "stash", "clean"}, takesRevs...)
)

// arguments parts those of a command: the pathspecs from the options, with their
// values, and the revisions (head). revs are the ones of head. There are no
// paths if none of them is a pattern.
func (s *Server) arguments(ctx context.Context, dir string, req Request) (head, revs, paths []string) {
	sub, args := req.Args[0], req.Args[1:]
	pattern := func(a string) bool {
		if a == notExported {
			return false // it looks at no name
		}
		return isGlob(a) || strings.HasPrefix(a, ":(") || strings.HasPrefix(a, ":!") || strings.HasPrefix(a, ":^")
	}
	if !slices.Contains(takesPaths, sub) || !slices.ContainsFunc(req.Paths, pattern) || sub == "stash" && req.Paths[0] != "push" {
		return nil, nil, nil
	}
	end := slices.Index(args, "--")
	if end >= 0 {
		args, paths = args[:end], slices.Clone(args[end+1:])
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, value, attached := strings.Cut(a, "=")
		isRev := func() bool { // "HEAD:app/[id]/page.tsx" is one too
			return end >= 0 || len(paths) == 0 && (!pattern(a) || strings.Contains(a[1:], ":")) && s.isRev(ctx, dir, a)
		}
		switch {
		case strings.HasPrefix(a, "-") && a != "-":
			head = append(head, a)
			if takes := slices.Contains(valued[sub], name); takes && !attached && i+1 < len(args) {
				i++
				value = args[i]
				head = append(head, value)
			}
			if sub == "restore" && value != "" {
				revs = append(revs, value)
			}
		case sub == "stash" && !slices.Contains(head, "push"):
			head = append(head, a)
		case slices.Contains(takesRevs, sub) && isRev():
			head, revs = append(head, a), append(revs, a)
		default:
			paths = append(paths, a)
		}
	}
	if !slices.ContainsFunc(paths, pattern) {
		return nil, nil, nil
	}
	return head, revs, paths
}

// isRev reports whether git takes a for a revision or a range of them.
func (s *Server) isRev(ctx context.Context, dir, a string) bool {
	out, err := s.command(ctx, dir, []string{"rev-parse", "--revs-only", a}).Output()
	return err == nil && len(out) > 0
}

// byKnownNames has a command's patterns answered by the names that the sandbox
// knows. It returns req as it is where these are the real ones. why is for the
// sandbox: it can't be done, or nothing matches.
func (s *Server) byKnownNames(ctx context.Context, dir string, req Request) (_ Request, why, err error) {
	switch req.Args[0] {
	case "clone", "version":
		return req, nil, nil // no repository yet
	case "fetch", "pull", "push":
		why, err = s.refspecs(ctx, dir, req)
	default:
		req, why, err = s.refPatterns(ctx, dir, req)
	}
	if why != nil || err != nil {
		return req, why, err
	}
	head, revs, paths := s.arguments(ctx, dir, req)
	if len(paths) == 0 {
		return req, nil, nil
	}
	prefix := ""
	if root, err := filepath.EvalSymlinks(s.repoOf(dir)); err == nil {
		if rel, err := filepath.Rel(root, dir); err == nil && rel != "." {
			prefix = filepath.ToSlash(rel) + "/"
		}
	}
	specs := make([]pathspec, len(paths))
	for i, a := range paths {
		specs[i] = newPathspec(prefix, a)
	}
	files, complains, err := s.within(ctx, dir, req, revs)
	if errors.Is(err, errNoPast) {
		return req, err, nil
	} else if err != nil {
		return req, nil, err
	}
	all, err := s.known(files, func(n name) bool {
		return slices.ContainsFunc(specs, func(p pathspec) bool { return p.open(n) })
	})
	if err != nil {
		return req, nil, err
	}
	list, why := knownList(specs, all, complains)
	sub := req.Args[0]
	switch {
	case why != nil:
		return req, why, nil
	case slices.Equal(list, paths):
		return req, nil, nil
	case slices.Contains(req.Opts, "--follow") && slices.ContainsFunc(all, func(n name) bool { return n.shown != "" }):
		return req, errors.New("--follow is for one file: give its name, without a pattern"), nil
	case sub == "clean" && slices.ContainsFunc(list, func(a string) bool { return strings.HasPrefix(a, take) }):
		// By its name git clean takes a directory without being told to (-d).
		return req, errors.New("the pattern takes a file or a directory whose name is redacted here: delete that in the workspace"), nil
	}
	req.Paths = append(slices.DeleteFunc(slices.Clone(req.Paths), func(a string) bool { return slices.Contains(paths, a) }), list...)
	req.Args = slices.Concat([]string{sub}, head, []string{"--"}, list)
	return req, nil, nil
}

// How git is told to take a name, or to leave it out.
const take, leave = ":(top,literal)", ":(exclude,top,literal)"

// knownList is the list of pathspecs that takes of all what specs take by the
// names that the sandbox knows. A name that one of specs leaves open has shown
// set. A command that complains does so of a path that matches nothing.
//
// What is left out comes first. Git (2.43) compares names only behind the
// directory that the other paths have in common, and cuts as much off what is to
// be left out, whatever stands there: with "certs/* :!xxxxxx1*" it leaves out
// what begins with a 1 in certs. It doesn't where one of these is the first.
func knownList(specs []pathspec, all []name, complains bool) (list []string, why error) {
	not := slices.DeleteFunc(slices.Clone(specs), func(p pathspec) bool { return !p.not })
	some := slices.DeleteFunc(slices.Clone(specs), func(p pathspec) bool { return p.not })
	open := func(p pathspec) bool {
		return slices.ContainsFunc(all, func(n name) bool { return n.shown != "" && p.open(n) })
	}
	takes := func(ps []pathspec, n name) bool {
		return slices.ContainsFunc(ps, func(p pathspec) bool { return p.takes(n.known()) })
	}
	taken := func(n name) bool { return (len(some) == 0 || takes(some, n)) && !takes(not, n) }
	var in, out []string // the names to take and to leave out
	for i, n := range all {
		if n.shown == "" {
			continue
		} else if taken(n) {
			in = append(in, take+n.real)
			continue
		}
		out = append(out, leave+n.real)
		// Behind a directory (within) come the files in it, which go with it.
		for _, f := range all[i+1:] {
			if !strings.HasPrefix(f.real, n.real) {
				break
			} else if strings.HasPrefix(f.real, n.real+"/") && taken(f) {
				return nil, errors.New("the pattern takes something of a directory whose name is redacted here; name the directory above it")
			}
		}
	}
	for _, p := range not {
		if !open(p) {
			list = append(list, p.arg)
			continue
		}
		// It could leave out one to take, and what is left out stays out. So it
		// goes, and what it leaves out is named; and that something is left out,
		// for "git add" does something else without any path.
		list = append(list, leave+".git")
		for _, n := range all {
			if p.takes(n.known()) && (len(some) == 0 || takes(some, n)) {
				out = append(out, leave+n.real)
			}
		}
	}
	slices.Sort(out)
	list = append(list, slices.Compact(out)...)
	if len(some) == 0 {
		return list, tooMany(list)
	}
	left := len(list)
	for _, p := range some {
		if complains && open(p) && !slices.ContainsFunc(all, func(n name) bool { return n.shown == "" && p.takes(n.real) }) {
			if !slices.ContainsFunc(all, func(n name) bool { return p.takes(n.known()) }) {
				return nil, noMatch(p.arg)
			}
			continue // the names are given
		}
		list = append(list, p.arg)
	}
	if list = append(list, in...); len(list) == left {
		return nil, noMatch(some[0].arg)
	}
	return list, tooMany(list)
}

// tooMany says why git can't have list. Linux takes 2 MB of arguments and macOS
// 1 MB, with the environment and a pointer to each.
func tooMany(list []string) error {
	size := 0
	for _, a := range list {
		size += len(a) + 1 + 8
	}
	if size < 1<<19 {
		return nil
	}
	return errors.New("this pattern could match too many files whose names are redacted here, or leaves out too many: " +
		"name a directory, or the files")
}

// noMatch is what git says of a path that isn't there.
func noMatch(p string) error { return fmt.Errorf("pathspec '%s' did not match any files", p) }

// within returns the files that a command can answer a pattern with, sorted, and
// whether it complains of one that matches none of them. Then it is those and no
// others. Where git takes a directory with nothing but new files for one name,
// it is among them.
func (s *Server) within(ctx context.Context, dir string, req Request, revs []string) (files []string, complains bool, err error) {
	has := func(opts ...string) bool {
		return slices.ContainsFunc(req.Opts, func(o string) bool { return slices.Contains(opts, o) })
	}
	root, sub := s.repoOf(dir), req.Args[0]
	tracked, untracked := []string{"-c"}, []string{"-o", "--exclude-standard"}
	switch complains = true; sub {
	case "log", "show", "rev-list":
		if revs = append(revs, "HEAD"); has("--all", "--branches", "--tags", "--remotes") {
			revs = append(revs, "--all")
		}
		files, err := s.history(ctx, dir, root, revs)
		return files, false, err
	case "diff", "reset":
		complains, revs, untracked = false, append(revs, "HEAD"), nil
	case "status":
		if complains, revs = false, []string{"HEAD"}; has("--ignored") {
			untracked = []string{"-o"}
		}
	case "clean":
		complains = false
	case "add":
		if has("-u", "--update") {
			untracked = nil
		} else if has("-f", "--force") {
			untracked = []string{"-o"}
		}
	case "stash":
		if !has("-u", "--include-untracked") { // with it, it is the "git add" in it that complains
			untracked = nil
		}
	case "commit":
		revs, untracked = []string{"HEAD"}, nil
	case "restore":
		if untracked = nil; has("-S", "--staged") {
			revs = append(revs, "HEAD")
		}
	case "checkout": // of a commit, or of the index
		if untracked = nil; len(revs) > 0 {
			tracked = nil
		}
	case "rm":
		complains, untracked = !has("--ignore-unmatch"), nil
	case "ls-files": // what it lists itself, and from where it runs
		complains, root, untracked = has("--error-unmatch"), dir, nil
		tracked = []string{}
		for _, o := range req.Opts {
			if o != "--error-unmatch" {
				tracked = append(tracked, o)
			}
		}
	}
	list := func(opts []string) (files []string) {
		if opts != nil && err == nil {
			var out []byte
			out, err = s.command(ctx, root, append([]string{"ls-files", "-z", "--full-name"}, opts...)).Output()
			files = fields(out)
		}
		return files
	}
	files, fresh := list(tracked), list(untracked)
	if err != nil {
		return nil, false, err
	}
	if sub == "status" || sub == "clean" {
		old := map[string]bool{".": true}
		dirs := func(files []string) (fresh []string) {
			for _, f := range files {
				for d := path.Dir(f); !old[d]; d = path.Dir(d) {
					old[d] = true
					fresh = append(fresh, d)
				}
			}
			return fresh
		}
		dirs(files)
		if fresh = append(fresh, dirs(fresh)...); sub == "clean" {
			files = nil
		}
	}
	files = append(files, fresh...)
	hashes, err := s.commits(ctx, dir, revs...)
	if err != nil {
		return nil, false, err
	}
	for _, h := range hashes {
		out, err := s.command(ctx, dir, []string{"ls-tree", "-r", "-z", "--name-only", "--full-tree", h}).Output()
		if exit := new(exec.ExitError); err != nil && !errors.As(err, &exit) { // a single file has none
			return nil, false, err
		}
		files = append(files, fields(out)...)
	}
	slices.Sort(files)
	return slices.Compact(files), complains, nil
}

// fields is a list that git ends with zeros.
func fields(out []byte) []string {
	return strings.FieldsFunc(string(out), func(r rune) bool { return r == 0 })
}

// commits returns what revs come to: hashes, with those too at which a range
// stops.
func (s *Server) commits(ctx context.Context, dir string, revs ...string) ([]string, error) {
	if len(revs) == 0 {
		return nil, nil
	}
	out, err := s.command(ctx, dir, append([]string{"rev-parse", "--revs-only"}, revs...)).Output()
	if exit := new(exec.ExitError); err != nil && !errors.As(err, &exit) { // there is none yet, or git says so itself
		return nil, err
	}
	hashes := strings.Fields(strings.ReplaceAll(string(out), "^", ""))
	slices.Sort(hashes)
	return slices.Compact(hashes), nil
}

var errNoPast = errors.New("the names in the history can't be read, or not in time, and some may be redacted: " +
	"give a directory or a file, without a pattern")

// history returns the name of every file that the history before revs has or
// had, sorted. It is read once, and from then on what is new in it.
func (s *Server) history(ctx context.Context, dir, root string, revs []string) ([]string, error) {
	tips, err := s.commits(ctx, dir, revs...)
	if err != nil {
		return nil, err
	}
	s.names.mu.Lock()
	defer s.names.mu.Unlock()
	p := s.names.past[root]
	if p == nil {
		p = &past{files: map[string]bool{}}
	}
	fresh := slices.DeleteFunc(slices.Clone(tips), func(h string) bool { return slices.Contains(p.tips, h) })
	if len(fresh) > 0 {
		short, cancel := context.WithTimeout(ctx, s.names.wait)
		defer cancel()
		err := s.readPast(short, dir, p, fresh)
		if err != nil && len(p.tips) > 0 { // git has thrown one of them away
			p = &past{files: map[string]bool{}}
			err = s.readPast(short, dir, p, tips)
		}
		if err != nil {
			s.cfg.Log.Warn("history not read", "err", s.told(err))
			return nil, errNoPast
		}
	}
	if s.names.past == nil {
		s.names.past = map[string]*past{}
	}
	s.names.past[root] = p
	return slices.Sorted(maps.Keys(p.files)), nil
}

// readPast adds the history of tips to p. A file comes into a history in some
// commit, by its first parent or as it stands where there is none: so all that
// any tree has are named.
func (s *Server) readPast(ctx context.Context, dir string, p *past, tips []string) error {
	cmd := s.command(ctx, dir, []string{"-c", "log.showRoot=true", "log", "-z", "--format=", "--name-only", "--no-renames", "--diff-merges=first-parent", "--stdin"})
	cmd.Stdin = strings.NewReader(strings.Join(tips, "\n") + "\n^" + strings.Join(p.tips, "\n^") + "\n")
	if len(p.tips) == 0 {
		cmd.Stdin = strings.NewReader(strings.Join(tips, "\n") + "\n")
	}
	out, err := cmd.Output()
	if err != nil {
		return err
	}
	for _, f := range fields(out) {
		p.files[f] = true
	}
	p.tips = append(p.tips, tips...)
	return nil
}

// known returns names with what the sandbox sees of those that have something
// hidden in them, as far as it matters.
func (s *Server) known(list []string, matters func(name) bool) ([]name, error) {
	s.names.mu.Lock()
	defer s.names.mu.Unlock()
	h := &s.names
	later := s.engine.Later()
	if h.hidden != nil && later.Version != h.seen {
		var all strings.Builder
		for part := range h.hidden {
			all.WriteString(part + "\n")
		}
		if later.In(all.String(), detect.ProfileDefault, h.seen) {
			h.hidden = nil
		}
	}
	if h.hidden == nil {
		h.hidden = map[string][][2]int{}
	}
	h.seen = later.Version
	names := make([]name, len(list))
	for i, f := range list {
		n := name{real: f}
		at := 0
		for _, part := range strings.Split(f, "/") {
			spans, ok := h.hidden[part]
			if !ok {
				var err error
				if spans, err = s.engine.HiddenInOutput(part, detect.ProfileDefault); err != nil {
					return nil, err
				}
				h.hidden[part] = spans
			}
			if len(spans) > 0 && n.parts == nil {
				n.parts = runes(f)
			}
			for _, sp := range spans {
				for j := sp[0]; j < sp[1]; j++ {
					n.parts[at+j] = hole
				}
			}
			at += len(part) + 1
		}
		if n.parts != nil {
			n.parts = slices.CompactFunc(n.parts, func(a, b rune) bool { return a == hole && b == hole })
			if matters(n) {
				var err error
				if n.shown, err = s.shownName(f); err != nil {
					return nil, err
				}
			}
			if n.shown == f { // the user has shown it since
				n.shown = ""
			}
		}
		names[i] = n
	}
	return names, nil
}

// shownName is what the sandbox sees of a name (fsproj.projectName).
func (s *Server) shownName(f string) (string, error) {
	parts := strings.Split(f, "/")
	for i, part := range parts {
		res, err := s.engine.Redact(part, detect.ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "git"})
		if err != nil {
			return "", err
		}
		parts[i] = res.Text
	}
	return strings.Join(parts, "/"), nil
}

// nowhere is a pattern that no ref can match.
const nowhere = ".."

var listsTags = regexp.MustCompile(`^(-l|--list|-n[0-9]*)$`)

// Where a format describes a commit, it can say by which refs.
var (
	describes   = regexp.MustCompile(`%[-+ ]?\(describe:[^)]*\)`)
	describesBy = regexp.MustCompile(`\b(match|exclude)=([^,)]*)`)
	anyRef      = []string{"refs/tags/", "refs/heads/", "refs/remotes/"}
)

// refPatterns does for the names of refs what byKnownNames does for those of
// files. Git has no way to leave one out, so the pattern goes, and the refs that
// match it are named.
func (s *Server) refPatterns(ctx context.Context, dir string, req Request) (_ Request, why, err error) {
	has := func(opts ...string) bool {
		return slices.ContainsFunc(req.Opts, func(o string) bool { return slices.Contains(opts, o) })
	}
	sub := req.Args[0]
	req.Args = eachFormat(req.Args, func(format string, _, _ *regexp.Regexp) string {
		return describes.ReplaceAllStringFunc(format, func(ph string) string {
			return describesBy.ReplaceAllStringFunc(ph, func(o string) string {
				name, pattern, _ := strings.Cut(o, "=")
				refs, no, e := s.refsFor(ctx, dir, pattern, anyRef...)
				if why, err = errors.Join(why, no), errors.Join(err, e); refs == nil {
					return o
				}
				for i, r := range refs {
					if refs[i] = name + "=" + r; strings.ContainsAny(r, ",)") {
						why = fmt.Errorf("argument %q: describe the commit with git describe", format)
					}
				}
				return strings.Join(refs, ",")
			})
		})
	})
	if why != nil || err != nil {
		return req, why, err
	}
	var listed []string // the kinds of refs among which an argument is looked for
	switch {
	case sub == "tag" && slices.ContainsFunc(req.Opts, listsTags.MatchString):
		listed = []string{"refs/tags/"}
	case sub == "branch" && has("-l", "--list", "--contains", "--merged", "--no-merged"):
		if listed = []string{"refs/heads/"}; has("-r", "--remotes") {
			listed = []string{"refs/remotes/"}
		} else if has("-a", "--all") {
			listed = append(listed, "refs/remotes/")
		}
	case !slices.Contains([]string{"describe", "log", "show", "rev-list"}, sub):
		return req, nil, nil
	}
	args := req.Args[1:]
	var first, rest []string
	for i := 0; i < len(args) && why == nil && err == nil; i++ {
		a := args[i]
		name, value, attached := strings.Cut(a, "=")
		var refs []string
		switch {
		case a == "--" && listed == nil: // files
			rest = append(rest, args[i:]...)
			i = len(args)
		case sub == "describe" && (name == "--match" || name == "--exclude"):
			if !attached && i+1 < len(args) {
				i++
				value = args[i]
			}
			if refs, why, err = s.refsFor(ctx, dir, value, anyRef...); refs == nil {
				refs = []string{value}
			}
			for _, r := range refs {
				rest = append(rest, name+"="+r)
			}
		case listed == nil && attached && (name == "--branches" || name == "--tags" || name == "--remotes"):
			kind := map[string]string{"--branches": "refs/heads/"}[name]
			if kind == "" {
				kind = "refs/" + name[2:] + "/"
			}
			if refs, why, err = s.refsFor(ctx, dir, value, kind); refs == nil {
				rest = append(rest, a)
				continue
			}
			// Given in the option, a name would be that of a directory. The
			// option stays, or git took HEAD where nothing matches.
			rest = append(rest, name+"="+nowhere)
			for _, r := range refs {
				if r != nowhere {
					first = append(first, kind+r)
				}
			}
		case listed != nil && slices.Contains(valued[sub], a) && i+1 < len(args):
			rest = append(rest, a, args[i+1])
			i++
		case listed != nil && !strings.HasPrefix(a, "-"):
			if refs, why, err = s.refsFor(ctx, dir, a, listed...); refs == nil {
				refs = []string{a}
			}
			rest = append(rest, refs...)
		default:
			rest = append(rest, a)
		}
	}
	req.Args = slices.Concat([]string{sub}, first, rest)
	return req, why, err
}

// refsFor returns the refs of some kinds, without that, which pattern matches by
// the names that the sandbox knows, or nowhere. It is nil if the pattern can
// stay: whatever is hidden in a name, it matches or doesn't.
func (s *Server) refsFor(ctx context.Context, dir, pattern string, kinds ...string) (refs []string, why, err error) {
	if !isGlob(pattern) {
		return nil, nil, nil
	}
	out, err := s.command(ctx, dir, append([]string{"for-each-ref", "--format=%(refname)"}, kinds...)).Output()
	if err != nil {
		return nil, nil, err
	}
	kindOf := func(ref string) string {
		return kinds[slices.IndexFunc(kinds, func(k string) bool { return strings.HasPrefix(ref, k) })]
	}
	globs := map[string]pathspec{}
	for _, k := range kinds {
		globs[k] = pathspec{path: k + pattern, glob: newGlob(k, pattern, false)}
	}
	all, err := s.known(strings.Fields(string(out)), func(n name) bool { return globs[kindOf(n.real)].open(n) })
	if err != nil || !slices.ContainsFunc(all, func(n name) bool { return n.shown != "" }) {
		return nil, nil, err
	}
	for _, n := range all {
		if k := kindOf(n.real); globs[k].glob.matches(runes(n.known()), false) {
			refs = append(refs, n.real[len(k):])
		}
	}
	if len(refs) == 0 {
		refs = []string{nowhere}
	}
	return refs, tooMany(refs), nil
}

// partOfAName is a star in a refspec that doesn't stand for whole parts of a
// ref's name, as the one of refs/heads/* does.
var partOfAName = regexp.MustCompile(`[^/:+^]\*|\*[^/:]`)

// refspecs says why the refspecs of a fetch, a pull or a push can't be given to
// git: by one it chooses among the names that the remote has, and nobody here
// knows these before.
func (s *Server) refspecs(ctx context.Context, dir string, req Request) (why, err error) {
	for _, r := range req.Paths[min(1, len(req.Paths)):] {
		if !partOfAName.MatchString(r) {
			continue
		}
		from, _, _ := strings.Cut(strings.TrimLeft(r, "+^"), ":")
		if ref, ok := strings.CutPrefix(from, "refs/"); req.Args[0] == "push" && !slices.Contains(req.Opts, "--prune") {
			if !ok { // git finds nothing by it
				continue
			}
			if refs, why, err := s.refsFor(ctx, dir, ref, "refs/"); err != nil || refs == nil && why == nil {
				if err != nil {
					return nil, err
				}
				continue
			}
		}
		return fmt.Errorf("%q: a star stands for a whole part of a name in this sandbox (refs/heads/*), or name the refs", r), nil
	}
	return nil, nil
}

// farPatterns takes the patterns of an ls-remote away: the remote's refs are
// asked for without, and onlyRefs leaves those that match by the names that the
// sandbox gets.
func farPatterns(req Request) (Request, []glob) {
	if req.Args[0] != "ls-remote" || !slices.ContainsFunc(req.Paths[1:], isGlob) {
		return req, nil
	}
	var asked []glob
	for _, p := range req.Paths[1:] {
		asked = append(asked, newGlob("", "*/"+p, false))
	}
	req.Args = append(slices.DeleteFunc(slices.Clone(req.Args), func(a string) bool { return a == "--" || !strings.HasPrefix(a, "-") }), "--", req.Paths[0])
	req.Args = append([]string{"ls-remote"}, req.Args...)
	req.Paths = req.Paths[:1]
	return req, asked
}

func onlyRefs(r Reply, req Request, asked []glob) Reply {
	if asked == nil || r.Code != 0 {
		return r
	}
	var out strings.Builder
	for _, l := range strings.SplitAfter(r.Stdout, "\n") {
		_, ref, ok := cutLast(strings.TrimSuffix(l, "\n"), "\t")
		if ok && slices.ContainsFunc(asked, func(g glob) bool { return g.matches(runes("/"+ref), false) }) {
			out.WriteString(l)
		}
	}
	if r.Stdout = out.String(); r.Stdout == "" && slices.Contains(req.Opts, "--exit-code") {
		r.Code = 2
	}
	return r
}
