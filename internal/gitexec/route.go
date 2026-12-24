package gitexec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"redactproxy/internal/fsproj"
)

// The sandbox has two gits. What concerns the user's repository is the proxy's.
// All else is the image's own, which has no key of the user's and reaches the
// network like any program of the sandbox: a package manager clones to its
// cache, a program asks for git's help or for a setting of its home.
//
// The shim tells them apart, in the sandbox, where the image's git can be called
// without it. So no rule rests on this. The proxy asks no less of what it gets,
// and what can't be told goes there, as all did before.

// Options that stand before the command. The first have a value, behind a "=" or
// in the next argument.
var (
	globalValues = []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source", "--super-prefix"}
	globalFlags  = []string{"-p", "--paginate", "-P", "--no-pager", "--no-replace-objects", "--no-lazy-fetch", "--no-optional-locks",
		"--no-advice", "--bare", "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--exec-path"}
	aboutGit = []string{"-h", "--help", "--html-path", "--man-path", "--info-path", "--list-cmds"}
)

// The options of the commands that name a repository, with a value and without.
var (
	cloneValues = []string{"-b", "--branch", "-c", "--config", "--depth", "-j", "--jobs", "-o", "--origin", "--filter", "--reference",
		"--reference-if-able", "--template", "-u", "--upload-pack", "--shallow-since", "--shallow-exclude", "--server-option", "--revision",
		"--bundle-uri", "--ref-format"}
	cloneFlags = []string{"-l", "--local", "--no-local", "--no-hardlinks", "-s", "--shared", "--dissociate", "-q", "--quiet", "-v", "--verbose",
		"--progress", "-n", "--no-checkout", "--reject-shallow", "--no-reject-shallow", "--bare", "--mirror", "--sparse",
		"--also-filter-submodules", "--single-branch", "--no-single-branch", "--tags", "--no-tags", "--recurse-submodules", "--recursive",
		"--shallow-submodules", "--no-shallow-submodules", "--remote-submodules", "--no-remote-submodules", "-4", "--ipv4", "-6", "--ipv6"}
	initValues   = []string{"-b", "--initial-branch", "--template", "--object-format", "--ref-format"}
	initFlags    = []string{"-q", "--quiet", "--bare", "--shared"}
	remoteValues = []string{"-o", "--server-option", "--upload-pack", "--exec", "--sort"}
	remoteFlags  = []string{"-h", "--heads", "-b", "--branches", "-t", "--tags", "--refs", "-q", "--quiet", "--exit-code", "--get-url", "--symref"}
)

// history are the commands that do the same whatever folder is the work tree.
var history = []string{"describe", "log", "show", "rev-parse", "rev-list", "show-ref", "symbolic-ref", "merge-base", "ls-files", "branch",
	"tag", "remote", "config", "ls-remote", "fetch", "push", "version"}

// given is a git command line as somebody gave it.
type given struct {
	at               string   // where git is: the current folder, or where -C leads
	gitDir, workTree string   // what an option names, or the environment
	byOption         bool     // gitDir is an option's
	opts             []string // the other options before the command
	line             []string // the command and what follows it
}

// route says whose a git command is that was given in dir: the image's own
// (own), or the proxy's, which gets call. tree is the workspace.
func route(args []string, dir, tree string, env func(string) string) (call Call, own bool) {
	root := follow("/", tree)
	inside := func(p string) bool { return p == root || strings.HasPrefix(p, root+"/") }
	g, ok := read(args, dir, env)
	if g.at = follow("/", g.at); !ok {
		return Call{Args: args, Dir: dir}, !inside(g.at)
	}
	away := func(p string) bool { return !inside(follow(g.at, p)) }
	made := func(p string) bool { // by the sandbox's git, in the workspace
		p = follow(g.at, p)
		return p != root && (repository(p) || repository(p+"/.git"))
	}
	if g.elsewhere(away, made) {
		return Call{}, true
	}

	// The repository, as git finds it: the one that is named, or the next one up
	// from where git is. The workspace's .git stands for the user's, which the
	// sandbox doesn't have, whatever it has written there. Any other that can be
	// seen here is the sandbox's: it sees no .git of a clone that the proxy made.
	users, top := inside(g.at), root // top is of the work tree
	switch named := follow(g.at, g.gitDir); {
	case g.line[0] == "clone": // it makes its own
	case g.gitDir == "":
		for d := g.at; users && d != root && d != root+"/.git"; d = filepath.Dir(d) {
			users = !repository(d) && !repository(d+"/.git")
		}
	case named == root+"/.git":
		users, top = true, g.at // where nobody names a work tree, git takes the folder it is in
	case !inside(named) || repository(named):
		users = false
	case g.byOption || named != g.at+"/.git": // a hook has GIT_DIR=.git, and can go to another folder
		g.opts = append(g.opts, "--git-dir="+g.gitDir) // the proxy refuses it
	}
	if !users {
		return Call{}, true
	}
	if g.workTree != "" {
		top = follow(g.at, g.workTree)
	}
	switch {
	case top == root && inside(g.at):
	case top == root || slices.Contains(history, g.line[0]):
		g.at = root
	default:
		// To compare the files of another folder, or to write them, would be to
		// do it with the user's own ("checkout -f" into a folder for a release).
		g.opts = append(g.opts, "--work-tree="+top) // the proxy refuses it
	}
	if rel, err := filepath.Rel(root, g.at); err == nil {
		g.at = filepath.Join(tree, rel)
	}
	return Call{Args: slices.Concat(g.opts, g.line), Dir: g.at}, false
}

// read reads a command line, given in at. ok is false if it has an option that
// nobody knows here. No link is followed in what it says of the place.
func read(args []string, at string, env func(string) string) (g given, ok bool) {
	g = given{at: at, gitDir: env("GIT_DIR"), workTree: env("GIT_WORK_TREE")}
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") {
			g.line = args[i:]
			return g, true
		}
		opt := args[i : i+1]
		name, val, attached := strings.Cut(args[i], "=")
		switch {
		case slices.Contains(aboutGit, name) || args[i] == "--exec-path":
			g.line = []string{"help"}
			return g, true
		case name == "-v" || name == "--version":
			g.line = []string{"version"}
			return g, true
		case slices.Contains(globalValues, name) && !attached:
			if i++; i == len(args) {
				return g, false
			}
			opt, val = args[i-1:i+1], args[i]
		case !slices.Contains(globalFlags, name) && (len(name) == 2 || !slices.Contains(globalValues, name)): // "-C=x" is none
			return g, false
		}
		switch name {
		case "-C":
			g.at = beneath(g.at, val)
		case "--git-dir":
			g.gitDir, g.byOption = val, true
		case "--work-tree":
			g.workTree = val
		default:
			g.opts = append(g.opts, opt...)
		}
	}
	g.line = []string{"help"} // git alone says how it is used
	return g, true
}

// elsewhere reports whether the command has to do with no repository, or with
// one that isn't in the workspace. away says of a path whether it leads out of it,
// and made whether there is a repository that the sandbox has made in it.
func (g given) elsewhere(away, made func(string) bool) bool {
	args := g.line[1:]
	if g.line[0] == "help" || len(args) > 0 && args[0] == "--help" || len(args) == 1 && args[0] == "-h" {
		return true
	}
	// local: at is no server, and the repository there one of the sandbox's.
	local := func(at string) (is, ours bool) {
		p, file := strings.CutPrefix(at, "file://")
		host, _, colon := strings.Cut(at, ":") // git@host:path
		is = file || !strings.Contains(at, "://") && (!colon || strings.Contains(host, "/"))
		return is, is && (away(p) || made(p))
	}
	switch g.line[0] {
	case "http-backend", "daemon": // they serve what they are told of: the user's isn't to be had here
		return true
	case "clone":
		rest, ok := arguments(args, cloneValues, cloneFlags)
		if !ok || len(rest) == 0 {
			return away(".")
		}
		is, ours := local(rest[0])
		return away(".") || ours || !is && len(rest) == 2 && away(rest[1])
	case "init":
		rest, ok := arguments(args, initValues, initFlags)
		return ok && g.gitDir == "" && len(rest) == 1 && away(rest[0])
	case "ls-remote":
		rest, ok := arguments(args, remoteValues, remoteFlags)
		if !ok || len(rest) == 0 {
			return false
		}
		is, ours := local(rest[0])
		return !is || ours && strings.Contains(rest[0], "/") // or it is a remote's name
	case "config":
		if len(args) > 0 && slices.Contains([]string{"list", "get", "set", "unset", "edit"}, args[0]) {
			args = args[1:]
		}
		for _, a := range args {
			if a == "--global" || a == "--system" {
				return true
			} else if !strings.HasPrefix(a, "-") {
				break // a name, or its value
			}
		}
	}
	return false
}

// makes returns the folder in which the command makes a repository, as it is written
// if it is, and what of. ok is false if it makes none, or that can't be told.
func (g given) makes() (folder string, of target, ok bool) {
	if len(g.line) == 0 || g.gitDir != "" {
		return "", of, false
	}
	args := g.line[1:]
	switch g.line[0] {
	case "init":
		rest, ok := arguments(args, initValues, initFlags)
		return strings.Join(rest, ""), of, ok && len(rest) < 2
	case "clone":
		rest, ok := arguments(args, cloneValues, cloneFlags)
		if !ok || cloneArgs(nil, rest) != nil {
			return "", of, false
		} else if len(rest) == 2 {
			return rest[1], parseTarget("", rest[0]), true
		}
		name := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(rest[0], "/"), "/.git"), "/")
		name = strings.TrimSuffix(name[strings.LastIndexAny(name, "/:")+1:], ".git")
		if slices.Contains(args, "--bare") || slices.Contains(args, "--mirror") {
			name += ".git"
		}
		return name, parseTarget("", rest[0]), true
	}
	return "", of, false
}

// arguments returns those of args that are no options. ok is false with an option
// that is in neither list: the next argument could be its value.
func arguments(args, values, flags []string) (rest []string, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, _, attached := strings.Cut(a, "=")
		switch {
		case a == "--":
			return append(rest, args[i+1:]...), true
		case a == "-" || !strings.HasPrefix(a, "-"):
			rest = append(rest, a)
		case !strings.HasPrefix(a, "--"): // short ones can stand together, the last with its value
			for j := 1; j < len(a); j++ {
				if o := "-" + a[j:j+1]; slices.Contains(values, o) {
					if j == len(a)-1 {
						i++
					}
					break
				} else if !slices.Contains(flags, o) {
					return nil, false
				}
			}
		case slices.Contains(values, name):
			if !attached {
				i++
			}
		case !slices.Contains(flags, name):
			return nil, false
		}
	}
	return rest, true
}

// repository reports whether git takes dir for a repository. One that is a file
// says where the repository is.
func repository(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil {
		return false
	} else if fi.IsDir() {
		return fsproj.Repository(fsproj.Has(os.Lstat, dir))
	}
	b, _ := os.ReadFile(dir)
	return strings.HasPrefix(string(b), "gitdir: ")
}

// beneath is path as it is written, from at on.
func beneath(at, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return at + "/" + path
}

// follow is where path leads from at, with each link on the way followed. The end
// of it needn't be there yet.
func follow(at, path string) string {
	if filepath.IsAbs(path) {
		at = "/"
	}
	for c := range strings.SplitSeq(path, "/") {
		switch c {
		case "", ".":
		case "..":
			at = filepath.Dir(at)
		default:
			at = filepath.Join(at, c)
			if to, err := filepath.EvalSymlinks(at); err == nil {
				at = to
			}
		}
	}
	return at
}
