// Package gitexec runs git for the sandbox. The sandbox's .git is empty: a shim
// sends each git command that concerns the user's repository to the proxy
// (route.go), which runs the real git on the real repository and returns the
// output redacted. The sandbox reads a projection
// of the working tree (internal/fsproj), so the server syncs it before and
// after each command: git sees the sandbox's edits with their real values,
// and what git writes into the working tree reaches the sandbox redacted.
//
// Git runs next to the proxy's keys, so what the agent may ask for is an
// allowlist: subcommands and, for each, the exact options. Nothing here
// names a file or a program, or searches content by a pattern of the
// agent's choosing (a search tells what a hidden value is, one character at
// a time). A remote is one the repository had when the sandbox started
// (remote.go).
package gitexec

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type kind int

const (
	// flag: an option; "--name=value" is accepted too. What follows it is
	// checked like any argument, whether git takes it as the value or not.
	flag kind = iota + 1
	// value: the next argument is the value, whatever it looks like. Only
	// for options that always take one and whose value is free text.
	value
)

type command struct {
	opts []map[string]kind
	// check, if set, sees the options and the other arguments.
	check func(opts, rest []string) error
}

func set(k kind, names ...string) map[string]kind {
	m := map[string]kind{}
	for _, n := range names {
		m[n] = k
	}
	return m
}

var (
	diffOpts = set(flag, "--stat", "--numstat", "--shortstat", "--name-only", "--name-status", "--summary",
		"--cached", "--staged", "-p", "--patch", "-u", "--unified", "--no-color", "-w", "--ignore-all-space",
		"-b", "--ignore-space-change", "--diff-filter", "-M", "--find-renames", "--no-renames", "--no-ext-diff",
		"--no-textconv", "--exit-code", "--quiet", "-q", "-z", "--abbrev")
	logOpts = set(flag, "-n", "--oneline", "--max-count", "--skip", "--graph", "--decorate", "--no-decorate",
		"--all", "--branches", "--tags", "--remotes", "--author", "--since", "--until", "--after", "--before",
		"--format", "--pretty", "--abbrev-commit", "--no-merges", "--merges", "--first-parent", "--reverse",
		"--follow", "--date", "--no-patch", "-s", "--no-color")

	// What a coding agent uses, and no more: every command and option is
	// something to get wrong.
	commands = map[string]command{
		"status": {opts: []map[string]kind{set(flag, "-s", "--short", "-b", "--branch", "-sb", "--porcelain", "-z",
			"-u", "-uno", "-uall", "-unormal", "--untracked-files", "--ignored", "--long", "--no-renames",
			"--ignore-submodules")}},
		"diff": {opts: []map[string]kind{diffOpts}},
		"log":  {opts: []map[string]kind{logOpts, diffOpts}},
		"show": {opts: []map[string]kind{logOpts, diffOpts}},
		"blame": {opts: []map[string]kind{set(flag, "-l", "-s", "-e", "--show-email", "-w", "--porcelain",
			"--line-porcelain", "--date")}},
		"add": {opts: []map[string]kind{set(flag, "-A", "--all", "-u", "--update", "-N", "--intent-to-add",
			"-f", "--force", "-v", "--verbose", "-n", "--dry-run")}},
		"commit": {opts: []map[string]kind{set(flag, "--message", "-a", "--all", "--amend", "--no-edit",
			"--allow-empty", "-q", "--quiet", "-n", "--no-verify", "--no-gpg-sign"), set(value, "-m", "-am")}},
		"branch": {opts: []map[string]kind{set(flag, "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose",
			"--show-current", "--list", "-l", "--merged", "--no-merged", "--format", "--sort", "--no-color",
			"-d", "-D", "--delete", "-m", "-M", "--move", "--contains")}},
		"tag": {opts: []map[string]kind{set(flag, "-l", "--list", "-n", "-a", "--annotate", "-d", "--delete",
			"--sort"), set(value, "-m")}},
		// The working tree: git writes the real files, and the projection
		// follows (Config.Sync).
		"switch": {opts: []map[string]kind{set(flag, "-c", "--create", "-C", "--force-create", "-d", "--detach",
			"-f", "--force", "--discard-changes", "-q", "--quiet", "-t", "--track", "--no-track")}},
		"checkout": {opts: []map[string]kind{set(flag, "-b", "-B", "--detach", "-f", "--force", "-q", "--quiet",
			"--ours", "--theirs", "-t", "--track", "--no-track")}},
		"reset": {opts: []map[string]kind{set(flag, "--soft", "--mixed", "--hard", "--merge", "--keep", "-q", "--quiet")}},
		"restore": {opts: []map[string]kind{set(flag, "--staged", "-S", "--worktree", "-W", "-s", "--source",
			"--ours", "--theirs", "-q", "--quiet")}},
		"stash": {opts: []map[string]kind{set(flag, "-u", "--include-untracked", "-k", "--keep-index",
			"--no-keep-index", "--index", "-q", "--quiet", "--message"), set(value, "-m"), diffOpts}, check: stashCommand},
		"merge": {opts: []map[string]kind{set(flag, "--ff", "--no-ff", "--ff-only", "--squash", "--commit", "--no-commit",
			"--no-edit", "--abort", "--continue", "--quit", "-q", "--quiet", "--stat", "--no-stat", "-n", "--no-verify",
			"-X", "--strategy-option", "--message"), set(value, "-m")}},
		// Never interactive, and no --exec: the list comes from git alone.
		"rebase": {opts: []map[string]kind{set(flag, "--onto", "--root", "--continue", "--abort", "--skip", "--quit",
			"-q", "--quiet", "--stat", "--no-stat", "--autostash", "--no-autostash", "--autosquash", "--no-autosquash",
			"--no-verify", "-X", "--strategy-option")}},
		"cherry-pick": {opts: []map[string]kind{set(flag, "--continue", "--abort", "--skip", "--quit", "-n", "--no-commit",
			"-x", "-m", "--mainline", "-s", "--signoff", "--ff", "--allow-empty", "--keep-redundant-commits",
			"-X", "--strategy-option")}},
		"revert": {opts: []map[string]kind{set(flag, "--continue", "--abort", "--skip", "--quit", "-n", "--no-commit",
			"--no-edit", "-m", "--mainline", "-s", "--signoff", "-X", "--strategy-option")}},
		"rm": {opts: []map[string]kind{set(flag, "-r", "-f", "--force", "--cached", "-q", "--quiet", "-n", "--dry-run",
			"--ignore-unmatch")}},
		"mv": {opts: []map[string]kind{set(flag, "-f", "--force", "-k", "-n", "--dry-run", "-v", "--verbose")}},
		// Of ignored files (-x, -X) only the sandbox's own (clean.go): the user's
		// it mostly never sees, and git keeps no copy of what it deletes.
		"clean": {opts: []map[string]kind{set(flag, "-f", "--force", "-d", "-n", "--dry-run", "-q", "--quiet",
			"-x", "-X")}},
		"rev-parse": {opts: []map[string]kind{set(flag, "--abbrev-ref", "--short", "--show-toplevel",
			"--is-inside-work-tree", "--show-prefix", "--verify", "-q", "--quiet", "--show-cdup", "--symbolic-full-name",
			"--symbolic", "--is-bare-repository", "--is-shallow-repository", "--show-object-format",
			// Where the .git is: the sandbox has an empty one there.
			"--git-dir", "--absolute-git-dir", "--git-common-dir", "--git-path", "--path-format", "--is-inside-git-dir")}},
		// Names and hashes of refs and commits: build scripts' version
		// strings and counts, Claude Code's branch checks.
		"describe": {opts: []map[string]kind{set(flag, "--tags", "--all", "--always", "--dirty", "--long", "--abbrev",
			"--match", "--exclude", "--exact-match", "--first-parent", "--candidates")}},
		"rev-list": {opts: []map[string]kind{set(flag, "--count", "--left-right", "--left-only", "--right-only",
			"--cherry-pick", "--all", "--branches", "--tags", "--max-parents", "--min-parents", "--first-parent",
			"--no-merges", "--merges", "--max-count", "-n", "--reverse", "--since", "--until", "--ancestry-path")}},
		"show-ref": {opts: []map[string]kind{set(flag, "--verify", "--quiet", "-q", "--hash", "-s", "--exists",
			"--heads", "--tags", "--branches", "--head", "--abbrev", "-d", "--dereference")}},
		// One argument reads; a second would point the ref elsewhere.
		"symbolic-ref": {opts: []map[string]kind{set(flag, "-q", "--quiet", "--short", "--no-recurse")}, check: oneRef},
		"ls-files": {opts: []map[string]kind{set(flag, "-c", "--cached", "-m", "--modified", "-o", "--others",
			"-d", "--deleted", "--exclude-standard", "-z", "--error-unmatch", "-s", "--stage")}, check: exported},
		// Remotes (remote.go): the server checks the remote's name against
		// the ones the repository had at the start. No option names the
		// program to run on the other side.
		"fetch": {opts: []map[string]kind{set(flag, "--all", "--prune", "-p", "--prune-tags", "--tags", "-t", "--no-tags",
			"-q", "--quiet", "-v", "--verbose", "--unshallow", "-f", "--force", "--dry-run"), set(value, "--depth")},
			check: remoteName},
		"pull": {opts: []map[string]kind{set(flag, "--rebase", "-r", "--no-rebase", "--ff-only", "--ff", "--no-ff",
			"--no-edit", "--autostash", "--no-autostash", "--prune", "-p", "--tags", "--no-tags", "-q", "--quiet",
			"--squash", "--no-commit", "--stat", "--no-stat", "--unshallow", "--allow-unrelated-histories"),
			set(value, "--depth")}, check: remoteName},
		"push": {opts: []map[string]kind{set(flag, "-u", "--set-upstream", "-f", "--force", "--force-with-lease",
			"--force-if-includes", "--tags", "--follow-tags", "--all", "--branches", "-d", "--delete", "-n", "--dry-run",
			"-q", "--quiet", "-v", "--verbose", "--no-verify", "--prune", "--atomic")}, check: remoteName},
		"ls-remote": {opts: []map[string]kind{set(flag, "--heads", "--branches", "--tags", "-t", "--refs", "-q", "--quiet",
			"--symref", "--exit-code")}, check: oneRemote},
		"clone": {opts: []map[string]kind{set(flag, "-q", "--quiet", "--single-branch", "--no-single-branch", "--no-tags",
			"-n", "--no-checkout"), set(value, "--depth", "-b", "--branch")}, check: cloneArgs},
		"merge-base": {},
		"remote":     {opts: []map[string]kind{set(flag, "-v", "--verbose")}, check: remoteRead},
		"config":     {opts: []map[string]kind{set(flag, "--get", "-l", "--list", "--local")}, check: configRead},
		"version":    {},
	}

	// Settings Claude Code passes with "-c", besides "hook.*".
	dropped = []string{"core.fsmonitor", "core.hooksPath", "core.askPass", "protocol.ext.allow", "submodule.recurse",
		"log.showSignature", "format.pretty", "gc.auto", "maintenance.auto"}

	// "-5", "-U3", "-M90%": a number attached to a short option.
	numbered = regexp.MustCompile(`^-[UMn]?[0-9]+%?$`)
)

// stashCommand: the stash's own commands that an agent uses, and a patch
// only where it is printed ("stash push -p" asks on the terminal).
func stashCommand(opts, rest []string) error {
	sub := "push"
	if len(rest) > 0 {
		sub = rest[0]
	}
	if !slices.Contains([]string{"push", "pop", "apply", "list", "show", "drop", "clear"}, sub) {
		return fmt.Errorf("only push, pop, apply, list, show, drop and clear")
	}
	if sub != "show" && (slices.Contains(opts, "-p") || slices.Contains(opts, "--patch")) {
		return fmt.Errorf("nothing interactive runs in this sandbox")
	}
	return nil
}

// setuptools-scm lists a project's files so: those that the .gitattributes doesn't keep
// out of an archive. Other attributes, and other paths with this one, nobody asks for.
const notExported = ":(exclude,attr:export-ignore)"

func exported(_, rest []string) error {
	if slices.Contains(rest, notExported) && !slices.Equal(rest, []string{".", notExported}) {
		return fmt.Errorf("%s goes with the path . alone", notExported)
	}
	return nil
}

func oneRef(_, rest []string) error {
	if len(rest) != 1 {
		return fmt.Errorf("only reading one ref")
	}
	return nil
}

func remoteRead(_, rest []string) error {
	if len(rest) == 0 || (len(rest) == 2 && rest[0] == "get-url") {
		return nil
	}
	return fmt.Errorf("only the list of remotes and get-url: the remotes are the ones the repository had when the " +
		"sandbox started; add or change one on the host and start again")
}

// remoteName: a remote is named, never given as a URL or a path. Which
// names there are, the server knows (Server.remote).
func remoteName(_, rest []string) error {
	if len(rest) > 0 && !plainRemote.MatchString(rest[0]) {
		return fmt.Errorf("the remote is given by its name (origin): one the repository had when the sandbox started")
	}
	for _, ref := range rest {
		// Behind "--" too: git's pull hands its arguments to a fetch without
		// that, which would take this for an option.
		if strings.HasPrefix(ref, "-") {
			return fmt.Errorf("%q is no branch and no tag", ref)
		}
	}
	return nil
}

var plainRemote = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func oneRemote(opts, rest []string) error {
	if len(rest) == 0 {
		return fmt.Errorf("name the remote")
	}
	return remoteName(opts, rest)
}

// cloneArgs: the repository, over https or ssh, and the directory if it is
// not the one git names after the repository.
func cloneArgs(_, rest []string) error {
	if len(rest) != 1 && len(rest) != 2 {
		return fmt.Errorf("give the repository's URL, and a directory or none")
	}
	if t := parseTarget("", rest[0]); t.unsupported != "" {
		return fmt.Errorf("%s", t.unsupported)
	}
	return nil
}

// configRead: the whole list, or one value by its name. A second argument
// would set the value, or with --get be a pattern the value is tested
// against.
func configRead(opts, rest []string) error {
	list := slices.Contains(opts, "--list") || slices.Contains(opts, "-l")
	if list && len(rest) == 0 || !list && len(rest) == 1 {
		return nil
	}
	return fmt.Errorf("only --list, or one name to read")
}

// setsHooksPath reports whether the arguments of "git config" change
// core.hooksPath for the repository. That is how the installers of hooks begin
// (husky, lefthook), and what many a package.json has under "prepare".
func setsHooksPath(args []string) bool {
	var rest []string
	change := false
	for i, a := range args {
		switch {
		case slices.Contains([]string{"--add", "--replace-all", "--unset", "--unset-all"}, a), i == 0 && (a == "set" || a == "unset"):
			change = true
		case strings.HasPrefix(a, "-") && a != "--local":
			return false
		case a != "--local":
			rest = append(rest, a)
		}
	}
	return len(rest) > 0 && strings.EqualFold(rest[0], "core.hooksPath") && (change || len(rest) == 2)
}

// Request is a git command the policy allows.
type Request struct {
	// Dropped, if set, says why the command isn't run although nothing is wrong
	// with it: the caller goes on without what it would have done.
	Dropped string
	Dir     string   // from "-C": absolute, or relative to the caller's directory; "" for none
	Args    []string // the subcommand and its arguments
	Opts    []string // its options, without their values
	Paths   []string // its other arguments: revisions and paths
}

// has reports whether the command has one of opts.
func (r Request) has(opts ...string) bool {
	return slices.ContainsFunc(r.Opts, func(o string) bool { return slices.Contains(opts, o) })
}

// Check applies the policy to a git command line (without "git"). Errors
// are for the agent to read.
func Check(argv []string) (Request, error) {
	var req Request
	i := 0
	for ; i < len(argv); i++ {
		switch a := argv[i]; {
		case a == "--no-pager" || a == "--no-optional-locks": // the proxy's git runs so anyway
		case a == "-c" && i+1 < len(argv):
			// Claude Code hardens every git call with a list of settings.
			// The proxy sets its own, so those are dropped; no setting of
			// the agent's reaches git.
			i++
			// Git reads a key's section and name in any case: Go's build
			// spells it log.showsignature.
			key, _, _ := strings.Cut(argv[i], "=")
			if !slices.ContainsFunc(dropped, func(d string) bool { return strings.EqualFold(d, key) }) &&
				!strings.HasPrefix(strings.ToLower(key), "hook.") {
				return req, fmt.Errorf("option -c %s is not available in this sandbox", key)
			}
		case a == "-C" && i+1 < len(argv):
			// Where it leads is checked on the file system (Server.dir).
			i++
			if filepath.IsAbs(argv[i]) {
				req.Dir = argv[i]
			} else {
				req.Dir = filepath.Join(req.Dir, argv[i])
			}
		case a == "--version" || a == "-v":
			return Request{Args: []string{"version"}}, nil
		case strings.HasPrefix(a, "-"):
			return req, fmt.Errorf("option %s is not available in this sandbox", a)
		default:
			goto sub
		}
	}
sub:
	if i == len(argv) {
		return req, fmt.Errorf("no git command given")
	}
	name := argv[i]
	if name == "config" && setsHooksPath(argv[i+1:]) {
		// To refuse it would stop an "npm install", and to do it would have the
		// user's git run what the sandbox writes.
		return Request{Dropped: "core.hooksPath is not changed: hooks don't run for the git of this sandbox, " +
			"and the setting is the user's repository's"}, nil
	}
	if name == "clean" {
		argv = append(slices.Clone(argv[:i+1]), apart(argv[i+1:])...)
	}
	c, ok := commands[name]
	if !ok {
		return req, fmt.Errorf("git %s is not available in this sandbox: this directory is a git repository "+
			"whose .git stays on the host, where the proxy runs git; only commands that need no program and "+
			"no terminal are allowed", name)
	}
	var opts, rest []string
	paths := false // after "--"
	for j := i + 1; j < len(argv); j++ {
		a := argv[j]
		switch {
		case paths || !strings.HasPrefix(a, "-") || a == "-":
			if err := inside(a); err != nil && (name != "ls-files" || a != notExported) {
				return req, err
			}
			if err := shaped(a); err != nil {
				return req, err
			}
			rest = append(rest, a)
		case a == "--":
			// Git stashes the files "list" and "x" then, and what is checked here
			// is a list.
			if name == "stash" && len(rest) == 0 {
				return req, fmt.Errorf("git stash: name the command first (git stash push -- file)")
			}
			paths = true
		default:
			opt, _, attached := strings.Cut(a, "=")
			k := c.kindOf(opt)
			if k == 0 && !(numbered.MatchString(a) && c.kindOf("-n")+c.kindOf("-p") > 0) {
				return req, fmt.Errorf("git %s: option %s is not available in this sandbox", name, opt)
			}
			// "-m=x" is the message "=x" for git, and what follows is an
			// argument like any other: only "--name=value" attaches a value.
			if attached && !strings.HasPrefix(a, "--") {
				return req, fmt.Errorf("git %s: write option %s and its value as two arguments", name, opt)
			}
			if err := shaped(a); err != nil {
				return req, err
			}
			opts = append(opts, opt)
			if k == value && !attached {
				if j++; j == len(argv) {
					return req, fmt.Errorf("git %s: option %s needs a value", name, opt)
				}
			}
		}
	}
	if c.check != nil {
		if err := c.check(opts, rest); err != nil {
			return req, fmt.Errorf("git %s: %v", name, err)
		}
	}
	req.Args, req.Opts, req.Paths = argv[i:], opts, rest
	return req, plainFormat(req.Args)
}

func (c command) kindOf(opt string) kind {
	for _, m := range c.opts {
		if k := m[opt]; k != 0 {
			return k
		}
	}
	return 0
}

// shaped refuses a format that pads or truncates ("%<(20,trunc)%s"): it
// would print a hidden value a few characters at a time, in pieces too
// short to be recognized.
func shaped(a string) error {
	if strings.Contains(a, "%<") || strings.Contains(a, "%>") {
		return fmt.Errorf("argument %q: formats that pad or truncate are not available in this sandbox", a)
	}
	return nil
}

// inside refuses a path or revision argument that could name something
// outside the workspace: git diff compares any two files once one of them
// is outside the repository.
func inside(a string) error {
	// ":/text" and "rev^{/text}" name the commit whose message matches: a
	// search, like --grep.
	if strings.HasPrefix(a, ":/") || strings.Contains(a, "^{/") {
		return fmt.Errorf("argument %q: revisions are not looked up by message text in this sandbox", a)
	}
	a = strings.TrimPrefix(a, ":(icase)")                                             // a path, matched without regard to case
	parts := strings.FieldsFunc(a, func(r rune) bool { return r == '/' || r == ':' }) // "HEAD:../x" too
	if strings.HasPrefix(a, "/") || strings.HasPrefix(a, ":(") || slices.Contains(parts, "..") {
		return fmt.Errorf("argument %q: only paths inside the workspace, without \"..\"", a)
	}
	return nil
}
