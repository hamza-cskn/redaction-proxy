package gitexec

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/detect"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/statedir"
	"redactproxy/internal/store"
)

// Config says where git runs.
type Config struct {
	WorkTree string // the real workspace, where git runs
	// Sandbox is the path the sandbox knows the workspace by; "" when it is
	// WorkTree.
	Sandbox   string
	UserName  string // the committer, from the host's git configuration
	UserEmail string
	// Sync, if set, brings the sandbox's projection and the real working
	// tree in step (fsproj.Projector.Sync). It runs before each command, so
	// git sees what the sandbox wrote, and after it, so the sandbox sees
	// what git wrote, redacted.
	Sync func(ctx context.Context) error
	// WhileGit, if set, is Sync after a command that changes the workspace's
	// files, and runs it (fsproj.Projector.WhileGit). git returns what the
	// command did.
	WhileGit func(ctx context.Context, git func() fsproj.GitsWork) error
	// Secret, if set, reports whether the projection reads a file by the
	// stricter rules, besides those that scrub.SecretFile names.
	Secret func(file string) bool
	// Ref, if set, returns the name that the store has of a workspace file
	// (fsproj.Projector.Ref).
	Ref func(file string) string
	// Reads, if set, returns what the sandbox has of a workspace file, as a text
	// (fsproj.Projector.Reads).
	Reads func(file string) string
	// Barred, if set, says why no git may run now (fsproj.Projector.Own).
	Barred func() error
	// Stays, if set, reports whether what the sandbox makes in a folder of the
	// workspace is its own (fsproj.Projector.Stays).
	Stays func(ctx context.Context, dir string) (bool, error)
	// CleanOwn, if set, removes the ignored files that are the sandbox's own
	// (fsproj.Projector.CleanOwn).
	CleanOwn func(ctx context.Context, paths []string, dirs, dry bool) (removed []string, err error)
	Log      *slog.Logger

	// The remotes (remote.go). Without Allowed and Dial no command reaches
	// one.
	Allowed func(host string, port uint16) bool                                   // the policy's allowlist
	Dial    func(ctx context.Context, host string, port uint16) (net.Conn, error) // the gateway's connection to a real host
	// DialVerified is Dial for an HTTPS remote, whose certificate is
	// verified: the gateway's DialVerified. Nil: Dial.
	DialVerified func(ctx context.Context, host string, port uint16) (net.Conn, error)
	Roots        *x509.CertPool // for HTTPS remotes; nil: the system's
	// Store has the credentials bound to a remote's host, and takes the
	// approvals a push waits for.
	Store      *store.Store
	SSHKeys    []ssh.Signer // the proxy's keys, for SSH remotes
	KnownHosts string       // a known_hosts file with the SSH remotes' keys
}

// Call is what the shim sends.
type Call struct {
	Args []string `json:"args"`
	Dir  string   `json:"dir"` // the shim's working directory
}

// Reply is what it gets back.
type Reply struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Code   int    `json:"code"`
	Own    bool   `json:"own,omitempty"` // the command is none of the proxy's: the image's own git runs it
}

const (
	maxOutput = 16 << 20
	timeout   = 2 * time.Minute
	refused   = 128 // git's own exit code for a fatal error
)

// Server runs the agent's git commands.
type Server struct {
	cfg    Config
	engine *detect.Engine
	mu     sync.Mutex // one command at a time, between its two syncs
	remotes
	wrappers wrappers
	names    names
	forText  time.Duration // of a command's time (forText)
	pushPart int           // of a file that is pushed: so much is read as one
}

func New(cfg Config, eng *detect.Engine) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Sandbox == "" {
		cfg.Sandbox = cfg.WorkTree
	}
	s := &Server{cfg: cfg, engine: eng, names: names{wait: time.Minute}, forText: forText, pushPart: 4 << 20}
	s.startRemotes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var c Call
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&c) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	reply := s.Run(r.Context(), c)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(reply)
}

// Run checks a call against the policy, runs it and redacts its output.
func (s *Server) Run(ctx context.Context, c Call) (reply Reply) {
	c, reply, done := s.making(ctx, c)
	if done {
		return reply
	}
	refuse := func(err error) Reply {
		s.cfg.Log.Info("git refused", "command", first(c.Args))
		return Reply{Stderr: "fatal: " + err.Error() + "\n", Code: refused}
	}
	req, err := Check(c.Args)
	if err != nil {
		return refuse(err)
	} else if req.Dropped != "" {
		s.cfg.Log.Info("git dropped", "command", first(c.Args))
		return Reply{Stderr: "warning: " + req.Dropped + "\n"}
	}
	sub := req.Args[0]
	far := slices.Contains(remoteCommands, sub)
	limit := timeout
	if far {
		limit = remoteTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	failed := func(what string, err error) Reply {
		s.cfg.Log.Error(what, "err", s.told(err))
		return Reply{Stderr: "fatal: the proxy could not run git\n", Code: refused}
	}
	// refuseNaming is refuse for a message that names files.
	refuseNaming := func(err error) Reply {
		res, rerr := s.engine.Redact(err.Error(), detect.ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "git " + sub})
		if rerr != nil {
			return failed("git output not redacted", rerr)
		}
		return refuse(errors.New(res.Text))
	}
	if s.cfg.Sync != nil && sub != "version" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.cfg.Sync(ctx); err != nil {
			return failed("git not run: the workspace was not synced", err)
		}
		// Also when git failed or was cancelled half way: what it wrote
		// until then is in the real working tree.
		defer func() {
			if err := s.cfg.Sync(context.WithoutCancel(ctx)); err != nil {
				s.cfg.Log.Error("the workspace was not synced after git", "err", err)
			}
		}()
	}
	if err := s.barred(); err != nil {
		return refuse(err)
	}
	// After the sync: a directory the sandbox just made is there by now.
	dir, err := s.dir(c.Dir, req.Dir)
	if err != nil {
		return refuse(err)
	}
	if sub == "clean" && req.has("-x", "-X") {
		rest, own, more, err := s.cleanIgnored(ctx, c, req)
		if err != nil {
			return refuseNaming(err)
		} else if !more {
			return own
		}
		req = rest
		defer func() { reply.Stdout, reply.Stderr = own.Stdout+reply.Stdout, own.Stderr+reply.Stderr }()
	}
	se, held, why, err := s.session(ctx, dir, req)
	if err != nil {
		return failed("git not run", err)
	} else if why != nil {
		return refuse(why)
	}
	if se != nil {
		defer s.close(se)
		ctx = context.WithValue(ctx, sessionKey{}, se)
	}
	if far {
		if err := s.remote(req, se, held); err != nil {
			return refuse(err)
		}
	}
	if sub == "clone" {
		if err := s.cloneInto(dir, req); err != nil {
			return refuse(err)
		}
	}
	if sub != "reset" && sub != "restore" && !besideFiles(req) {
		if path, err := s.submodule(ctx, dir); err != nil {
			return failed("git not run", err)
		} else if path != "" {
			return refuseNaming(fmt.Errorf("the index holds a repository inside the workspace (%s), and git would run that "+
				"repository's own configuration; unstage it with: git reset -- %s", path, path))
		}
	}
	req, why, err = s.byKnownNames(ctx, dir, req)
	if err != nil {
		return failed("git not run", err)
	} else if why != nil {
		return refuseNaming(why)
	}
	req, asked := farPatterns(req)
	if sub == "add" && req.has("-f", "--force") {
		if path, err := s.ignoredSecret(ctx, dir, req.Paths); err != nil {
			return failed("git not run", err)
		} else if path != "" {
			return refuseNaming(fmt.Errorf("%s is a secret file the repository ignores; it is not added by force in this sandbox", path))
		}
	}
	if sub == "push" && !req.has("--dry-run", "-n") {
		if reply, err := s.pushCheck(ctx, dir, req, se); err != nil {
			return refuseNaming(err)
		} else if reply != nil {
			return s.reply(req, output{}, se, []byte(reply.Stdout), []byte(reply.Stderr), reply.Code)
		}
	}
	fetched := ""
	if sub == "pull" && s.cfg.Sync != nil {
		rest, stderr, err := s.fetchFirst(ctx, dir, req)
		if err != nil {
			return s.reply(req, output{}, se, nil, stderr, 1) // as git's pull ends then
		}
		req, fetched = rest, string(stderr)
		// What the sandbox wrote meanwhile is on the disk before git writes there.
		if err := s.cfg.Sync(ctx); err != nil {
			return failed("git not run: the workspace was not synced", err)
		}
		if err := s.barred(); err != nil {
			return refuse(err)
		}
		// What is left is a command like the others.
		var cancel context.CancelFunc
		limit = timeout
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	o := s.outputOf(ctx, dir, req)
	var stdout, stderr capped
	run, end, why, err := s.prepare(ctx, dir, req, o.args, &stdout, &stderr)
	if err != nil {
		return failed("git not run", err)
	} else if why != nil {
		return refuseNaming(why)
	}
	defer end()
	code := 0
	if err := run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			s.cfg.Log.Error("git not run", "err", err)
			return Reply{Stderr: "fatal: the proxy could not run git\n", Code: refused}
		}
		code = exit.ExitCode()
	}
	if code < 0 { // the output ends anywhere, and can end in the middle of a value
		return refuse(fmt.Errorf("git was stopped before it had ended: a command has %.0f minutes. What it has done until then stays, and what it has said isn't shown; "+
			"ask for fewer files or commits", limit.Minutes()))
	}
	if stdout.over || stderr.over {
		return refuse(fmt.Errorf("the output is larger than %d MiB; narrow the command", maxOutput>>20))
	}
	out, said, why, err := s.readFiles(ctx, dir, req, o, stdout.Bytes())
	if err != nil {
		return failed("git output not redacted", err)
	} else if why != nil {
		return refuseNaming(why)
	}
	o.numbers = s.numbersIn(ctx, dir, out, stderr.Bytes())
	return onlyRefs(s.reply(req, o, se, out, []byte(fetched+newLines(stderr.String(), fetched)+said), code), req, asked)
}

// session returns the pinned remotes of the repository that dir is in (held), and opens
// a session to them if they are still the ones that it has. why is set if git may not
// run in that repository.
func (s *Server) session(ctx context.Context, dir string, req Request) (se *session, held *pin, why, err error) {
	sub := req.Args[0]
	if sub == "version" {
		return nil, nil, nil, nil
	}
	repo := s.repoOf(dir)
	reason, remotes, err := s.agentConfig(ctx, repo)
	if err != nil {
		return nil, nil, nil, err
	} else if reason != "" {
		return nil, nil, fmt.Errorf("%s; git is not available in this sandbox for this repository", reason), nil
	}
	// The remotes' URLs lead to this server for the one command. Not
	// where git prints its settings: the agent reads the real ones.
	held = s.pinOf(repo, remotes)
	if held == nil || held.rewrites || remotes != held.pinned || sub == "config" || sub == "remote" {
		return nil, held, nil, nil
	}
	targets := held.targets
	if sub == "clone" {
		targets = append(slices.Clone(targets), parseTarget("", req.Paths[0]))
	}
	se, err = s.open(targets)
	return se, held, nil, err
}

// prepare returns how to run git with args, which are req's, in dir, with all that a
// command of its kind needs around it. done comes after it. why is set if the command
// can't run here.
func (s *Server) prepare(ctx context.Context, dir string, req Request, args []string, stdout, stderr *capped) (run func() error, done func(), why, err error) {
	sub := req.Args[0]
	cmd := s.command(ctx, dir, args)
	// The proxy's git looks for hooks in a place where none are. A tool that asks
	// for theirs gets the one that the sandbox has, not a folder of the user's that
	// hooks run from; and the setting is told as the user has it.
	at := slices.Index(cmd.Args, sub)
	if req.has("--git-path") {
		cmd.Args = slices.Insert(cmd.Args, at, "-c", "core.hooksPath="+filepath.Join(s.repoOf(dir), ".git", "hooks"))
	} else if sub == "config" && len(req.Paths) == 1 && strings.EqualFold(req.Paths[0], "core.hooksPath") {
		cmd.Args = slices.Insert(cmd.Args, at+1, "--local")
	}
	if sub == "clone" {
		cmd = s.gitCmd(ctx, dir, false, slices.Concat([]string{"clone", "--template=", "--no-recurse-submodules"}, req.Args[1:]))
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	run, done = cmd.Run, func() {}
	if sub == "clone" {
		run = func() error { return s.guardJars(ctx, s.cfg.WorkTree, true, cmd.Run, stderr) }
	} else if !slices.Contains(withoutFiles, sub) {
		if run, done, why, err = s.onFiles(ctx, dir, req, cmd, stderr); why != nil || err != nil {
			return nil, nil, why, err
		}
	}
	if sub == "fetch" || sub == "pull" {
		alone := run
		run = func() error {
			err := alone()
			s.ownAddresses(ctx, s.repoOf(dir))
			return err
		}
	}
	if s.cfg.WhileGit != nil && slices.Contains(writing, sub) {
		inside := run
		run = func() error { return s.whileGit(ctx, dir, req, inside) }
	}
	return run, done, nil, nil
}

// reply is git's output for the sandbox: redacted, and with the remotes'
// own URLs where git named this server's endpoints.
func (s *Server) reply(req Request, o output, se *session, stdout, stderr []byte, code int) Reply {
	refuse := func(err error) Reply {
		s.cfg.Log.Info("git refused", "command", req.Args[0])
		return Reply{Stderr: "fatal: " + err.Error() + "\n", Code: refused}
	}
	if se != nil {
		stdout, stderr = se.plain(s, stdout), se.plain(s, stderr)
		se.mu.Lock()
		for _, n := range se.notes {
			stderr = append(stderr, "redactproxy: "+n+"\n"...)
		}
		se.mu.Unlock()
	}
	var reply Reply
	n := 0
	for _, stream := range []struct {
		raw []byte
		out *string
	}{{stdout, &reply.Stdout}, {stderr, &reply.Stderr}} {
		if !utf8.Valid(stream.raw) || isWide(stream.raw) {
			return refuse(errBinary)
		}
		text, found, err := s.redact(o, req.Args[0], string(stream.raw))
		if err != nil {
			s.cfg.Log.Error("git output not redacted", "err", err)
			if stream.out == &reply.Stdout { // nothing at all would read as an empty file
				return refuse(fmt.Errorf("git has run, but its output isn't shown, as it can't be searched for secrets: %w", err))
			}
			text = fmt.Sprintf("redactproxy: what git says here isn't shown, as it can't be searched for secrets: %v\n", err)
		}
		*stream.out = text
		n += found
	}
	if req.Args[0] == "rev-parse" {
		reply.Stdout = s.sandboxPaths(reply.Stdout)
	}
	reply.Code = code
	s.cfg.Log.Info("git", "command", req.Args[0], "code", code, "redacted", n)
	return reply
}

// barred says why no git may run now.
func (s *Server) barred() error {
	if s.cfg.Barred == nil {
		return nil
	}
	return s.cfg.Barred()
}

// Answers reports whether git answers for the workspace's repository, or refuses
// what looks at its files for what the repository holds.
func (s *Server) Answers(ctx context.Context) bool {
	dir, err := s.dir(s.cfg.Sandbox, "")
	if err != nil || s.barred() != nil {
		return false
	}
	if why, _, err := s.agentConfig(ctx, dir); err != nil || why != "" {
		return false
	}
	path, err := s.submodule(ctx, dir)
	return err == nil && path == ""
}

// besideFiles reports whether req has to do with the repository alone, neither with its
// index nor with the workspace's files. Such a command never goes into the folder of a
// submodule. Of one a patch in the history has the commit alone (diff.submodule in gitCmd).
func besideFiles(req Request) bool {
	return req.Args[0] == "describe" && !req.has("--dirty") ||
		slices.Contains([]string{"version", "remote", "config", "rev-parse", "rev-list", "merge-base", "show-ref", "symbolic-ref", "branch", "tag", "log", "show"}, req.Args[0])
}

// submodule returns the path of a submodule entry in the index, "" if it
// has none. With one, add and commit run git inside that directory, under
// the configuration found there: programs of the agent's choosing, and no
// setting turns that off. Only this git writes the index, so an entry gets
// in through one add and is seen before the next command.
func (s *Server) submodule(ctx context.Context, dir string) (string, error) {
	out, err := s.command(ctx, dir, []string{"ls-files", "--stage", "-z"}).Output()
	if err != nil {
		return "", err
	}
	for _, e := range strings.Split(string(out), "\x00") {
		if meta, path, ok := strings.Cut(e, "\t"); ok && strings.HasPrefix(meta, "160000 ") {
			return path, nil
		}
	}
	return "", nil
}

// Said is err, of a git command's Output, with the reason that git wrote.
func Said(err error) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return err
	}
	why := strings.TrimSpace(string(exit.Stderr))
	why = why[max(0, strings.LastIndex(why, "fatal: ")):] // after its warnings
	if why, _, _ = strings.Cut(why, "\n"); why == "" {
		return err
	}
	return fmt.Errorf("%w: %s", err, why)
}

// told is err for the log, with what git said. That can name a file or quote a
// setting, and the log holds no secret.
func (s *Server) told(err error) string {
	res, rerr := s.engine.Redact(Said(err).Error(), detect.ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "git"})
	if rerr != nil {
		return err.Error()
	}
	return res.Text
}

// sandboxPaths gives the lines that name the working tree or its .git ("rev-parse
// --show-toplevel", "--git-dir") the path the sandbox knows it by.
func (s *Server) sandboxPaths(out string) string {
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if l == s.cfg.WorkTree || strings.HasPrefix(l, s.cfg.WorkTree+"/") {
			lines[i] = s.cfg.Sandbox + l[len(s.cfg.WorkTree):]
		}
	}
	return strings.Join(lines, "\n")
}

// ignoredSecret returns an ignored secret file (.env, a key) among paths,
// "" if there is none. Forced into a commit, its values would be in the
// history, where the repository's own rules meant them never to be.
func (s *Server) ignoredSecret(ctx context.Context, dir string, paths []string) (string, error) {
	out, err := s.command(ctx, dir, append([]string{"ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--"}, paths...)).Output()
	if err != nil {
		return "", err
	}
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" && (s.secretFile(f) || statedir.Holds(os.DirFS(dir), f) != "") {
			return f, nil
		}
	}
	return "", nil
}

// repoOf is the repository that dir, a real directory of the workspace, is
// in: the nearest directory up to the workspace that has a .git directory
// (a clone the proxy made, a repository the user keeps there), or else the
// workspace. The sandbox can't make a .git: the projection refuses the name.
func (s *Server) repoOf(dir string) string {
	root, err := filepath.EvalSymlinks(s.cfg.WorkTree)
	if err != nil {
		return s.cfg.WorkTree
	}
	if d, err := filepath.EvalSymlinks(dir); err == nil {
		dir = d
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return s.cfg.WorkTree
	}
	for ; rel != "."; rel = filepath.Dir(rel) {
		if fi, err := os.Lstat(filepath.Join(root, rel, ".git")); err == nil && fi.IsDir() {
			return filepath.Join(s.cfg.WorkTree, rel)
		}
	}
	return s.cfg.WorkTree
}

// command is git with args, on the repository dir is in and nothing else.
func (s *Server) command(ctx context.Context, dir string, args []string) *exec.Cmd {
	return s.gitCmd(ctx, dir, true, args)
}

// output is what command prints when it reads stdin.
func (s *Server) output(ctx context.Context, dir, stdin string, args ...string) ([]byte, error) {
	cmd := s.command(ctx, dir, args)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.Output()
}

// gitCmd is git with args: on the repository dir is in (the workspace's, or
// one inside it), or on none (a clone makes its own).
func (s *Server) gitCmd(ctx context.Context, dir string, repo bool, args []string) *exec.Cmd {
	argv := []string{"git"}
	if repo {
		// The repository is this one, whatever the directory holds.
		root := s.repoOf(dir)
		argv = append(argv, "--git-dir="+filepath.Join(root, ".git"), "--work-tree="+root)
	}
	argv = append(argv, "--no-pager",
		// Nothing of the agent's runs: hooks live in files it can write.
		"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
		// Nor to check a signature that a commit in the history carries.
		"-c", "gpg.program=false", "-c", "gpg.ssh.program=false", "-c", "gpg.x509.program=false",
		"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "color.ui=never", "-c", "color.diff=never", "-c", "log.showSignature=false",
		// What a push sends is what the scan reads, not what refs/replace has
		// in its place; and no list is printed in columns.
		"-c", "core.useReplaceRefs=false", "-c", "column.ui=never",
		// Of a patch the names of the files are read, as the repository has
		// them, and a list of changes has them in full (with COLUMNS below).
		"-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false", "-c", "diff.srcPrefix=a/", "-c", "diff.dstPrefix=b/",
		"-c", "diff.relative=false",
		"-c", "diff.statNameWidth=0", "-c", "diff.statGraphWidth=30",
		// A conflict shows both sides, not what they come from as well
		// (diff3), and a rebase keeps its list where sources looks.
		"-c", "merge.conflictStyle=merge", "-c", "rebase.backend=merge",
		// Nor does git run in a repository the agent put in the workspace.
		"-c", "diff.ignoreSubmodules=all", "-c", "submodule.recurse=false", "-c", "status.submoduleSummary=false", "-c", "diff.submodule=short",
		"-c", "fetch.recurseSubmodules=false", "-c", "push.recurseSubmodules=no",
		// Nor on the way to a remote, which a command that only reads can
		// take too (a partial clone fetches what it lacks): no helper and
		// no program asks for a credential.
		"-c", "credential.helper=", "-c", "core.askPass=", "-c", "core.sshCommand=false")
	if se := sessionOf(ctx); se != nil {
		argv = append(argv, se.args...) // the remotes, through this server (remote.go)
	} else {
		argv = append(argv, "-c", "protocol.allow=never")
	}
	// The committer is the launch's, except in a repository inside the
	// workspace whose own configuration names one.
	root := s.cfg.WorkTree
	if repo {
		root = s.repoOf(dir)
	}
	if s.cfg.UserName != "" && !s.setsOwn(ctx, root, "user.name") {
		argv = append(argv, "-c", "user.name="+s.cfg.UserName)
	}
	if s.cfg.UserEmail != "" && !s.setsOwn(ctx, root, "user.email") {
		argv = append(argv, "-c", "user.email="+s.cfg.UserEmail)
	}
	cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], args...)...)
	// Cancelled (the shim gave up, or the timeout), git gets SIGTERM and
	// removes its lock files; a kill would leave .git/index.lock behind,
	// where the agent can't remove it.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "LC_ALL=C.UTF-8",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_EDITOR=true", "GIT_SEQUENCE_EDITOR=true", "GIT_PAGER=cat", "GIT_OPTIONAL_LOCKS=0",
		// Before the configuration's core.sshCommand and core.gitProxy.
		"GIT_SSH_COMMAND=false", "GIT_PROXY_COMMAND=",
		"COLUMNS=10000"}
	return cmd
}

// setsOwn reports whether the configuration of root, a repository inside
// the workspace, sets key itself. It reads .git/config and no other file:
// the sandbox can't write there.
func (s *Server) setsOwn(ctx context.Context, root, key string) bool {
	if root == s.cfg.WorkTree {
		return false
	}
	cmd := exec.CommandContext(ctx, "git", "--git-dir="+filepath.Join(root, ".git"), "config", "--local", "--get", key)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) != ""
}

// dir is where git runs: the shim's directory, then "-C", both as the
// sandbox names them, in the real workspace, and inside it even once
// symbolic links are followed.
func (s *Server) dir(from, change string) (string, error) {
	root, err := filepath.EvalSymlinks(s.cfg.WorkTree)
	if err != nil {
		return "", errors.New("the workspace is not there")
	}
	dir := filepath.Join(from, change)
	if filepath.IsAbs(change) {
		dir = change
	}
	rel, err := filepath.Rel(s.cfg.Sandbox, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("git runs inside the workspace only")
	}
	real, err := filepath.EvalSymlinks(filepath.Join(s.cfg.WorkTree, rel))
	if err != nil {
		return "", fmt.Errorf("no directory %s", dir)
	}
	if rel, err := filepath.Rel(root, real); err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("git runs inside the workspace only")
	}
	return real, nil
}

// first names a command for the log: the subcommand, or the global option
// that came before one. Names only: an argument can hold a value.
func first(args []string) string {
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		if !plainName.MatchString(name) {
			break
		}
		if !strings.HasPrefix(name, "-") || name != "--no-pager" && name != "-C" {
			return name
		}
		if name == "-C" {
			break // its value follows
		}
	}
	return "(other)"
}

var plainName = regexp.MustCompile(`^-{0,2}[A-Za-z][A-Za-z-]*$`)

// capped keeps up to maxOutput bytes. The buffer is no part of it that others
// see: exec would fill that by itself, past Write.
type capped struct {
	b    bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.b.Len()+len(p) > maxOutput {
		c.over = true
		return len(p), nil
	}
	return c.b.Write(p)
}

func (c *capped) Bytes() []byte  { return c.b.Bytes() }
func (c *capped) String() string { return c.b.String() }
