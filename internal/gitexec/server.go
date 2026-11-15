package gitexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

// Config says where git runs.
type Config struct {
	WorkTree  string // the workspace, at the path the agent knows it by
	UserName  string // the committer, from the host's git configuration
	UserEmail string
	Log       *slog.Logger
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
}

func New(cfg Config, eng *detect.Engine) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Server{cfg: cfg, engine: eng}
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
func (s *Server) Run(ctx context.Context, c Call) Reply {
	refuse := func(err error) Reply {
		s.cfg.Log.Info("git refused", "command", first(c.Args))
		return Reply{Stderr: "fatal: " + err.Error() + "\n", Code: refused}
	}
	req, err := Check(c.Args)
	if err != nil {
		return refuse(err)
	}
	dir, err := s.dir(c.Dir, req.Dir)
	if err != nil {
		return refuse(err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if sub := req.Args[0]; sub != "reset" && sub != "restore" && sub != "version" {
		if path, err := s.submodule(ctx, dir); err != nil {
			s.cfg.Log.Error("git not run", "err", err)
			return Reply{Stderr: "fatal: the proxy could not run git\n", Code: refused}
		} else if path != "" {
			return refuse(fmt.Errorf("the index holds a repository inside the workspace (%s), and git would run that "+
				"repository's own configuration; unstage it with: git reset -- %s", path, path))
		}
	}
	cmd := s.command(ctx, dir, req.Args)
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			s.cfg.Log.Error("git not run", "err", err)
			return Reply{Stderr: "fatal: the proxy could not run git\n", Code: refused}
		}
		code = exit.ExitCode()
	}
	if stdout.over || stderr.over {
		return refuse(fmt.Errorf("the output is larger than %d MiB; narrow the command", maxOutput>>20))
	}
	var reply Reply
	n := 0
	for _, o := range []struct {
		raw []byte
		out *string
	}{{stdout.Bytes(), &reply.Stdout}, {stderr.Bytes(), &reply.Stderr}} {
		if !utf8.Valid(o.raw) {
			return refuse(errors.New("the output is binary; it can't be redacted"))
		}
		// The default profile, for log and blame too: the authorship one
		// leaves every email as it is, in file content and messages as well.
		res, err := s.engine.Redact(string(o.raw), detect.ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "git " + req.Args[0]})
		if err != nil {
			s.cfg.Log.Error("git output not redacted", "err", err)
			return Reply{Stderr: "fatal: the proxy could not redact git's output\n", Code: refused}
		}
		*o.out = res.Text
		n += len(res.Findings)
	}
	reply.Code = code
	s.cfg.Log.Info("git", "command", req.Args[0], "code", code, "redacted", n)
	return reply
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

// command is git with args, on the workspace's repository and nothing else.
func (s *Server) command(ctx context.Context, dir string, args []string) *exec.Cmd {
	argv := []string{"git",
		// The repository is this one, whatever the directory holds.
		"--git-dir=" + filepath.Join(s.cfg.WorkTree, ".git"), "--work-tree=" + s.cfg.WorkTree, "--no-pager",
		// Nothing of the agent's runs: hooks live in files it can write.
		"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
		"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "color.ui=never",
		// Nor does git run in a repository the agent put in the workspace.
		"-c", "diff.ignoreSubmodules=all", "-c", "submodule.recurse=false", "-c", "status.submoduleSummary=false"}
	if s.cfg.UserName != "" {
		argv = append(argv, "-c", "user.name="+s.cfg.UserName)
	}
	if s.cfg.UserEmail != "" {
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
		"GIT_EDITOR=true", "GIT_PAGER=cat", "GIT_OPTIONAL_LOCKS=0"}
	return cmd
}

// dir is where git runs: the shim's directory, then "-C", inside the
// workspace even once symbolic links are followed.
func (s *Server) dir(from, change string) (string, error) {
	root, err := filepath.EvalSymlinks(s.cfg.WorkTree)
	if err != nil {
		return "", errors.New("the workspace is not there")
	}
	dir := filepath.Join(from, change)
	if filepath.IsAbs(change) {
		dir = change
	}
	if rel, err := filepath.Rel(s.cfg.WorkTree, dir); err != nil || !filepath.IsLocal(rel) && rel != "." {
		return "", errors.New("git runs inside the workspace only")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("no directory %s", dir)
	}
	if rel, err := filepath.Rel(root, real); err != nil || !filepath.IsLocal(rel) && rel != "." {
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

// capped keeps up to maxOutput bytes.
type capped struct {
	bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > maxOutput {
		c.over = true
		return len(p), nil
	}
	return c.Buffer.Write(p)
}
