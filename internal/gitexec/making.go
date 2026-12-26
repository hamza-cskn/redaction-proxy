package gitexec

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// making answers for a command that makes a repository in the workspace. The proxy
// knows what the sandbox can't see: which folders git ignores, which hosts the policy
// names, and where the user has a repository. What it doesn't answer goes on as call.
//
// A clone is the user's, with its history, if the proxy's git can make it and git doesn't
// ignore its folder. All other repositories are the sandbox's own: a dependency (Mix's
// deps/, CMake's build/), one that a test works in. The image's git makes them, and runs
// what is asked in there afterwards (route). Their files come to the user as all do where
// git doesn't ignore them, and nothing of their .git does (internal/fsproj).
func (s *Server) making(ctx context.Context, c Call) (call Call, reply Reply, done bool) {
	g, _ := read(c.Args, c.Dir, func(string) string { return "" })
	folder, of, ok := g.makes()
	if !ok {
		return c, reply, false
	}
	dir, err := filepath.Rel(s.cfg.Sandbox, beneath(g.at, folder))
	if err != nil || s.cloneInto(s.cfg.WorkTree, Request{Paths: []string{"", dir}}) != nil {
		return c, reply, false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.Sync != nil { // the sandbox can have written the .gitignore just now
		err = s.cfg.Sync(ctx)
	}
	stays := false
	if err == nil && s.cfg.Stays != nil && dir != "." {
		stays, err = s.cfg.Stays(ctx, dir)
	}
	if err != nil {
		s.cfg.Log.Error("git not run", "err", s.told(err))
		return c, Reply{Stderr: "fatal: the proxy could not run git\n", Code: refused}, true
	}
	quiet := slices.Contains(g.line, "-q") || slices.Contains(g.line, "--quiet")
	own := func(format string, a ...any) (Call, Reply, bool) {
		s.cfg.Log.Info("git left to the sandbox", "command", g.line[0])
		reply := Reply{Own: true}
		if format != "" {
			reply.Stderr = "redactproxy: " + fmt.Sprintf(format, a...) + "\n"
		}
		return c, reply, true
	}
	switch {
	case stays && (quiet || g.line[0] == "init"):
		return own("")
	case stays:
		return own("git ignores %s, so this clone is the sandbox's own: it is made without the user's keys, and the user doesn't get it", dir)
	case g.line[0] == "clone":
		if i := slices.Index(g.line, folder); filepath.IsAbs(folder) { // the policy takes no such path
			c.Args = slices.Concat(c.Args[:len(c.Args)-len(g.line)], []string{"-C", s.cfg.Sandbox}, g.line[:i], []string{dir}, g.line[i+1:])
		}
		_, err := Check(c.Args)
		if err == nil && !of.ssh && (s.cfg.Allowed == nil || !s.cfg.Allowed(of.host, of.port)) {
			err = fmt.Errorf("%s is not in the policy's allowlist", net.JoinHostPort(of.host, strconv.Itoa(int(of.port))))
		}
		if err == nil || of.ssh { // the sandbox's git has no key for SSH
			return c, reply, false
		}
		return own("the user's git doesn't make this clone (%v). It is the sandbox's own: made without the user's keys, "+
			"and the user gets the files in %s, but not its history", err, dir)
	}
	if _, err := os.Lstat(filepath.Join(s.cfg.WorkTree, dir, ".git")); err != nil {
		return own("the repository in %s is the sandbox's own: the user gets its files, but not its commits", dir)
	}
	// The user has one there. Git leaves it as it is, but for some options: those stay refused.
	for _, a := range g.line[1:] {
		if strings.HasPrefix(a, "-") && !slices.Contains([]string{"-q", "--quiet", "-b"}, a) && !strings.HasPrefix(a, "--initial-branch") {
			return c, reply, false
		}
	}
	if !quiet {
		reply.Stdout = fmt.Sprintf("Reinitialized existing Git repository in %s/.git/\n", filepath.Join(s.cfg.Sandbox, dir))
	}
	return c, reply, true
}
