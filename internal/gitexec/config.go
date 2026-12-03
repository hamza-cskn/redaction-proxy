package gitexec

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The repository's configuration is the user's: .git is never projected.
// But it can hand the agent a program to run in the proxy two ways, and
// with either one every command is refused.
//
// It includes a file of the working tree ("include.path = ../.gitconfig",
// a way to share settings in a team): the agent writes that file, so every
// setting in it is the agent's.
//
// It names a program that git runs on the working tree's files: a filter,
// a diff or merge driver, a hook. .gitattributes, which the agent writes,
// says which files go through it, the program runs in the working tree,
// and its own script or settings are often a file there too
// ("filter.x.clean = ./tools/clean.sh", git-lfs and its .lfsconfig).
//
// Programs that git finds under a fixed name (hooks path, fsmonitor, pager,
// editor, ssh, gpg, credential helper, askpass, the git protocol's proxy)
// are turned off for every command instead (Server.command): no setting of
// a file gets past those.

// programKey is a setting that names a program under a name of the
// configuration's own choosing, so no "-c" can turn it off beforehand.
var programKey = regexp.MustCompile(`^(diff\.external|diff\..+\.(command|textconv)|filter\..+\.(clean|smudge|process)|merge\..+\.driver|hook\..+\.command)$`)

// agentConfig says why the configuration of the repository at repo (repoOf)
// would let the agent run a program in the proxy; "" if it does not. With it, the settings that
// say where the remotes are (remoteKey), as "key LF value" joined by NUL.
func (s *Server) agentConfig(ctx context.Context, repo string) (why, remotes string, err error) {
	// Without the session: its rewrites are settings too.
	out, err := s.command(context.WithValue(ctx, sessionKey{}, nil), repo, []string{"config", "--list", "--includes", "--show-origin", "-z"}).Output()
	if err != nil {
		return "", "", err
	}
	// origin NUL key LF value NUL, and no LF for a key without a value.
	fields := strings.Split(string(out), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		file, ok := strings.CutPrefix(fields[i], "file:")
		if !ok {
			continue // the proxy's own, from the command line
		}
		if !filepath.IsAbs(file) {
			file = repo + "/" + file
		}
		key, val, _ := strings.Cut(fields[i+1], "\n")
		if remoteKey.MatchString(key) {
			remotes += fields[i+1] + "\x00"
		}
		include := key == "include.path" || strings.HasPrefix(key, "includeif.") && strings.HasSuffix(key, ".path")
		switch {
		case s.agentWrites(file, repo):
			return fmt.Sprintf("the repository's configuration includes %s, a file of the workspace", filepath.Base(file)), "", nil
		case include && !strings.HasPrefix(val, "~"): // "~" is a home directory, and the proxy's git has none
			if !filepath.IsAbs(val) {
				// As git does: from the including file's directory, and
				// ".." after symbolic links are followed.
				val = filepath.Dir(file) + "/" + val
			}
			if s.agentWrites(val, repo) {
				return fmt.Sprintf("the repository's configuration includes %s, a file of the workspace", filepath.Base(val)), "", nil
			}
		case programKey.MatchString(key) && val != "":
			return fmt.Sprintf("the repository's configuration has git run a program on the workspace's files (%s)", key), "", nil
		}
	}
	return "", remotes, nil
}

// agentWrites reports whether path is, or would be, a file the agent can
// write: in the workspace and not in its .git, nor in the .git of the
// repository at repo. Directories are compared
// as files, not by name: a name can differ in case or go through a link.
func (s *Server) agentWrites(path, repo string) bool {
	root, err := os.Stat(s.cfg.WorkTree)
	if err != nil {
		return true
	}
	git, _ := os.Stat(filepath.Join(s.cfg.WorkTree, ".git"))
	own, _ := os.Stat(filepath.Join(repo, ".git"))
	for d := physical(path, 0); ; d = filepath.Dir(d) {
		if fi, err := os.Stat(d); err == nil {
			if os.SameFile(fi, git) || os.SameFile(fi, own) {
				return false
			}
			if os.SameFile(fi, root) {
				return true
			}
		}
		if d == filepath.Dir(d) {
			return false
		}
	}
}

// physical is path with its symbolic links followed, as far as it exists:
// the file an include names may not be there yet, and a link may point at
// a file that is not.
func physical(path string, depth int) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	if depth > 40 { // a loop of links
		return filepath.Clean(path)
	}
	path = strings.TrimRight(path, "/")
	dir, base := filepath.Split(path)
	if dir == "" || base == "" {
		return filepath.Clean(path)
	}
	if to, err := os.Readlink(path); err == nil {
		if !filepath.IsAbs(to) {
			to = dir + to
		}
		return physical(to, depth+1)
	}
	return filepath.Join(physical(dir, depth+1), base)
}
