package launch

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"redactproxy/internal/discover"
)

// under reports whether p is dir or lies in it; both are clean paths with
// the same separator.
func under(p, dir string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// dirTarget checks the sandbox path of a mounted directory: absolute and
// clean, and neither in nor over a place the sandbox already has (the
// workspace, the proxy's socket, the home files, resolv.conf), nor the
// home itself or over it.
func dirTarget(target string) error {
	bad := !path.IsAbs(target) || path.Clean(target) != target || under(sandboxHome, target)
	for _, taken := range []string{workspaceDir, sshDir, homeFiles, "/etc/resolv.conf"} {
		bad = bad || under(target, taken) || under(taken, target)
	}
	if bad {
		return fmt.Errorf("the sandbox path %s: want an absolute path outside %s that is not the sandbox's home or a system directory, as /mnt/name", target, workspaceDir)
	}
	return nil
}

// splitDirs takes the directories out of cfg.Mounts, into cfg.dirs: sandbox
// path → the directory, links resolved. A directory is given to the sandbox
// as the workspace is, a projection the proxy writes back from, so it may
// not be what a projection must never hold or write: the home directory or
// anything that holds it, the state directory, or a directory that
// overlaps the workspace or another mounted one. home is the user's home
// (Deps.Home); the process's own is checked too.
func (cfg *Config) splitDirs(home string, log io.Writer) error {
	resolve := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return p
	}
	homes := []string{home}
	if h, err := os.UserHomeDir(); err == nil {
		homes = append(homes, h)
	}
	states := []string{resolve(cfg.StateDir)}
	for i, h := range homes {
		if h != "" {
			homes[i] = resolve(h)
			states = append(states, filepath.Join(homes[i], ".redactproxy"))
		}
	}
	ws := resolve(cfg.Workspace)
	files, dirs := map[string]string{}, map[string]string{}
	for _, target := range sortedIDs(cfg.Mounts) {
		host := cfg.Mounts[target]
		if fi, err := os.Stat(host); err != nil || !fi.IsDir() {
			files[target] = host
			continue
		}
		real := resolve(host)
		refuse := func(why string) error { return fmt.Errorf("launch: -mount %s: %s", host, why) }
		if err := dirTarget(target); err != nil {
			return refuse(err.Error())
		}
		for _, h := range homes {
			if h != "" && under(h, real) {
				return refuse("it is your home directory, or holds it: every file of yours would be the sandbox's to change; give one project directory")
			}
		}
		for _, s := range states {
			if under(s, real) || under(real, s) {
				return refuse("it holds the state directory, or lies in it: the store, the CA and the trash are the proxy's alone")
			}
		}
		if under(ws, real) || under(real, ws) {
			return refuse("it overlaps the workspace " + cfg.Workspace + ": two projections would write the same files")
		}
		if fi, err := os.Lstat(filepath.Join(real, ".git")); err == nil && !fi.IsDir() {
			return refuse("it is a linked worktree or a submodule (.git is a file); give the main worktree")
		}
		for t, other := range dirs {
			if under(other, real) || under(real, other) {
				return refuse("it and " + cfg.Mounts[t] + " overlap: two projections would write the same files")
			}
			if under(t, target) || under(target, t) {
				return refuse("the sandbox paths " + t + " and " + target + " lie in each other")
			}
		}
		dirs[target] = real
	}
	for file := range files {
		for t := range dirs {
			if under(file, t) || under(t, file) {
				return errors.New("launch: -mount " + files[file] + ": " + file + " is inside the mounted directory " + t + ", or over it; put the file in the directory, or mount it elsewhere")
			}
		}
	}
	for _, t := range sortedIDs(dirs) {
		fmt.Fprintf(log, "%s is the sandbox's %s: a projection, as the workspace is\n", dirs[t], t)
	}
	cfg.Mounts, cfg.dirs = files, dirs
	return nil
}

// discoverDirs is discover.Dir and discover.Names for the mounted
// directories, each path named as the sandbox knows it.
func (cfg Config) discoverDirs() ([]discover.Finding, []string, error) {
	var found []discover.Finding
	var names []string
	for _, t := range sortedIDs(cfg.dirs) {
		f, err := discover.Dir(cfg.dirs[t])
		if err != nil {
			return nil, nil, err
		}
		for _, f := range f {
			f.Source = path.Join(t, f.Source)
			found = append(found, f)
		}
		n, err := discover.Names(cfg.dirs[t])
		if err != nil {
			return nil, nil, err
		}
		for _, n := range n {
			names = append(names, path.Join(t, n))
		}
	}
	return found, names, nil
}
