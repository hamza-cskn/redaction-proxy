package launch

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/store"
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
// not be what the workspace may not be (unfit), or a directory that
// overlaps the workspace or another mounted one. A file is given as a
// scrubbed copy, but none of the proxy's own is: a key reads as nothing a
// scrub knows. home is the user's home (Deps.Home).
func (cfg *Config) splitDirs(home string, log io.Writer) error {
	hs := homes(home)
	files, dirs := map[string]string{}, map[string]string{}
	for flag, file := range map[string]string{"env-file": cfg.EnvFile, "ssh-known-hosts": cfg.SSHKnownHosts} {
		if file != "" && ownPath(file) {
			return fmt.Errorf("launch: -%s %s: it lies in redactproxy's own directory; give a file of yours", flag, file)
		}
	}
	for _, target := range slices.Sorted(maps.Keys(cfg.Mounts)) {
		host := cfg.Mounts[target]
		if fi, err := os.Stat(host); err != nil || !fi.IsDir() {
			if ownPath(host) {
				return fmt.Errorf("launch: -mount %s: it lies in redactproxy's own directory; give a file of yours", host)
			}
			files[target] = host
			continue
		}
		real := resolve(host)
		refuse := func(why string) error { return fmt.Errorf("launch: -mount %s: %s", host, why) }
		if err := dirTarget(target); err != nil {
			return refuse(err.Error())
		}
		if why, own := cfg.unfit(real, hs); own {
			return refuse("it holds the state directory, or lies in it: the store, the CA and the trash are the proxy's alone")
		} else if why != "" {
			return refuse("it is your home directory, or holds it, or is a system folder: every file in it would be the sandbox's to change; give one project directory")
		}
		if holds(real, cfg.Workspace) || holds(cfg.Workspace, real) {
			return refuse("it overlaps the workspace " + cfg.Workspace + ": two projections would write the same files")
		}
		if fi, err := os.Lstat(filepath.Join(real, ".git")); err == nil && !fi.IsDir() {
			return refuse("it is a linked worktree or a submodule (.git is a file); give the main worktree")
		}
		if u := somebodyElses(real); u != nil {
			return refuse(u.Error())
		}
		for t, other := range dirs {
			if holds(other, real) || holds(real, other) {
				return refuse("it and " + cfg.Mounts[t] + " overlap: two projections would write the same files")
			}
			if under(t, target) || under(target, t) {
				return refuse("the sandbox paths " + t + " and " + target + " lie in each other")
			}
		}
		if err := cfg.noOwnBelow(real, home); err != nil {
			return refuse(err.Error())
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
	for _, t := range slices.Sorted(maps.Keys(dirs)) {
		fmt.Fprintf(log, "%s is the sandbox's %s: a projection, as the workspace is\n", dirs[t], t)
	}
	cfg.Mounts, cfg.dirs = files, dirs
	return nil
}

// changed is when the file that discover names so last changed. Of what is no
// file, a Secret of a cluster, nobody knows, so a sandbox may have.
func (cfg Config) changed(source string) store.Changed {
	file := filepath.Join(cfg.Workspace, filepath.FromSlash(source))
	for t, dir := range cfg.dirs {
		if in, ok := strings.CutPrefix(source, t+"/"); ok {
			file = filepath.Join(dir, filepath.FromSlash(in))
		}
	}
	if fi, err := os.Stat(file); err == nil {
		return store.ChangedOf(fi)
	}
	return store.Changed{cfg.stopped, cfg.stopped}
}

// search is discover.Search for dir, which the sandbox knows as target.
func (d Deps) search(dir, target string, paranoid bool) ([]discover.Finding, error) {
	search := discover.Search
	if paranoid {
		search = discover.SearchParanoid
	}
	found, unread, err := search(dir)
	d.unread(target, unread)
	return found, err
}

// unread tells the user what was not searched in the directory that the sandbox knows
// as target. What can't be opened isn't in the sandbox either, and the proxy says so.
// A file that a reader fails on is: its secrets are hidden where the proxy's rules find
// them. One that is too long isn't, but what is secret in it may be in other files too.
func (d Deps) unread(target string, unread []discover.Unread) {
	for _, u := range unread {
		if f := (*detect.Failed)(nil); errors.As(u.Err, &f) || errors.Is(u.Err, discover.ErrLong) {
			fmt.Fprintf(d.Log, "warning: %s can't be searched before the start (%v): what is secret in it may show in other files.\n", path.Join(target, u.Path), u.Err)
		}
	}
}

// discoverDirs is search and discover.Names for the mounted directories,
// each path named as the sandbox knows it.
func (cfg Config) discoverDirs(d Deps) ([]discover.Finding, []string, error) {
	var found []discover.Finding
	var names []string
	for _, t := range slices.Sorted(maps.Keys(cfg.dirs)) {
		f, err := d.search(cfg.dirs[t], t, cfg.Paranoid)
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
