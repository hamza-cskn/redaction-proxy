package fsproj

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"redactproxy/internal/anycase"
	"redactproxy/internal/scrub"
)

// fileInfo says how a real path is known to git.
type fileInfo struct {
	tracked bool
	secret  bool   // an untracked secret file
	repo    string // of a tracked one: "", or the repository's directory inside the workspace, with its slash
}

// listed lists the real paths workspaceSet chooses from: tracked files,
// untracked files that aren't ignored, and ignored secret files.
func (p *Projector) listed(ctx context.Context) (map[string]fileInfo, error) {
	set := map[string]fileInfo{}
	if p.cfg.Git == nil {
		err := fs.WalkDir(p.real.FS(), ".", func(f string, d fs.DirEntry, err error) error {
			if err != nil && f != "." && !isGone(err) {
				p.keepKnown(set, f, err)
				return nil
			} else if err != nil {
				return err
			}
			if d.IsDir() {
				if gitName(d.Name()) || p.skips(d.Name()) {
					return fs.SkipDir
				}
				return nil
			}
			set[f] = fileInfo{secret: scrub.SecretFile(f)}
			return nil
		})
		return set, err
	}
	// dir is "" for the workspace's repository, or the path (with its
	// slash) of a repository inside it: git lists that one as a directory,
	// and its own git lists its files (a clone the agent asked the proxy
	// for, internal/gitexec).
	list := func(dir string, args ...string) ([]string, error) {
		out, err := p.gitIn(ctx, dir, append([]string{"ls-files", "-z"}, args...)...)
		if err != nil {
			return nil, err
		}
		var fs []string
		for f := range strings.SplitSeq(string(out), "\x00") {
			if f != "" && !hasGitDir(dir+f) {
				fs = append(fs, dir+f)
			}
		}
		return fs, nil
	}
	var add func(dir string, depth int) error
	add = func(dir string, depth int) error {
		tracked, err := list(dir, "--cached")
		if err != nil {
			return fmt.Errorf("fsproj: git ls-files: %w", err)
		}
		for _, f := range tracked {
			set[f] = fileInfo{tracked: true, repo: dir}
		}
		untracked, err := list(dir, "--others", "--exclude-standard")
		if err != nil {
			return err
		}
		for _, f := range untracked {
			if strings.HasSuffix(f, "/") {
				if !p.skipped(f) && depth < 8 {
					if err := add(f, depth+1); err != nil {
						p.keepKnown(set, strings.TrimSuffix(f, "/"), err)
					}
				}
			} else if !p.skipped(f) {
				set[f] = fileInfo{secret: scrub.SecretFile(f)}
			}
		}
		ignored, err := list(dir, "--others", "--ignored", "--exclude-standard")
		if err != nil {
			return err
		}
		for _, f := range ignored {
			if scrub.SecretFile(f) && !p.skipped(f) && !strings.HasSuffix(f, "/") {
				set[f] = fileInfo{secret: true}
			}
		}
		return nil
	}
	if err := add("", 0); err != nil {
		return nil, err
	}
	// git lists deleted tracked files until the change is staged.
	missing := map[string]string{} // and whose
	for f, info := range set {
		if _, err := p.real.Lstat(f); isGone(err) {
			delete(set, f)
			missing[f] = info.repo
		} else if err != nil && p.byReal[f] == nil {
			delete(set, f)
			p.fails(notShown, f, err)
		}
	}
	return set, p.otherCase(ctx, missing, set)
}

// gitIn runs git in dir, a repository inside the workspace with its slash, or in
// the workspace's own for "". One inside can be another user's for git too, and on
// a disk that is mounted for somebody else each is, a clone of the sandbox's as
// well. The user trusts the workspace (launch.Folder), and to list what is in it
// opens nothing more: this git runs no program that a repository's settings name
// (Config.Git), and internal/gitexec, which works in those repositories, refuses
// one that names any.
func (p *Projector) gitIn(ctx context.Context, dir string, args ...string) ([]byte, error) {
	if dir != "" {
		args = append([]string{"-c", "safe.directory=" + path.Join(p.cfg.Real, dir), "-C", "./" + dir}, args...)
	}
	return p.cfg.Git(ctx, args...)
}

// otherCase adds to set the files, of those missing, that are there under a name
// in another case. Git takes both names for one file's where it was told so
// (core.ignorecase), as on the disks of a Mac and of Windows, and lists the old
// one alone when it was changed. Where the disk itself finds the file by that,
// nothing is missing (asOnDisk).
func (p *Projector) otherCase(ctx context.Context, missing map[string]string, set map[string]fileInfo) error {
	dirs := map[string]map[string][]string{} // the names in a directory, by anycase.Fold
	in := func(dir string) (map[string][]string, error) {
		if dirs[dir] == nil {
			all, err := fs.ReadDir(p.real.FS(), dir)
			if err != nil && !isGone(err) {
				return nil, err // its files aren't gone
			}
			dirs[dir] = map[string][]string{}
			for _, d := range all {
				n := anycase.Fold(d.Name())
				dirs[dir][n] = append(dirs[dir][n], d.Name())
			}
		}
		return dirs[dir], nil
	}
	var find func(at, rest string) (string, error)
	find = func(at, rest string) (string, error) {
		name, rest, more := strings.Cut(rest, "/")
		names, err := in(at)
		if err != nil {
			return "", err
		}
		for _, n := range names[anycase.Fold(name)] {
			if n = path.Join(at, n); !more {
				return n, nil
			} else if now, err := find(n, rest); now != "" || err != nil {
				return now, err
			}
		}
		return "", nil
	}
	for f, repo := range missing {
		if !p.foldsCase(ctx, repo) {
			continue
		}
		now, err := find(".", f)
		if err != nil {
			return err
		}
		if _, listed := set[now]; now != "" && !listed {
			set[now] = fileInfo{tracked: true}
		}
	}
	return nil
}

// foldsCase reports whether the git of repo, "" or a directory in the workspace
// with its slash, takes names that differ in case for one.
func (p *Projector) foldsCase(ctx context.Context, repo string) bool {
	is, asked := p.folds[repo]
	if !asked {
		out, err := p.gitIn(ctx, repo, "config", "--type=bool", "core.ignorecase")
		var ee interface{ ExitCode() int }
		if is = strings.TrimSpace(string(out)) == "true"; err == nil || errors.As(err, &ee) && ee.ExitCode() == 1 { // or it isn't set
			p.folds[repo] = is
		}
	}
	return is
}

// hasGitDir reports whether a component of f names .git.
func hasGitDir(f string) bool {
	return slices.ContainsFunc(strings.Split(f, "/"), gitName)
}

// gitName reports whether a path component is .git on some disk. git~1 is its
// short name on Windows'.
func gitName(c string) bool {
	return anycase.Is(c, ".git", "git~1")
}

// inGit reports whether writing the real path would write into a .git: by
// its name, or because the filesystem takes a directory on the way for the
// .git beside it (case folding, normalisation), or because the way leads
// through a link, which could point there.
func (p *Projector) inGit(real string) bool {
	if hasGitDir(real) {
		return true
	}
	parts := strings.Split(real, "/")
	for i := range parts {
		dir := path.Join(parts[:i+1]...)
		fi, err := p.real.Lstat(dir)
		if err != nil {
			return false // the rest doesn't exist yet
		}
		if fi.Mode()&fs.ModeSymlink != 0 && i < len(parts)-1 {
			return true
		}
		if git, err := p.real.Lstat(path.Join(path.Dir(dir), ".git")); err == nil && os.SameFile(fi, git) {
			return true
		}
	}
	return false
}

// skipDirs are dependency and cache directories, never scanned or projected
// unless git tracks the file: third-party code is full of key- and IP-shaped
// strings, and taking those for secrets would make the sandbox's own copies
// of them alarm. The sandbox's own copies stay in the sandbox.
var skipDirs = map[string]bool{
	"node_modules": true, "bower_components": true, ".npm": true, ".pnpm-store": true, ".yarn": true,
	".cache": true, ".parcel-cache": true, ".turbo": true, ".next": true, ".nuxt": true, ".svelte-kit": true,
	".astro": true, ".angular": true, ".gradle": true, ".terraform": true,
	"__pycache__": true, ".venv": true, "venv": true, ".tox": true, ".nox": true,
	".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true,
}

// skips reports whether a directory of this name is one of skipDirs on the
// user's disk. Where that takes Node_Modules for node_modules, both are.
func (p *Projector) skips(name string) bool {
	return skipDirs[name] || anycase.Is(name, skipNames...) && p.anyCase()
}

var skipNames = slices.Collect(maps.Keys(skipDirs))

// skipped reports whether f lies in one of these.
func (p *Projector) skipped(f string) bool {
	dirs := strings.Split(f, "/")
	return slices.ContainsFunc(dirs[:len(dirs)-1], p.skips)
}

func (p *Projector) ignored(ctx context.Context, real string) (bool, error) {
	if p.skipped(real) {
		return true, nil
	}
	if p.cfg.Git == nil {
		return false, nil
	}
	_, err := p.cfg.Git(ctx, "check-ignore", "-q", "--", real)
	var ee interface{ ExitCode() int }
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return false, nil
	}
	return false, fmt.Errorf("fsproj: git check-ignore: %w", err)
}
