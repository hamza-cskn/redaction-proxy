package fsproj

import (
	"io/fs"
	"path"
	"slices"
	"strings"
)

// A repository needn't be called .git. Git takes any directory for one by what
// is in it, and from then on every git command there or below runs what its
// config names, "git status" too (core.fsmonitor). A shell's prompt and an editor
// run that by themselves. So the sandbox makes none on the real disk: the piece
// stays out that would make one, whichever it is. One that the user has, the test
// data of a git tool, is projected and changed like all files, but for what says
// what git runs in it.

// Repository reports whether git takes a directory for a repository. has says
// whether anything there has a name.
func Repository(has func(name string) bool) bool {
	return has("HEAD") && (has("commondir") || has("objects") && has("refs"))
}

// Has looks in dir for Repository. A HEAD that is a directory is none, or a file
// could take its place later and nobody would see that this makes a repository.
// Anything else counts whatever it is: a file that can be run does for objects.
func Has(lstat func(string) (fs.FileInfo, error), dir string) func(name string) bool {
	return func(name string) bool {
		fi, err := lstat(path.Join(dir, name))
		return !isGone(err) && (err != nil || name != "HEAD" || !fi.IsDir())
	}
}

// RunByGit are the names in a repository that say what git runs: commondir says
// where another config is. InRepository are these and those that make it one.
var (
	RunByGit     = []string{"config", "config.worktree", "commondir", "hooks"}
	InRepository = append([]string{"HEAD", "objects", "refs"}, RunByGit...)
)

// Named reports whether a path component is one of names on some filesystem.
func Named(c string, names ...string) bool {
	c = plainName(c)
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(c, n) })
}

// staysOut reports whether e would make a directory a repository, or change what
// git runs in one. The user is told once for each.
func (p *Projector) staysOut(e *entry) bool {
	dir := p.repoOf(e)
	if dir != "" && !p.repos[dir] {
		p.repos[dir] = true
		p.notice("a folder that git takes for a repository, where your own git would run what its config and hooks name; not written", dir)
	}
	return dir != ""
}

// repoOf returns the directory for which e stays out, or "". It notes those that
// are repositories with e in them: one that loses a piece can get it back from
// the user, so what git would run there still stays out.
func (p *Projector) repoOf(e *entry) string {
	real, proj := strings.Split(e.real, "/"), strings.Split(e.proj, "/")
	for i, name := range real {
		dir, shown := path.Join(".", path.Join(real[:i]...)), path.Join(proj[:i]...)
		is := func(n string) bool { return Named(name, n) }
		there, comes := Has(p.real.Lstat, dir), Has(p.proj.Lstat, shown)
		whole := Repository(func(n string) bool { return is(n) || there(n) })
		_, was := p.repos[dir]
		if whole && !was {
			p.repos[dir], was = false, true
		}
		switch {
		case was && Named(name, RunByGit...) && (i == len(real)-1 || is("hooks")), // a directory is no config
			whole && !Repository(there),
			!there("") && Repository(comes): // none of it is on the disk yet: nor will be
			return dir
		}
	}
	return ""
}
