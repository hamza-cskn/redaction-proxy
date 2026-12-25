package fsproj

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"

	"redactproxy/internal/anycase"
)

// The user's folder can be on a disk that takes Src and src for one name, as
// those of macOS and of Windows do; the projection never is. So what the sandbox
// makes by a new name can be a file, or lie in a directory, that the user has by
// another. Where it may not go is asked by the name that the disk has. And who
// changes a name in case only, on either side, means the new one.

// anyCase reports whether the user's disk finds a file by its name in any case.
func (p *Projector) anyCase() bool {
	if p.noCase == nil {
		is, asked := p.askCase()
		if !asked {
			return false // the next time then
		}
		p.noCase = &is
	}
	return *p.noCase
}

// askCase looks for something in the workspace by its name in another case, for
// a file of our own if there is nothing. asked is false where neither can be.
func (p *Projector) askCase() (is, asked bool) {
	all, _ := fs.ReadDir(p.real.FS(), ".")
	names := map[string]bool{}
	for _, d := range all {
		names[d.Name()] = true
	}
	ask := func(name string) (is, asked bool) {
		other := flipped(name)
		if other == name || names[other] {
			return false, other != name // it has both
		}
		if _, err := p.real.Lstat(other); err == nil || !isGone(err) {
			return err == nil, err == nil
		}
		_, err := p.real.Lstat(name)
		return false, err == nil // or it was deleted meanwhile
	}
	for name := range names {
		if is, asked := ask(name); asked {
			return is, true
		}
	}
	tmp := tmpOf("case")
	defer p.real.Remove(tmp)
	if err := p.real.WriteFile(tmp, nil, 0o600); err != nil {
		return false, false
	}
	return ask(tmp)
}

// flipped is name with its first letter in the other case, or name if it has
// none.
func flipped(name string) string {
	for i, c := range []byte(name) {
		if c|0x20 >= 'a' && c|0x20 <= 'z' {
			return name[:i] + string(c^0x20) + name[i+1:]
		}
	}
	return name
}

// diskNames are the names that the user's disk has for what it finds. Each
// directory is read once.
type diskNames struct {
	real *os.Root
	dirs map[string]map[string]string // by the directory, and the name that is asked
}

func (p *Projector) diskNames() *diskNames {
	return &diskNames{p.real, map[string]map[string]string{}}
}

// in returns the name that the directory dir has for what the disk finds in it by
// name: in another case, with its accents in the other form of Unicode, by a short
// name of Windows'. "" if there is nothing. What isn't listed is none: a name can
// be remembered for a moment when its file is gone by another.
func (n *diskNames) in(dir, name string) string {
	names := n.dirs[dir]
	if names == nil {
		names = map[string]string{}
		all, _ := fs.ReadDir(n.real.FS(), dir)
		for _, d := range all {
			names[d.Name()] = d.Name()
		}
		n.dirs[dir] = names
	}
	if is := names[name]; is != "" {
		return is
	}
	fi, err := n.real.Lstat(path.Join(dir, name))
	if err != nil {
		return ""
	}
	all, err := fs.ReadDir(n.real.FS(), dir) // it can have come since
	if err != nil {
		return name
	}
	for _, is := range []func(d fs.DirEntry) bool{
		func(d fs.DirEntry) bool { return d.Name() == name },
		func(d fs.DirEntry) bool { return anycase.Fold(d.Name()) == anycase.Fold(name) },
		func(d fs.DirEntry) bool { other, err := d.Info(); return err == nil && os.SameFile(fi, other) },
	} {
		if i := slices.IndexFunc(all, is); i >= 0 {
			names[name] = all[i].Name()
			return names[name]
		}
	}
	return ""
}

// path returns real as the user's disk has it, as far as it is there, and whether
// all of it is: Src/new.go for SRC/new.go, where it finds Src by SRC.
func (n *diskNames) path(real string) (disk string, there bool) {
	at, parts := ".", strings.Split(real, "/")
	for i, c := range parts {
		name := n.in(at, c)
		if name == "" { // new from here on
			return path.Join(at, path.Join(parts[i:]...)), false
		}
		at = path.Join(at, name)
	}
	return at, true
}

// named returns set by the names that the sandbox has for the files in it, or gets.
//
// Where the disk doesn't tell case apart, git goes on listing Readme.md when the
// user has made README.md of it, and both if nobody told it of the disk
// (core.ignorecase). The sandbox gets the name that the disk has. But what it has
// made keeps the name that it gave: written to src, where the user has Src, it was
// gone from there, to be found in Src.
//
// A Mac's disk also finds é by e with an accent behind it. Which of the two it has
// nobody chose: programs there write the second, git on a Mac lists the first, and
// the git here both. The sandbox gets the one that the repository has.
func (p *Projector) named(set map[string]fileInfo) map[string]fileInfo {
	names, at := p.diskNames(), map[string]string{} // git's names, and the disk's for them
	for f := range set {
		if p.anyCase() || !ascii(f) {
			at[f], _ = names.path(f)
		}
	}
	has := map[string]string{} // what the sandbox calls a file, by where it was on the disk
	if len(at) > 0 {
		for f := range p.byReal {
			has[p.onDisk(f)] = f
		}
	}
	if p.byGit != nil {
		p.gitMoved(set, at, has)
	}
	p.disk, p.gits, p.calls, p.gitHad = map[string]string{}, map[string]string{}, map[string]string{}, nil
	if len(at) == 0 {
		return set
	}
	p.gitHad = set
	forms := gitsForms(set, at)
	out := map[string]fileInfo{}
	for f, info := range set {
		is := cmp.Or(at[f], f)
		name := has[is]
		if name == "" {
			for up := is; up != "."; up = path.Dir(up) {
				name = path.Join(cmp.Or(forms[up], path.Base(up)), name)
			}
		}
		if !out[name].tracked {
			out[name] = info
		}
		if name != is {
			p.disk[name] = is
		}
		if name != f {
			p.calls[f] = name
			if info.tracked {
				p.gits[name] = f
			}
		}
	}
	return out
}

// gitsForms returns, for a path on the disk, what the repository calls its last part, where
// that is more than another case of it. at has the disk's names for git's.
func gitsForms(set map[string]fileInfo, at map[string]string) map[string]string {
	forms := map[string]string{}
	for _, f := range sortedKeys(at) {
		if !set[f].tracked || ascii(f) {
			continue
		}
		as, is := strings.Split(f, "/"), strings.Split(at[f], "/")
		for i := range is {
			if up := path.Join(is[:i+1]...); forms[up] == "" && anycase.Fold(as[i]) != anycase.Fold(is[i]) {
				forms[up] = as[i]
			}
		}
	}
	return forms
}

// gitMoved takes over the names that git has just given files for the sandbox, in case
// only ("git mv Readme.md README.md"). Linux can have done nothing to the file then
// (rename), which git doesn't notice.
func (p *Projector) gitMoved(set map[string]fileInfo, at, has map[string]string) {
	for f, is := range at {
		_, had := p.gitHad[f]
		if was := has[is]; had || !set[f].tracked || is == f || was == "" || was == f {
			continue
		}
		dir, name := path.Dir(is), path.Base(f)
		delete(has, is)
		if path.Base(is) == name || p.rename(dir, path.Base(is), name) == nil {
			at[f] = path.Join(dir, name)
		}
		has[at[f]] = f
	}
}

func ascii(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII })
}

// recase gives the directories that real, a new file of the sandbox's, lies in the
// names that they have there: it has made src of Src. As long as it has files in
// that one too, the user's one directory stays what it is, and so it does if it
// can't be renamed.
func (p *Projector) recase(names *diskNames, real string) {
	at := "."
	for c := range strings.SplitSeq(path.Dir(real), "/") {
		is := names.in(at, c)
		if is == "" {
			return // new from here on
		}
		dir := path.Join(at, is)
		if is != c && anycase.Fold(is) == anycase.Fold(c) && !p.calledSo(dir) {
			if fi, err := p.real.Lstat(dir); err != nil || !fi.IsDir() {
				return // the user's file is in the way
			}
			if p.rename(at, is, c) == nil {
				clear(names.dirs)
				dir = path.Join(at, c)
			}
		}
		at = dir
	}
}

// rename gives what the user has in dir as from the name to, another case of it.
// Where the disk finds one by the other, Linux takes them for two names of one file,
// and does nothing (rename(2)): then it goes by a third.
func (p *Projector) rename(dir, from, to string) error {
	from, new := path.Join(dir, from), path.Join(dir, to)
	err := p.real.Rename(from, new)
	if err != nil || p.diskNames().in(dir, to) == to {
		return err
	}
	by := new + ".renamed"
	if _, err := p.real.Lstat(by); err == nil {
		return fs.ErrExist
	}
	if err = p.real.Rename(from, by); err != nil {
		return err
	}
	if err = p.real.Rename(by, new); err != nil {
		p.real.Rename(by, from)
	}
	return err
}

// calledSo reports whether the sandbox has a file in the user's directory dir, and
// that by its name.
func (p *Projector) calledSo(dir string) bool {
	last := strings.Count(dir, "/")
	for f := range p.byReal {
		if strings.HasPrefix(p.onDisk(f), dir+"/") && strings.Split(f, "/")[last] == path.Base(dir) {
			return true
		}
	}
	return false
}

// lookAnew has Linux ask the user's disk again for what is there by the name f, which
// is git's for a file that was just written by another. Of a folder that a Mac shares
// with a container it remembers for a second what a name led to: git saw no change
// then, and committed the file as it had been, or cut off at its old length. A name
// that is to be made it looks for in any case. (A file is deleted by git's name.)
func (p *Projector) lookAnew(f string) {
	if f == "" {
		return
	}
	if w, err := p.real.OpenFile(f, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil { // the user has just deleted it
		w.Close()
		p.real.Remove(f)
	}
}

// onDisk is the name that the user's disk has for the sandbox's file real.
func (p *Projector) onDisk(real string) string { return cmp.Or(p.disk[real], real) }

// has reports whether the sandbox has the file that the user's disk calls so.
func (p *Projector) has(disk string) bool {
	for f := range p.byReal {
		if p.onDisk(f) == disk {
			return true
		}
	}
	return false
}

// errOneName says why a file that the sandbox made beside another isn't on the
// user's disk.
var errOneName = errors.New("your disk takes its name for that of another file, which it has already")
