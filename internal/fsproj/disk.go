package fsproj

import (
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"redactproxy/internal/anycase"
)

// The user's folder can be on a disk that takes Src and src for one name, as
// those of macOS and of Windows do; the projection never is. So what the sandbox
// makes by a new name can be a file, or lie in a directory, that the user has by
// another. Where it may not go is asked by the name that the disk has.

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

// in returns the name that the directory dir has for what the disk finds in it by
// name: in another case, with its accents in the other form of Unicode, by a short
// name of Windows'. "" if there is nothing.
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
	all, _ := fs.ReadDir(n.real.FS(), dir) // it can have come since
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
	return name
}

// path returns real as the user's disk has it, as far as it is there:
// Src/new.go for SRC/new.go.
func (n *diskNames) path(real string) string {
	at, parts := ".", strings.Split(real, "/")
	for i, c := range parts {
		name := n.in(at, c)
		if name == "" { // new from here on
			return path.Join(at, path.Join(parts[i:]...))
		}
		at = path.Join(at, name)
	}
	return at
}
