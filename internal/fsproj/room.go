package fsproj

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"syscall"

	"redactproxy/internal/alarm"
)

// A file can become a directory of the same name, foo then foo/index, and a
// directory a file. Either side can do that, or make something where the other
// one just did. What was there has to go first, but nothing that the sandbox
// wrote goes without a copy, and nothing at all that it can't see.

// room makes room in the projection for e, a file of the real side's. What the
// sandbox has in its place is set aside: a file, a directory of files, or a file
// where e's directory has to be.
func (p *Projector) room(e *entry) error {
	f := e.proj
	fi, err := p.proj.Lstat(f)
	for errors.Is(err, syscall.ENOTDIR) {
		f = path.Dir(f)
		fi, err = p.proj.Lstat(f)
	}
	switch {
	case err != nil:
		return unlessGone(notShown, err)
	case fi.Mode()&fs.ModeSymlink != 0:
		return p.proj.RemoveAll(f)
	case !fi.IsDir() && p.byProj[f] != nil && p.byProj[f].real == e.real:
		return nil // what the sandbox has of it
	}
	first, n := "", 0
	aside := func(f string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && (gitName(d.Name()) || skipDirs[d.Name()]):
			return fs.SkipDir // what tools put there
		case !d.Type().IsRegular():
			return nil
		case p.byProj[f] != nil:
			return p.realGone(p.byProj[f])
		}
		b, err := p.proj.ReadFile(f)
		if err != nil {
			return err
		}
		if b = p.unstandin(&entry{}, b); len(b) == 0 || f == e.proj && bytes.Equal(b, e.file(e.p0)) {
			return nil // it wrote nothing, or the same
		}
		if n++; n == 1 {
			first = f
		}
		_, err = p.keep("conflicts", path.Join(p.cfg.Name, f), b)
		return err
	}
	if err := fs.WalkDir(p.proj.FS(), f, aside); err != nil {
		return staysUndone(notKept, err)
	}
	if n > 0 {
		p.notice("both sides made a file here: the real one was kept, the sandbox's is in the state directory", first, func(ev *alarm.Event) {
			if n > 1 {
				ev.Detail = fmt.Sprintf("and %d more files", n-1)
			}
		})
	}
	return p.proj.RemoveAll(f)
}

// makeWay removes the real directory dir, in whose place the sandbox has a file,
// if there is no file in it any more. The sandbox can't see all there are.
func (p *Projector) makeWay(dir string) error {
	var dirs []string
	err := fs.WalkDir(p.real.FS(), dir, func(f string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			return syscall.ENOTEMPTY
		}
		dirs = append(dirs, f)
		return err
	})
	for i := len(dirs) - 1; i >= 0 && err == nil; i-- {
		err = p.real.Remove(dirs[i])
	}
	return err
}
