package fsproj

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
)

// keptDirs hold the packages that the sandbox installed for the project,
// most of them from the network. They stay for the next launch, which would
// have to fetch them all again. Like the rest of skipDirs they are the
// sandbox's own: nothing here reads them, and nothing goes from them into
// the workspace.
var keptDirs = map[string]bool{"node_modules": true, ".pnpm-store": true, ".venv": true, "venv": true}

// empty empties the projection but for the keptDirs in it, each where the
// workspace has a directory around it. One that a file of the workspace
// belongs into goes too: the others in it may be of another time. set are
// the files that will be projected. What the session before left to this one
// stays as well.
func (p *Projector) empty(set map[string]fileInfo) error {
	p.kept = nil
	p.proj.Chmod(".", 0o755)
	dirs := dirsOf(set)
	maps.Copy(dirs, dirsOf(p.left))
	_, err := p.wipe(p.proj, ".", set, dirs)
	return err
}

// wipe empties one directory of the workspace's, which r is, and reports
// whether it holds any that is kept.
func (p *Projector) wipe(r *os.Root, dir string, set map[string]fileInfo, dirs map[string]bool) (left bool, err error) {
	in, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return false, err
	}
	for _, d := range in {
		f := path.Join(dir, d.Name())
		_, file := set[f]
		if d.IsDir() && keptDirs[d.Name()] && !file && !dirs[f] {
			p.kept = append(p.kept, f)
			left = true
			continue
		}
		if _, ok := p.left[f]; ok && d.Type().IsRegular() {
			left = true
			continue
		}
		if d.IsDir() && dirs[f] {
			r.Chmod(d.Name(), 0o755)
			sub, err := r.OpenRoot(d.Name())
			if err != nil {
				return false, err
			}
			more, err := p.wipe(sub, f, set, dirs)
			sub.Close()
			if err != nil {
				return false, err
			}
			if more {
				left = true
				continue
			}
		}
		if err := removeAll(r, d.Name()); err != nil {
			return false, err
		}
	}
	return left, nil
}

// dropStray removes the kept directories that stand alone, once all is
// projected: what is around them is projected by another name, because its
// own has something to hide, or is not projected at all.
func (p *Projector) dropStray() error {
	dirs := dirsOf(p.byProj)
	for _, f := range p.kept {
		if d := path.Dir(f); d != "." && !dirs[d] {
			if err := removeAll(p.proj, f); err != nil {
				return err
			}
			p.unproject(f)
		}
	}
	return nil
}

// dirsOf returns the directories that files are in.
func dirsOf[T any](files map[string]T) map[string]bool {
	dirs := map[string]bool{}
	for f := range files {
		for d := path.Dir(f); d != "." && !dirs[d]; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	return dirs
}

// removeAll removes f, though the sandbox may have made directories in it
// read-only, as Go does with the modules it fetches.
func removeAll(r *os.Root, f string) error {
	err := r.RemoveAll(f)
	if errors.Is(err, fs.ErrPermission) {
		writable(r, f)
		err = r.RemoveAll(f)
	}
	return err
}

func writable(r *os.Root, dir string) {
	r.Chmod(dir, 0o755)
	sub, err := r.OpenRoot(dir)
	if err != nil {
		return
	}
	defer sub.Close()
	in, _ := fs.ReadDir(sub.FS(), ".")
	for _, d := range in {
		if d.IsDir() {
			writable(sub, d.Name())
		}
	}
}
