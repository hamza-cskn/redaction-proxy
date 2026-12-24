package fsproj

import (
	"context"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// CleanOwn is the part of "git clean -X" that concerns the sandbox: it removes from the
// projection the files that git ignores and that the sandbox made. The user's disk has none
// of them. A file that is the user's as well stays, and so does a repository that the
// sandbox made. paths are names in the projection, none for all of it; dirs, whether whole
// ignored folders go too, where no path is given. It returns what it removed as git prints
// it, or would with dry.
func (p *Projector) CleanOwn(ctx context.Context, paths []string, dirs, dry bool) (removed []string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	own := map[string]bool{} // folders with something in them that stays in the sandbox
	for f := range p.local {
		for d := path.Dir(f); d != "." && !own[d]; d = path.Dir(d) {
			own[d] = true
		}
	}
	ignored := func(f, end string) (bool, error) {
		real, ok := p.realName(f)
		if !ok {
			return false, nil
		}
		return p.ignored(ctx, real+end)
	}
	below := func(f, dir string) bool { return dir == "." || f == dir || strings.HasPrefix(f, dir+"/") }
	in := func(f string) bool {
		return len(paths) == 0 || slices.ContainsFunc(paths, func(at string) bool { return below(f, at) })
	}
	var found, folders []string
	top, said := "\x00", "\x00" // the ignored folder that the walk is in, and the last one in removed
	// From the top on, and no link is followed: behind one could be a folder of the user's.
	err = fs.WalkDir(p.proj.FS(), ".", func(f string, d fs.DirEntry, err error) error {
		if err != nil || f == "." {
			return nil
		}
		if d.IsDir() {
			_, none := p.proj.Lstat(f + "/.git")
			if gitName(d.Name()) || none == nil || !in(f) && !slices.ContainsFunc(paths, func(at string) bool { return below(at, f) }) {
				return fs.SkipDir
			}
			if !below(f, top) && (own[f] || p.skips(d.Name())) {
				if is, err := ignored(f, "/"); err != nil {
					return err
				} else if is && !dirs && len(paths) == 0 {
					return fs.SkipDir
				} else if is {
					top = f
				}
			}
			if in(f) && below(f, top) {
				if folders = append(folders, f); !below(f, said) {
					removed, said = append(removed, f+"/"), f
				}
			}
			return nil
		}
		if !in(f) {
			return nil
		}
		if !below(f, top) {
			if !p.local[f] {
				return nil
			}
			if is, err := ignored(f, ""); err != nil || !is {
				return err
			}
		}
		if p.byProj[f] == nil {
			if found = append(found, f); !below(f, said) {
				removed = append(removed, f)
			}
		}
		return nil
	})
	if err != nil || dry {
		return removed, err
	}
	slices.Reverse(folders)
	for _, f := range append(found, folders...) { // a folder with a file of the user's stays
		if p.proj.Remove(f) == nil {
			delete(p.local, f)
		}
	}
	return removed, nil
}
