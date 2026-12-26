package fsproj

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"redactproxy/internal/statedir"
)

// workspaceSet lists the real paths to project: what is listed, without the
// proxy's own directories (internal/statedir). The launcher refuses a
// workspace that holds one; this is for what it can't see, a directory git
// tracks where it doesn't look, or one that comes while the sandbox runs.
//
// Only a path that is new here is looked at: a directory becomes one of the
// proxy's own by a file that wasn't in it before.
func (p *Projector) workspaceSet(ctx context.Context) (map[string]fileInfo, error) {
	set, err := p.listed(ctx)
	if err != nil {
		return nil, err
	}
	set = p.named(set)
	root := p.real.FS()
	own := slices.DeleteFunc(p.own, func(d string) bool { return statedir.Holds(root, d) != d && !statedir.Unread(root, d) }) // moved away
	looked := map[string]bool{}
	for f := range set {
		if p.byReal[f] != nil {
			continue
		}
		dir := path.Dir(f)
		if key := strings.EqualFold(path.Base(f), statedir.KeyFile); looked[dir] && !key {
			continue
		} else if !key {
			looked[dir] = true
			f = dir
		}
		if d := statedir.Holds(root, f); d != "" && !slices.Contains(own, d) {
			own = append(own, d)
		}
	}
	p.own = own
	if len(own) > 0 {
		for f := range set {
			if p.inOwn(f) {
				delete(set, f)
			}
		}
	}
	return set, nil
}

// inOwn reports whether f is, or lies in, one of the proxy's own directories
// the last listing found.
func (p *Projector) inOwn(f string) bool {
	return slices.ContainsFunc(p.own, func(d string) bool { return d == "." || f == d || strings.HasPrefix(f, d+"/") })
}

// Own says which of the proxy's own directories the workspace holds, as an
// error; nil when there is none. Nothing of it is projected, but git would
// show it: what runs git asks here first.
func (p *Projector) Own() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.own) == 0 {
		return nil
	}
	return fmt.Errorf("%s is redactproxy's own (its store and keys) and may not lie in the workspace: move it out of there", p.shown(slices.Min(p.own)))
}

// barred reports whether nothing may be written at the real path: it lies in
// a .git (inGit), or in one of the proxy's own directories, whose settings
// the next launch would read.
func (p *Projector) barred(real string) bool {
	return p.inGit(real) || statedir.Holds(p.real.FS(), path.Dir(real)) != ""
}

// hostMode is the mode a file of the sandbox's gets on the host: what the
// sandbox adds, only the user may write. A process in there may run with no
// umask at all. had is the real file's mode: what it lets already stays.
func hostMode(sandbox, had fs.FileMode) fs.FileMode { return sandbox &^ (0o022 &^ had) }
