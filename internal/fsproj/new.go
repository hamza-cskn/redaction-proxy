package fsproj

import (
	"context"
	"io/fs"
	"maps"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// sandboxNew writes back files the sandbox created, where the workspace
// would show them: not in .git, not in an ignored path (unless a secret file).
func (p *Projector) sandboxNew(ctx context.Context) error {
	var fresh []string
	err := fs.WalkDir(p.proj.FS(), ".", func(f string, d fs.DirEntry, err error) error {
		if err != nil || f == "." {
			return nil
		}
		if d.IsDir() {
			if gitName(d.Name()) || p.skips(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if p.byProj[f] == nil && !p.local[f] && d.Type().IsRegular() {
			fresh = append(fresh, f)
		}
		return nil
	})
	if err != nil {
		return err
	}
	names := p.diskNames()
	for _, f := range fresh {
		real, ok := f, false
		err := alone(func() error { real, ok = p.realName(f); return nil })
		if err == nil && ok {
			err = alone(func() error { return p.takeNew(ctx, names, f, real) })
		} else if err == nil {
			p.local[f] = true
		}
		if err != nil {
			p.fails(notWritten, real, err) // the others can be written all the same
			if p.waiting[f] == nil {
				p.waiting[f] = &entry{real: real, proj: f}
			}
		}
	}
	maps.DeleteFunc(p.waiting, func(f string, _ *entry) bool {
		_, err := p.proj.Lstat(f)
		return p.byProj[f] != nil || p.local[f] || isGone(err)
	})
	return nil
}

// takeNew writes f, a file that the sandbox created, to the real disk as real.
func (p *Projector) takeNew(ctx context.Context, names *diskNames, f, real string) error {
	if may, err := p.mayTake(ctx, names, f, real); !may {
		return err
	}
	pfi, err := p.proj.Lstat(f)
	if err != nil {
		return unlessGone(notRead, err)
	}
	b, err := p.proj.ReadFile(f)
	if err != nil {
		return unlessGone(notRead, err)
	}
	e := &entry{real: real, proj: f, kind: kindText, mode: hostMode(pfi.Mode().Perm(), 0), secret: scrub.SecretFile(real),
		holders: map[string]bool{}, written: map[string]map[string]bool{}, cuts: p.deleted[f]}
	if w := p.waiting[f]; w != nil {
		e.waitKey, e.waitFrom = w.waitKey, w.waitFrom
		delete(p.waiting, f)
	}
	p.recase(names, real)
	p.disk[real], _ = names.path(real)
	p.byReal[real], p.byProj[f] = e, e
	write := func() error {
		return p.search("/"+f, pfi, notTakenYet, func() error { return p.writeBack(e, p.unstandin(e, b), pfi) })
	}
	err = write()
	if err == nil && e.r0 == nil && e.cuts != nil {
		e.cuts = nil // the text behind them would show: they stay cuts, as in any new file
		err = write()
	}
	if e.r0 != nil {
		return err
	}
	// Refused: tried again when it changes. Failed, or not finished: in the next
	// pass, as a new file. It is no known one until it is on the real disk: that
	// would be gone there.
	p.forget(e)
	if err != nil {
		p.waiting[f] = e
	}
	if p.waiting[f] == nil {
		p.local[f] = true
	}
	return err
}

// mayTake reports whether the real disk can have the sandbox's new file f as real, and
// makes way for it. If not, f stays in the sandbox (local), or the next pass asks again.
func (p *Projector) mayTake(ctx context.Context, names *diskNames, f, real string) (bool, error) {
	if p.byReal[real] != nil {
		return false, nil // projected under another name meanwhile
	}
	if p.barred(real) {
		p.local[f] = true
		p.notice("a file the sandbox created would land in .git, in the proxy's own directory or behind a link; not written", real)
		return false, nil
	}
	disk, there := names.path(real)
	if ignored, err := p.ignored(ctx, disk); err != nil {
		return false, err
	} else if ignored && !scrub.SecretFile(real) && !p.let(real) {
		p.local[f] = true
		return false, nil
	} else if ignored {
		p.ignores(real)
	}
	fi, err := p.real.Lstat(real)
	if !there || err != nil {
		return true, nil
	}
	if fi.IsDir() {
		err := p.makeWay(real)
		return err == nil, err
	}
	if p.has(disk) {
		return false, staysUndone(notWritten, errOneName) // it goes there once the sandbox has deleted that one
	}
	if _, failed := p.undone[real]; !failed { // or it isn't projected yet
		p.local[f] = true
		p.notice("a file the sandbox created exists on the real side but isn't projected; not written", real)
	}
	return false, nil
}

// realName resolves the markers in a projected name, for a file the sandbox
// created: identifiers the repository holds resolve; a name with any other
// marker stays in the sandbox.
func (p *Projector) realName(proj string) (string, bool) {
	proj, _, _, said := p.mask(&entry{real: proj}, proj, nil) // a value in clear: as its marker, or as it was typed
	stays := func() (string, bool) {
		p.tellMasked(detailed(said, "the file stays in the sandbox"), nil)
		p.notice("a file name with a marker that isn't put back in names stays in the sandbox", "")
		return "", false
	}
	type value struct {
		store.Entry
		s, e int // where it is in the real name
	}
	var put []value
	var b strings.Builder
	last := 0
	for _, m := range standin.FindAll(p.cfg.Store, proj) {
		ent, ok := p.cfg.Store.InScope(m.ID)
		if !ok || ent.Type != m.Type {
			continue
		}
		if !p.inRepo(ent) || strings.ContainsAny(ent.Value, "/\x00") {
			return stays()
		}
		b.WriteString(proj[last:m.Start])
		s := b.Len()
		b.WriteString(standin.Spelled(proj[m.Start:m.End], ent.Value))
		put = append(put, value{ent, s, b.Len()})
		last = m.End
	}
	b.WriteString(proj[last:])
	for _, v := range put {
		if !v.Stale && !detect.MatchedAt(v.Entry, b.String(), v.s, v.e) {
			return stays() // the sandbox would see it in the name
		}
	}
	p.tellMasked(detailed(said, "the file has the name that the sandbox gave it: the project has the value there already"), nil)
	return b.String(), true
}

// detailed is said, what mask says of a name, with what became of the file.
func detailed(said []alarm.Event, detail string) []alarm.Event {
	for i := range said {
		if said[i].Detail == "" {
			said[i].Detail = detail
		}
	}
	return said
}

// Stays reports whether what the sandbox makes in the folder dir of the projection is
// its own: git ignores the folder, or the user gets nothing of it for its name. Only a
// secret file goes to the user from there (takeNew).
func (p *Projector) Stays(ctx context.Context, dir string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	real, ok := p.realName(dir)
	if !ok || hasGitDir(real) {
		return true, nil
	}
	return p.ignored(ctx, real+"/") // needn't be there yet: this says that it is a folder
}
