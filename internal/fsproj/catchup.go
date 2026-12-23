package fsproj

import (
	"bytes"
	"path"
	"slices"
	"strings"

	"redactproxy/internal/detect"
)

// maxLooks is how often CatchUp goes through the files. Each look finds what
// the one before it taught, and one or two do in nearly every workspace. Nine
// is the most seen, in one where the rules took thousands of names and pieces
// for secrets. A bound that is met costs the sandbox files that a workspace
// has, so it is well above that.
var maxLooks = 16

// CatchUp hides what is known now and was not yet when a file was projected:
// what a file after it taught, or one of another of the trees ps, which
// share a store. Only a file with such a value in it is projected again, as
// the next launch would (detect.Later says why that is enough). That can
// teach new values itself, so it goes on until a look teaches nothing. A
// file that has one all the same after maxLooks is withheld.
//
// It is for the time before the sandbox starts: afterwards Sync does it.
func CatchUp(ps ...*Projector) error {
	for look := 1; ; look++ {
		more := false
		for _, p := range ps {
			learned, err := p.lookAgain(look > maxLooks)
			if err != nil {
				return err
			}
			more = more || learned
		}
		if !more {
			break
		}
	}
	for _, p := range ps {
		p.version = p.cfg.Store.Version()
		if err := p.dropStray(); err != nil {
			return err
		}
	}
	return nil
}

// lookAgain projects the files again that hold a value learned since they
// were projected, or withholds them. It reports whether the store learned
// more. One that a reader fails on now goes: it may have such a value in clear.
func (p *Projector) lookAgain(withhold bool) (bool, error) {
	later, files := p.cfg.Engine.Later(), sortedKeys(p.byReal)
	defer p.step("checking %s again", len(files), len(files))
	for i, f := range files {
		p.step("checking %s again", i, len(files))
		e := p.byReal[f]
		if err := alone(func() error { return p.lookAt(e, later, withhold) }); unsearched(err) {
			p.hide(e, err)
		} else if err != nil {
			return false, err
		}
		if why := p.Withheld[f]; why != "" {
			p.cfg.Log.Info("not projected", "path", f, "reason", why)
		}
	}
	return p.cfg.Store.Version() != later.Version, nil
}

func (p *Projector) lookAt(e *entry, later *detect.Later, withhold bool) error {
	switch {
	case !p.holdsLater(e, later):
		e.seen = later.Version
	case withhold:
		p.unproject(e.proj)
		p.forget(e)
		p.Withheld[e.real] = "it still had a value found after it was projected; the next launch knows it"
	default:
		old := e.proj
		if err := p.reproject(e); err != nil {
			return err
		}
		if ne := p.byReal[e.real]; ne == nil || ne.proj != old { // withheld now, or under another name
			p.unproject(old)
		}
	}
	return nil
}

// holdsLater reports whether e has a value in it that was learned since it
// was projected: in its content, its link's target or its name.
func (p *Projector) holdsLater(e *entry, later *detect.Later) bool {
	switch e.kind {
	case kindBinary:
		if later.InBytes(e.r0, e.seen) {
			return true
		}
	case kindLink:
		if later.In(string(e.r0), detect.ProfileDefault, e.seen) {
			return true
		}
	default:
		if later.In(string(e.r0), p.profile(e.real), e.seen) {
			return true
		}
		if raw := e.file(e.r0); !bytes.Equal(raw, e.r0) && later.InBytes(raw, e.seen) {
			return true // in a line that isn't in the file's encoding (inTheOpen)
		}
	}
	return slices.ContainsFunc(strings.Split(e.real, "/"), func(name string) bool {
		return later.In(name, detect.ProfileDefault, e.seen)
	})
}

// unproject removes a file from the projection, and the directories it
// leaves empty: a directory's name may be what has to go.
func (p *Projector) unproject(proj string) {
	if _, ok := p.left[proj]; p.first && ok {
		return // it may be the only copy of what the sandbox wrote (takeLeft)
	}
	p.proj.Remove(proj)
	for d := path.Dir(proj); d != "." && p.proj.Remove(d) == nil; d = path.Dir(d) {
	}
}
