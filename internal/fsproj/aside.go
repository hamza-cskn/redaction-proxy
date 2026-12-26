package fsproj

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"syscall"
	"time"
)

const bothChanged = "both sides changed the file: the real one was kept, the sandbox's is in the state directory"

// conflict: the sandbox's version of the file, p1, can't be taken; why says
// it to the user. The real side wins; p1 is kept in the state directory.
func (p *Projector) conflict(e *entry, p1 []byte, why string) error {
	if err := p.setAside(e, p1, why); err != nil {
		return err
	}
	return p.reproject(e)
}

// setAside keeps p1, the sandbox's version of e, in the state directory, and
// tells the user why. If that fails nothing may be done to the sandbox's file.
func (p *Projector) setAside(e *entry, p1 []byte, why string) error {
	if err := p.keepAside(e.proj, string(e.p0), p1); err != nil {
		return staysUndone(notKept, err)
	}
	p.notice(why, e.real)
	return nil
}

// keepAside keeps b, the sandbox's version of the file f, of which it had was, for the
// user. An address that they take from there is the sandbox's word still.
func (p *Projector) keepAside(f, was string, b []byte) error {
	text, _, _ := readText(b)
	p.hostsBySandbox(f, was, text)
	_, err := p.keep("conflicts", path.Join(p.cfg.Name, f), b)
	return err
}

// keep writes b to dir in the state directory, as what the file f was just
// now, and returns where. It writes over nothing there: of two versions of f in
// one second, the second goes to a directory of its own.
func (p *Projector) keep(dir, f string, b []byte) (string, error) {
	top := path.Join(p.cfg.State, dir)
	if err := os.MkdirAll(top, 0o700); err != nil {
		return "", err
	}
	now := path.Join(top, time.Now().UTC().Format("20060102T150405"))
	for n, at := 2, now; ; n, at = n+1, fmt.Sprintf("%s-%d", now, n) {
		dst := path.Join(at, f)
		err := os.MkdirAll(path.Dir(dst), 0o700)
		var w *os.File
		if err == nil {
			w, err = os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		}
		switch {
		case errors.Is(err, fs.ErrExist), errors.Is(err, syscall.ENOTDIR): // f, or a directory of it, was a file
			continue
		case err == nil:
			_, err = w.Write(b)
			if err = errors.Join(err, w.Close()); err == nil {
				return dst, nil
			}
		}
		p.unkeep(dst, top) // half a copy is none
		return "", err
	}
}

// unkeep removes a copy that keep made below top, or began to make.
func (p *Projector) unkeep(dst, top string) {
	for at := dst; at != top && (os.Remove(at) == nil || at == dst); at = path.Dir(at) {
	}
}

// trash moves a real file the sandbox deleted into the state directory.
func (p *Projector) trash(e *entry) error {
	b, err := p.real.ReadFile(e.real)
	var kept string
	if err == nil {
		kept, err = p.keep("trash", p.shown(e.real), b)
	}
	if err != nil && e.kind != kindLink {
		return staysUndone(notDeleted, err)
	}
	if e.kind != kindLink {
		if newer, err := p.newer(e); newer || err != nil {
			return staysUndone(notDeleted, err) // the next pass shows it to the sandbox again
		}
	}
	if err := p.real.Remove(cmp.Or(p.gits[e.real], e.real)); err != nil { // by git's name, see lookAnew
		if kept != "" {
			p.unkeep(kept, path.Join(p.cfg.State, "trash")) // each pass would make one more
		}
		return staysUndone(notDeleted, err)
	}
	p.forget(e)
	if len(e.cuts) > 0 {
		p.deleted[e.proj] = e.cuts
	}
	if len(e.hidden(string(e.p0))) > 0 {
		p.notice("a file with text the sandbox can't see was deleted: it is in the state directory's trash", e.real)
	}
	p.cfg.Log.Info("deleted by the sandbox; kept in the state directory's trash", "path", p.shown(e.real))
	return nil
}

// realGone: the real file was deleted. Its projection goes too.
func (p *Projector) realGone(e *entry) error {
	if pfi, err := p.proj.Lstat(e.proj); err == nil && !e.pKey.is(pfi) && !pfi.IsDir() {
		b, err := p.proj.ReadFile(e.proj)
		if err != nil {
			return staysUndone(notRead, err)
		}
		if !bytes.Equal(p.unstandin(e, b), e.file(e.p0)) {
			if err := p.setAside(e, b, bothChanged); err != nil {
				return err
			}
		}
	}
	p.proj.Remove(e.proj)
	p.forget(e)
	return nil
}
