package fsproj

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"redactproxy/internal/alarm"
)

// What the sandbox wrote and nobody could take yet is in the projection alone:
// the disk is full, or the change waits until it is finished. The next launch
// makes the projection anew. So each pass writes down which files these are, and
// what the user's files were then. The launch leaves them where they are, and its
// first pass takes them, as it takes any change of the sandbox's. A file that the
// user changed or deleted since then is the user's: the sandbox's is set aside.
// If nobody could write that down, the last pass didn't get through, or the proxy
// ended before the sandbox did (DoubtIn), any file may be such a one: each that isn't
// what the user's is now is set aside.

// leftover is what the list says of a file in the projection.
type leftover struct {
	Was string `json:"was,omitempty"` // the store's ID of what the user's file was; none: there was no such file
	Why string `json:"why,omitempty"` // it couldn't be written; none: it wasn't finished
}

const (
	leftDir, leftList = "left", "list.json"
	// leftRoom is what the list takes on the disk from the start on. It is written
	// over in place: when it counts, there may be no room for a new one.
	leftRoom = 64 << 10
	// unknown is what the user's file was if the list is lost.
	unknown = "?"
)

const (
	arrivedLate = "a file of the sandbox's that could not be written before is in the project now"
	goneSince   = "a file that the sandbox changed in the session before is gone or withheld now: the sandbox's version is in the state directory"
	otherNow    = "the session before didn't end as it should, and a file that the sandbox had isn't the same as yours now: the sandbox's version is in the state directory"
	lostSince   = "a file of the sandbox's that could not be written in the session before is lost: the volume it was in is gone"
)

// Unwritten is what the sandbox wrote and the project doesn't have yet.
type Unwritten struct {
	// Files are the names, as the sandbox knows them, and why; "": it wasn't
	// finished.
	Files map[string]string `json:"files"`
	// Kept: it is written down, and the next launch takes them. If not, these may
	// not be all, and the next launch can only set aside what differs.
	Kept bool `json:"kept"`
}

// Unwritten looks at both sides once more, and says what can't be written: not
// what isn't finished yet.
func (p *Projector) Unwritten(ctx context.Context) Unwritten {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sync(ctx)
	u := Unwritten{Files: map[string]string{}, Kept: p.leftErr == nil}
	for f, l := range p.leftNow() {
		if l.Why != "" {
			u.Files[path.Join(p.cfg.Name, f)] = l.Why
		}
	}
	return u
}

// LeftIn reads in a state directory what the last session left to the next one:
// once the proxy has stopped.
func LeftIn(state string) Unwritten {
	u := Unwritten{Files: map[string]string{}, Kept: true}
	top := filepath.Join(state, leftDir)
	filepath.WalkDir(top, func(at string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != leftList {
			return nil
		}
		var left map[string]leftover
		if b, err := os.ReadFile(at); err != nil || json.Unmarshal(b, &left) != nil {
			u.Kept = false
			return nil
		}
		root, _ := filepath.Rel(top, filepath.Dir(at))
		for f, l := range left {
			u.Files[path.Join(filepath.ToSlash(root), f)] = l.Why
		}
		return nil
	})
	return u
}

// was says what a file of the user's was.
func (p *Projector) was(e *entry) string {
	if e.r0 == nil {
		return ""
	}
	return p.cfg.Store.ID(string(e.file(e.r0)))
}

func (p *Projector) leftFile() string {
	return path.Join(p.cfg.State, leftDir, p.cfg.Name, leftList)
}

// leftNow is what the last pass left in the projection.
func (p *Projector) leftNow() map[string]leftover {
	left := map[string]leftover{}
	note := func(f string, e *entry) { left[f] = leftover{Was: p.was(e), Why: p.undoneBefore[e.real][1]} }
	alone := []string{notWritten, notTakenYet, notKept, notRead}
	for real, why := range p.undoneBefore {
		if e := p.byReal[real]; e != nil && slices.Contains(alone, why[0]) {
			note(e.proj, e)
		}
	}
	for f, e := range p.unfinished {
		note(f, e)
	}
	for f, e := range p.waiting {
		note(f, e)
	}
	return left
}

// noteLeft writes it down after a pass. One that didn't get through (err) knows
// only a part.
func (p *Projector) noteLeft(err error) {
	if err != nil {
		p.doubt(err)
		return
	}
	left := p.leftNow()
	if p.left != nil && p.leftErr == nil && maps.Equal(left, p.left) {
		return
	}
	if err = p.writeLeft(left); err != nil && p.leftErr == nil {
		p.cfg.Log.Error("what the sandbox alone has can't be written down", "files", len(left), "err", err)
	}
	p.left, p.leftErr = left, err
}

// doubt breaks the list until a pass gets through.
func (p *Projector) doubt(why error) {
	breakList(p.leftFile())
	p.leftErr = why
}

// breakList does it in place: the next launch reads a broken list as one that is
// lost.
func breakList(at string) {
	if f, err := os.OpenFile(at, os.O_WRONLY, 0); err == nil {
		f.WriteAt([]byte("?"), 0)
		f.Close()
	}
}

// DoubtIn breaks the lists in a state directory whose proxy ended by itself: the
// sandbox wrote on after the last pass, and nobody knows what.
func DoubtIn(state string) {
	filepath.WalkDir(filepath.Join(state, leftDir), func(at string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == leftList {
			breakList(at)
		}
		return nil
	})
}

// writeLeft writes the list over the one that is there. A disk that never writes
// in place has none in the way, but may take a small one. If neither can be, the
// list is empty, which is a broken one: that of an earlier pass would have the
// next launch delete what it doesn't name.
func (p *Projector) writeLeft(left map[string]leftover) error {
	b, err := json.Marshal(left)
	if err != nil {
		return err
	}
	at := p.leftFile()
	if err := os.MkdirAll(path.Dir(at), 0o700); err != nil {
		return err
	}
	padded := append(b, bytes.Repeat([]byte(" "), max(0, leftRoom-len(b)))...)
	if fi, err := os.Stat(at); err == nil && fi.Size() >= int64(len(padded)) {
		if f, err := os.OpenFile(at, os.O_WRONLY, 0); err == nil {
			_, err = f.Write(append(padded, bytes.Repeat([]byte(" "), int(fi.Size())-len(padded))...))
			if errors.Join(err, f.Close()) == nil {
				return nil
			}
		}
	}
	tmp := at + ".tmp"
	if err = os.WriteFile(tmp, padded, 0o600); err != nil {
		err = os.WriteFile(tmp, b, 0o600)
	}
	if err == nil {
		err = os.Rename(tmp, at)
	}
	if err != nil {
		os.Remove(tmp)
		if os.Truncate(at, 0) != nil {
			os.Remove(at)
		}
	}
	return err
}

// readLeft reads the list of the session before. The first has none, and makes
// it at once: a session without it could lose what the sandbox writes. If it is
// lost or broken, each file in the projection may be left.
func (p *Projector) readLeft(set map[string]fileInfo) error {
	b, err := os.ReadFile(p.leftFile())
	if err == nil {
		err = json.Unmarshal(b, &p.left)
	}
	if err == nil {
		for f, l := range p.left {
			if _, err := p.proj.Lstat(f); !isGone(err) {
				continue
			} else if l.Why != "" && len(p.files()) == 0 { // a new volume
				p.aside[f] = lostSince
			}
			delete(p.left, f)
		}
		return nil
	}
	p.left = nil
	if _, no := os.Stat(path.Dir(p.leftFile())); isGone(no) {
		if err := p.writeLeft(map[string]leftover{}); err != nil {
			return fmt.Errorf("the state directory takes no list of what the sandbox alone has: %w", err)
		}
		return nil
	}
	p.cfg.Log.Error("what the sandbox alone had is not known", "err", err)
	p.left = map[string]leftover{}
	for f := range p.files() {
		p.left[f] = leftover{Was: unknown}
	}
	for f := range set { // some have what tools put there in their project too
		if fi, err := p.proj.Lstat(f); err == nil && fi.Mode().IsRegular() {
			p.left[f] = leftover{Was: unknown}
		}
	}
	return nil
}

// files are the files in the projection, except those that tools put there, and
// what is in a .git.
func (p *Projector) files() map[string]bool {
	out := map[string]bool{}
	fs.WalkDir(p.proj.FS(), ".", func(f string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
		case d.IsDir() && (gitName(d.Name()) || p.skips(d.Name())):
			return fs.SkipDir
		case d.Type().IsRegular():
			out[f] = true
		}
		return nil
	})
	return out
}

// isLeft reports whether the projection's file e is the sandbox's version of the
// real file as it still is, to be taken by the next pass.
func (p *Projector) isLeft(e *entry) bool {
	if l, ok := p.left[e.proj]; !p.first || !ok || l.Was != p.was(e) {
		return false
	}
	fi, err := p.proj.Lstat(e.proj)
	return err == nil && fi.Mode().IsRegular()
}

// tellAside tells the user that files were set aside, and why. Initial does it at
// its end, for all that were.
func (p *Projector) tellAside(why string, files ...string) {
	if !p.first {
		p.tellAll(why, files)
		return
	}
	for _, f := range files {
		if p.aside[f] = why; p.left[f].Was == unknown {
			p.aside[f] = otherNow
		}
	}
}

// takeLeft takes what the session before left, now that the rest is there.
func (p *Projector) takeLeft(ctx context.Context) error {
	left := p.left
	for _, f := range sortedKeys(left) {
		fi, err := p.proj.Lstat(f)
		switch {
		case p.aside[f] != "" || isGone(err):
			continue
		case left[f].Was == "" || p.byProj[f] != nil || err == nil && !fi.Mode().IsRegular():
			continue // the pass takes it
		}
		b, err := p.readLast(f)
		if err == nil {
			_, err = p.keep("conflicts", path.Join(p.cfg.Name, f), p.unstandin(&entry{}, b))
		}
		if err != nil {
			return p.cantSetAside(f, err)
		}
		p.tellAside(goneSince, f)
		if err := p.proj.RemoveAll(f); err != nil {
			return err
		}
	}
	p.first = false
	for _, why := range []string{lostSince, bothMade, goneSince, otherNow} {
		p.tellAll(why, slices.DeleteFunc(sortedKeys(p.aside), func(f string) bool { return p.aside[f] != why }))
	}
	if p.aside = nil; len(left) == 0 {
		p.noteLeft(nil)
		return nil
	}
	defer func(quiet time.Duration) { p.quiet = quiet }(p.quiet)
	p.quiet = 0 // the sandbox isn't running
	p.cfg.Store.SandboxWrites()
	if err := p.sync(ctx); err != nil {
		p.cfg.Log.Error("sync failed", "err", err)
	}
	return nil
}

// readLast reads what the sandbox wrote, before it goes: also a file that the
// sandbox forbids to read. It is this user's too.
func (p *Projector) readLast(f string) ([]byte, error) {
	b, err := p.proj.ReadFile(f)
	if errors.Is(err, fs.ErrPermission) && p.proj.Chmod(f, 0o600) == nil {
		b, err = p.proj.ReadFile(f)
	}
	return b, err
}

// cantSetAside ends the launch: it would delete the only copy. What it has set
// aside until then is said here, as the next one doesn't know of it.
func (p *Projector) cantSetAside(f string, err error) error {
	done := ""
	if names := sortedKeys(p.aside); len(names) > 0 {
		done = fmt.Sprintf(" (set aside: %s", names[0])
		if n := len(names) - 1; n > 0 {
			done += fmt.Sprintf(" and %d more files", n)
		}
		done += ")"
	}
	return fmt.Errorf("the sandbox's version of %s from the session before isn't yours and can't be set aside, make room and start again%s: %w", f, done, err)
}

// tellAll is one notice for all of files.
func (p *Projector) tellAll(kind string, files []string) {
	if len(files) == 0 {
		return
	}
	p.notice(kind, files[0], func(ev *alarm.Event) {
		if n := len(files) - 1; n > 0 {
			ev.Detail = fmt.Sprintf("and %d more files", n)
		}
	})
}

// Last is the pass after the sandbox has stopped: nothing it wrote is unfinished
// any more. What can't be taken now either is left to the next launch. Nobody
// waits for it very long.
func (p *Projector) Last(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.quiet = 0
	p.doubt(errors.New("the last pass didn't end"))
	if err := p.sync(ctx); err != nil {
		p.cfg.Log.Error("the last sync failed", "err", err)
	}
}
