package fsproj

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"syscall"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
)

// The disk is full, a directory is read-only, a name is none on the user's file
// system, too many files are open. What the sandbox wrote is in the sandbox alone
// then. It stays there, nothing is deleted for it, and each pass tries again. A
// file that can't be read isn't gone, and no empty one either. The user is told
// once, what stays undone and why.
//
// So it is with a file that a reader fails on, which nobody expected: what may be
// seen of it nobody can say, so the sandbox doesn't get it. But it is one file, and
// all others go their way.

// What can stay undone.
const (
	notWritten = "a file of the sandbox's can't be written to the real disk: the sandbox keeps it, and it is tried again"
	notDeleted = "a file that the sandbox deleted stays on the real disk, as it can't be moved to the state directory's trash"
	notKept    = "a file of the sandbox's can't be taken, and can't be kept in the state directory either: the sandbox keeps it, and it is tried again"
	notRead    = "a file of the sandbox's can't be read: it is tried again"
	notShown   = "a file can't be brought into the sandbox: it is tried again"
	// Trying again changes nothing in these until somebody changes the file (search).
	notShownYet = "a file stays out of the sandbox until it changes: it can't be searched for secrets"
	notTakenYet = "a file of the sandbox's can't be written to the real disk until it changes: it can't be searched for secrets"
	notListed   = "a directory can't be read: the sandbox sees what it saw there before"
	notEntered  = "a directory can't be read: it stays out of the sandbox"
	notSynced   = "the workspace can't be read: nothing gets to the sandbox or back until it can"
	notSaved    = "what is hidden can't be saved in the state directory: it is tried again"
)

// undone is an error that says what stays undone.
type undone struct {
	what string
	error
}

func (u *undone) Unwrap() error { return u.error }

// staysUndone returns err as what stays undone, if it isn't nil and doesn't say
// that already.
func staysUndone(what string, err error) error {
	var u *undone
	if err == nil || errors.As(err, &u) {
		return err
	}
	return &undone{what, err}
}

// fails notes that something with the file real failed in this pass, by default
// what, and returns what. tellUndone tells the user.
func (p *Projector) fails(what, real string, err error) string {
	var u *undone
	if errors.As(err, &u) {
		what = u.what
	}
	why := [2]string{what, reason(err)}
	if p.undoneBefore[real] != why {
		p.cfg.Log.Error("not done", "what", what, "path", real, "err", err)
	}
	p.undone[real] = why
	return what
}

// alone runs do, which reads one file. A panic in it is an error of that file's.
func alone(do func() error) (err error) {
	defer detect.Caught(&err)
	return do()
}

// unsearched reports whether err says that a reader failed.
func unsearched(err error) bool {
	var f *detect.Failed
	return errors.As(err, &f)
}

// failure is what a reader failed with on a file as it was then.
type failure struct {
	key statKey
	err error
}

// search runs do, which searches the file at for secrets. A reader that failed on it
// fails each time, so it isn't asked again before the file has changed: what stays
// undone until then. at is a real path, or one in the projection with a slash before
// it.
func (p *Projector) search(at string, fi fs.FileInfo, what string, do func() error) error {
	if f, ok := p.failures[at]; ok && f.key.is(fi) {
		return f.err
	}
	delete(p.failures, at)
	err := alone(do)
	var u *undone
	if unsearched(err) && !errors.As(err, &u) {
		err = &undone{what, err}
		p.failures[at] = failure{keyOf(fi), err}
	}
	return err
}

// hide takes e out of the projection, as err keeps it from being projected again: it
// may have in clear what is hidden from now on. What only the sandbox has of it is
// set aside.
func (p *Projector) hide(e *entry, err error) {
	what := notShown
	if unsearched(err) {
		what = notShownYet
	}
	if p.fails(what, e.real, err); p.byReal[e.real] != e {
		return // it is out already
	}
	if p.first { // what the sandbox left there is takeLeft's
		p.unproject(e.proj)
		p.forget(e)
	} else if err := p.realGone(e); err != nil {
		p.fails(notKept, e.real, err)
		e.behind = true
	}
}

// tellUndone tells the user what failed in this pass and not in the one before
// it, or for another reason. All files that have both in common are one notice: a
// full disk takes none of them.
func (p *Projector) tellUndone() {
	maps.Copy(p.told, p.toldBefore)
	maps.DeleteFunc(p.told, func(k [3]string, _ bool) bool { _, ok := p.undone[k[0]]; return !ok })
	p.toldBefore = nil
	more := map[[2]string]int{}
	for f, why := range p.undone {
		if why != p.undoneBefore[f] {
			more[why]++
		}
	}
	p.tellAll(arrivedLate, p.late)
	p.late = nil
	for _, f := range sortedKeys(p.undone) {
		why := p.undone[f]
		n := more[why] - 1
		if why == p.undoneBefore[f] || n < 0 {
			continue
		}
		delete(more, why)
		p.notice(why[0], f, func(ev *alarm.Event) {
			if ev.Detail = why[1]; n > 0 {
				ev.Detail += fmt.Sprintf(" (and %d more files)", n)
			}
		})
	}
	p.undoneBefore, p.toldBefore, p.told = p.undone, p.told, map[[3]string]bool{}
}

// unshown reports whether a file could not be brought into the sandbox in the last
// pass.
func (p *Projector) unshown() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, why := range p.undoneBefore {
		if why[0] == notShown {
			return true
		}
	}
	return false
}

// reason is why err is there, in words that have no name of a file in them.
func reason(err error) string {
	var no syscall.Errno
	var f *detect.Failed
	switch {
	case errors.As(err, &f):
		return f.Error()
	case errors.Is(err, errOneName):
		return errOneName.Error()
	case !errors.As(err, &no):
		return "see the proxy's log"
	case slices.Contains([]syscall.Errno{syscall.EINVAL, syscall.EILSEQ, syscall.ENAMETOOLONG}, no):
		return "the disk doesn't take the name: " + no.Error()
	}
	return no.Error()
}

// isGone reports whether err says that a file isn't there. Any other one says
// nothing about that.
func isGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// unlessGone returns err as what stays undone, or nil if it says that the file
// isn't there.
func unlessGone(what string, err error) error {
	if isGone(err) {
		return nil
	}
	return staysUndone(what, err)
}

// keepKnown adds to set what the sandbox sees in dir, a directory that could not
// be listed: err. Its files aren't gone.
func (p *Projector) keepKnown(set map[string]fileInfo, dir string, err error) {
	what := notEntered
	for f, e := range p.byReal {
		if strings.HasPrefix(f, dir+"/") {
			set[f] = fileInfo{tracked: e.tracked, secret: e.secret}
			what = notListed
		}
	}
	p.fails(what, dir, err)
}
