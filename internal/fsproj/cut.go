package fsproj

import (
	"io/fs"
	"sort"
	"strings"
	"time"

	"redactproxy/internal/detect"
)

// Cuts. A value too large for the store shows in the projection as a cut
// (detect.CutPattern), which no marker resolves: the text behind it is
// nowhere but in the real file. So a write of the sandbox never takes that
// text away. A cut the sandbox kept, in a line of its own too, comes back as
// its text. Where a change would drop one, the real lines stay and the rest
// of the change is taken; of a file written anew without it, nothing is.
// Nothing is taken either of a change after which the projection would show
// such a text (shows, below). The sandbox's version then goes to the state
// directory, and the user is told (refused, below).

// align returns where in r0 each line of its redaction res ends, nil when
// res is r0 itself, and the text behind each cut. It reports false if res
// doesn't say exactly what it stands for.
func align(r0 string, res detect.Result) (ends []int, cuts map[string]string, ok bool) {
	if len(res.Spans) == 0 {
		return nil, nil, res.Text == r0
	}
	if res.Real() != r0 {
		return nil, nil, false
	}
	cuts = map[string]string{}
	spans, at, longer := res.Spans, 0, 0
	for _, l := range splitLines(res.Text) {
		at += len(l)
		for ; len(spans) > 0 && spans[0].Start < at; spans = spans[1:] {
			s := spans[0]
			if s.End > at {
				return nil, nil, false // over a line's end
			}
			longer += len(s.Real) - (s.End - s.Start)
			if t := res.Text[s.Start:s.End]; detect.IsCut(t) {
				cuts[t] = s.Real
			}
		}
		ends = append(ends, at+longer)
	}
	return ends, cuts, true
}

// lines returns the lines of e's projection and the real text each one
// stands for, which may be many lines.
func (e *entry) lines() (proj, real []string) {
	proj = splitLines(string(e.p0))
	if e.ends == nil {
		return proj, proj
	}
	r0, at := string(e.r0), 0
	for _, end := range e.ends {
		real = append(real, r0[at:end])
		at = end
	}
	return proj, real
}

// mostCuts is how many texts behind cuts are searched for in a whole file, one
// after the other. What is cut is too large for the store, or has cut text in
// it: only a file made for it has more, and a change of that isn't taken.
const mostCuts = 1000

// hidden returns the cuts in text, a version of e's projection, that stand
// for text of the real file, each once, in order.
func (e *entry) hidden(text string) []string {
	if len(e.cuts) == 0 {
		return nil
	}
	var cs []string
	seen := map[string]bool{}
	for _, c := range detect.CutPattern.FindAllString(text, -1) {
		if _, ok := e.cuts[c]; ok && !seen[c] {
			seen[c] = true
			cs = append(cs, c)
		}
	}
	return cs
}

// dropped returns the cuts of e's projection that p1, the sandbox's version
// of it, has nowhere.
func (e *entry) dropped(p1 string) map[string]bool {
	out := map[string]bool{}
	for _, c := range e.hidden(string(e.p0)) {
		out[c] = true
	}
	for _, c := range e.hidden(p1) {
		delete(out, c)
	}
	return out
}

// holdsHidden reports whether real holds all the text behind the cuts of
// e's projection.
func (e *entry) holdsHidden(real string) bool {
	at, again := 0, 0
	for _, c := range e.hidden(string(e.p0)) {
		i := strings.Index(real[at:], e.cuts[c])
		if i < 0 { // not behind the one before it
			again++
			at, i = 0, strings.Index(real, e.cuts[c])
		}
		if i < 0 || again > mostCuts {
			return false
		}
		at += i
	}
	return true
}

// shows reports whether real, which the sandbox sees as proj after a change
// of e, has the text behind a cut where it would be in clear the next time
// the file is projected. A marker's value is found wherever it stands, and so
// is most text that is too large for the store, by its pieces. Of the rest, a
// short cut or one that reads as text, only what stands around it says that it
// is a secret, and the sandbox can write that.
func (p *Projector) shows(e *entry, proj, real string) bool {
	var hidden [][2]int
	cs := e.hidden(proj)
	if len(cs) > mostCuts {
		return true
	}
	for i, c := range cs {
		if i == 0 {
			var err error
			if hidden, err = p.cfg.Engine.Hidden(e.real, real, p.profile(e.real), p.shown(e.real)); err != nil {
				return true
			}
		}
		text := e.cuts[c]
		if strings.Contains(proj, text) {
			continue // the sandbox has it already: a word, say
		}
		for at := 0; ; at += len(text) {
			j := strings.Index(real[at:], text)
			if j < 0 {
				break
			}
			at += j
			if !within(hidden, at, at+len(text)) {
				return true
			}
		}
	}
	return false
}

// within reports whether one of spans, in order and apart, has all from lo to
// hi in it.
func within(spans [][2]int, lo, hi int) bool {
	i := sort.Search(len(spans), func(i int) bool { return spans[i][1] >= hi })
	return i < len(spans) && spans[i][0] <= lo
}

// refused ends a change of e that isn't taken as it is, because of text only
// the real file holds: the sandbox's version is set aside, and it sees the
// real file again. Not while that text may be yet to come: a shell empties a
// file before the command that fills it runs (git show HEAD:f > f).
func (p *Projector) refused(e *entry, p1 []byte, pfi fs.FileInfo) error {
	if p.waits(e, pfi) {
		return nil
	}
	return p.conflict(e, p1, "a change that would drop or show text the sandbox can't see was not taken: the sandbox's version is in the state directory")
}

// waits reports whether the sandbox may still be writing e, and has it looked
// at again if so.
func (p *Projector) waits(e *entry, pfi fs.FileInfo) bool {
	k := keyOf(pfi)
	k.racy = false
	if k != e.waitKey {
		e.waitKey, e.waitFrom = k, time.Now() // not the file's time: the sandbox sets that
	}
	left := p.quiet - time.Since(e.waitFrom)
	if left > 0 {
		p.unfinished[e.proj] = e
		time.AfterFunc(left, func() {
			select {
			case p.due <- struct{}{}:
			default:
			}
		})
	}
	return left > 0
}
