package fsproj

import (
	"bytes"
	"slices"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// stayHidden is asked before the real file name becomes real, which the
// sandbox sees as marked. Some values are hidden only where a rule finds
// them (detect.Anywhere), and the sandbox can put the marker of one where
// none does: on another line, in code without its quotes, or where it is,
// under another key. The next projection would show the value there. So such
// a value is matched everywhere from then on, as a word if that hides it
// there. The store is on the disk before the file is: git reads the real
// files, and so does the next run.
func (p *Projector) stayHidden(name, marked, real string) error {
	inPlace := map[string]store.Entry{}
	values := func(text string) []string { // what the markers in text stand for
		var out []string
		for _, m := range standin.FindAll(p.cfg.Store, text) {
			if ent, ok := p.cfg.Store.InScope(m.ID); ok && ent.Type == m.Type {
				out = append(out, ent.Value)
				if !detect.Anywhere(ent) && !detect.TooShort(ent.Value) {
					inPlace[ent.ID] = ent
				}
			}
		}
		return out
	}
	put := values(marked)
	if len(inPlace) == 0 {
		return nil
	}
	stay := values(real) // the markers that aren't put back
	moved := map[string]bool{}
	for _, how := range []store.Matching{store.AsWord, store.AsBytes} {
		hidden, err := p.cfg.Engine.HiddenValues(name, real, p.profile(name))
		if err != nil {
			return err
		}
		ids := showing(inPlace, slices.Concat(hidden, stay), put)
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			if p.cfg.Store.MatchEverywhere(id, how) {
				moved[id] = true
			}
		}
	}
	for _, id := range sortedKeys(moved) {
		// The console offers "fp" with it: the value was a guess, and this is
		// what undoes the change.
		p.notice("a marker written where no rule would hide its value", name, func(ev *alarm.Event) {
			ev.MarkerID, ev.Type = id, string(inPlace[id].Type)
			ev.Detail = "the value is hidden everywhere from now on, until you say it is no secret"
		})
	}
	return p.cfg.Store.Flush()
}

// showing returns the IDs of the entries whose value is hidden less often than
// its marker was put in: hidden and put are all values, each as often as it is
// there.
func showing(entries map[string]store.Entry, hidden, put []string) (ids []string) {
	more := map[string]int{} // how much more often each is hidden
	for _, v := range hidden {
		more[v]++
	}
	for _, v := range put {
		more[v]--
	}
	var other []string // nearly all are hidden as often, and say nothing about another one
	for v, n := range more {
		if n != 0 {
			other = append(other, v)
		}
	}
	// A longer value can hold a shorter one, and be what is found there. In a
	// change that moves thousands of them, one inside another is taken to show.
	const mostPairs = 1 << 18
	pairs := len(entries)*len(other) <= mostPairs
	for id, ent := range entries {
		n := more[ent.Value]
		if pairs {
			n = 0
			for _, v := range other {
				n += more[v] * strings.Count(v, ent.Value)
			}
		}
		if n < 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

// gone returns the projected files that aren't in the workspace any more.
func (p *Projector) gone(set map[string]fileInfo) []*entry {
	var out []*entry
	for f, e := range p.byReal {
		if _, ok := set[f]; !ok && e.kind == kindText {
			out = append(out, e)
		}
	}
	return out
}

// arrived projects a real file that is new since the last pass. It may be one
// that git gave another name for the sandbox, and by that name other rules
// read it: what is a password in config.yml is code in config.go.
func (p *Projector) arrived(real string, info fileInfo, gone []*entry) error {
	fi, err := p.real.Lstat(real)
	if err != nil {
		return nil // gone meanwhile
	}
	for _, e := range gone {
		if int64(len(e.r0)) == fi.Size() && bytes.Equal(mustRead(p.real, real), e.r0) {
			if err := p.stayHidden(real, string(e.p0), string(e.r0)); err != nil {
				return err
			}
		}
	}
	return p.project(real, info)
}
