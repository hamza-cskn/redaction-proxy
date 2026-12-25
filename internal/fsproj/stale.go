package fsproj

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/store"
)

// A marker is put back in a file that had its value, or, if the value says who
// or where somebody is, in a workspace that had it. That is known by the
// markers in the projection. For a value that only other rules than these took
// for a secret (store.SetRules) there is none any more: the sandbox reads it in
// clear. But the agent's session is older than these rules, has the marker, and
// writes it. So such a value is looked for as it is. An address that stays known
// all the same (store.Keep) can be in clear too: in a drawing.

// holds reports whether the file e had the value of ent when it was projected,
// or the workspace did, if it is an identifier. A password is one, with a URL's
// escapes or without.
func (p *Projector) holds(e *entry, ent store.Entry) bool {
	return e.holders[ent.ID] || ent.Stale && e.shows(ent.Value) || p.inRepo(ent) ||
		slices.ContainsFunc(p.cfg.Store.Alike(ent.ID), func(id string) bool { return e.holders[id] })
}

// inRepo reports whether ent is an identifier that the workspace has.
func (p *Projector) inRepo(ent store.Entry) bool {
	return identifier(ent.Type) && (p.held[ent.ID] || p.readInClear(ent))
}

// readInClear reports whether only other rules found ent, and the sandbox reads
// its value in a file or in a file's name. It is looked for once in a run: the sandbox can
// write many a marker, and a workspace is large.
func (p *Projector) readInClear(ent store.Entry) bool {
	if !ent.Stale && !ent.Kept {
		return false
	}
	is, ok := p.clear[ent.ID]
	if !ok {
		for _, e := range p.byReal {
			if is = e.shows(ent.Value) || strings.Contains(e.proj, ent.Value); is {
				break
			}
		}
		if p.clear == nil {
			p.clear = map[string]bool{}
		}
		p.clear[ent.ID] = is
	}
	return is
}

// shows reports whether the sandbox reads v in e as it is.
func (e *entry) shows(v string) bool {
	return e.kind == kindText && bytes.Contains(e.p0, []byte(v))
}

// keptPlaces returns how often each value stands hidden in each file, of those
// that only other rules than these found and that stay known all the same
// (store.Keep).
func (p *Projector) keptPlaces() map[string]map[string]int {
	out := map[string]map[string]int{}
	for _, e := range p.byReal {
		for id := range e.holders {
			if ent, ok := p.cfg.Store.Lookup(id); !ok || !ent.Kept {
				continue
			}
			n := 0
			for _, v := range e.vals {
				if v.id == id {
					n++
				}
			}
			if out[id] == nil {
				out[id] = map[string]int{}
			}
			out[id][e.real] = max(n, 1) // in its name, or in no text
		}
	}
	return out
}

// maxKeptTold is how many values tellKept names one by one: the console prints
// them at each start.
const maxKeptTold = 10

// tellKept tells the user of each such value that is hidden where no rule finds
// it: a mistake of the rules before, which only the user can call one ("fp"), or
// a secret whose place is gone. found has where the rules of today do find it. A
// piece of a value counts as that value, and is dropped with it. What hides the
// most comes first, and the user hears of the others when that is dropped.
func (p *Projector) tellKept(found map[string]map[string]int) {
	type kept struct {
		id     string
		files  map[string]bool
		places int
	}
	now, by := p.keptPlaces(), map[string]*kept{}
	if len(now) == 0 {
		return
	}
	entries := p.cfg.Store.Entries()
	for id, files := range now {
		whole := p.pieceOf(id, entries)
		for f, n := range files {
			if n -= found[id][f]; n > 0 {
				if by[whole] == nil {
					by[whole] = &kept{id: whole, files: map[string]bool{}}
				}
				by[whole].files[f] = true
				by[whole].places += n
			}
		}
	}
	all := slices.Collect(maps.Values(by))
	slices.SortFunc(all, func(a, b *kept) int { return cmp.Or(b.places-a.places, strings.Compare(a.id, b.id)) })
	for i, k := range all {
		if i == maxKeptTold {
			p.notice(keptKind, "", func(ev *alarm.Event) {
				ev.Detail = fmt.Sprintf("%d more values, each in fewer places; the next start names them once these are dropped", len(all)-i)
			})
			break
		}
		p.notice(keptKind, sortedKeys(k.files)[0], func(ev *alarm.Event) {
			ent, _ := p.cfg.Store.Lookup(k.id)
			ev.MarkerID, ev.Type = k.id, string(ent.Type)
			ev.Detail = fmt.Sprintf("places where no rule finds a secret: %d, files: %d", k.places, len(k.files))
		})
	}
}

// pieceOf returns the ID of the kept value that id's is a piece of, or id.
func (p *Projector) pieceOf(id string, entries []store.Entry) string {
	ent, _ := p.cfg.Store.Lookup(id)
	if ent.Rule != "known-value-partial" {
		return id
	}
	if i := slices.IndexFunc(entries, func(w store.Entry) bool {
		return w.Kept && len(w.Value) > len(ent.Value) && w.Rule != ent.Rule && strings.Contains(w.Value, ent.Value)
	}); i >= 0 {
		return entries[i].ID
	}
	return id
}

const keptKind = "a value that only an earlier version of the proxy took for a secret stays hidden"
