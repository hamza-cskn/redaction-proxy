package fsproj

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// The proxy writes a marker into a file of the user's where the sandbox wrote one that
// the file doesn't hold, or a known value that nobody guesses (mask). If the value was no
// secret, the file is broken, and only the user can say so ("fp"). Then every file that
// has the marker gets the value in its place: now, and whenever such a file comes, from
// another branch or at a later start (store.Returned). And each start names the files
// that have a marker of a value which still is one: the sandbox shows them as it wrote
// them, so nobody else tells the user.

var markerStart = []byte("__redacted_")

// putBack gives each file with the marker of a value that the user said is no secret
// the value again.
func (p *Projector) putBack() {
	back := p.cfg.Store.Returned()
	for _, f := range sortedKeys(p.byReal) {
		e := p.byReal[f]
		if e == nil || e.back == len(back) {
			continue
		}
		e.back = len(back)
		if e.kind != kindText || !bytes.Contains(e.r0, markerStart) {
			continue
		}
		if err := alone(func() error { return p.putBackIn(e, back) }); err != nil {
			p.fails(notWritten, f, err)
		}
	}
}

// putBackIn is putBack for the file e. If one side changed it meanwhile, the next pass
// takes that first.
func (p *Projector) putBackIn(e *entry, back []store.Returned) error {
	text := string(e.r0)
	inJSON := detect.JSONDocument(text)
	var b strings.Builder
	last := 0
	for _, m := range marker.FindAll(text) {
		i := slices.IndexFunc(back, func(r store.Returned) bool { return r.ID == m.ID && r.Type == m.Type })
		if i < 0 {
			continue
		}
		value := back[i].Value
		if inJSON {
			value = detect.InJSON(text, m.Start, value)
		}
		b.WriteString(text[last:m.Start])
		b.WriteString(value)
		last = m.End
	}
	if last == 0 {
		return nil
	}
	b.WriteString(text[last:])
	real, ok := e.enc.bytes(b.String())
	if !ok {
		p.notice("a marker in your file can't become its value again: the file's encoding doesn't have a letter of it", e.real)
		return nil
	}
	if newer, err := p.newer(e); newer || err != nil {
		e.back = 0
		return err
	}
	if pfi, err := p.proj.Lstat(e.proj); err != nil || !e.pKey.is(pfi) {
		if has, err := p.proj.ReadFile(e.proj); err != nil || !bytes.Equal(p.unstandin(e, has), e.file(e.p0)) {
			e.back = 0
			return nil
		}
	}
	if err := p.writeReal(e.real, real, e.mode); err != nil {
		return err
	}
	p.notice("a marker in your file is its value again: you said that it is no secret", e.real)
	return p.reproject(e)
}

// maxMarkersTold is how many values tellMarkers names one by one, as tellKept does.
const maxMarkersTold = 10

const markerKind = "a file of yours has a marker where the sandbox wrote a value"

// tellMarkers tells the user at the start which of their files have a marker of a value
// in them, of each value once, with one file. The console says with it how to see the
// value and how to say that it is no secret, which puts it back (putBack).
func (p *Projector) tellMarkers() {
	files := map[string][]string{}
	types := map[string]marker.Type{}
	for _, f := range sortedKeys(p.byReal) {
		e := p.byReal[f]
		if e.kind != kindText || !bytes.Contains(e.r0, markerStart) {
			continue
		}
		for _, m := range marker.FindAll(string(e.r0)) {
			if ent, ok := p.cfg.Store.InScope(m.ID); ok && ent.Type == m.Type && !slices.Contains(files[m.ID], f) {
				files[m.ID], types[m.ID] = append(files[m.ID], f), m.Type
			}
		}
	}
	ids := sortedKeys(files)
	slices.SortStableFunc(ids, func(a, b string) int { return cmp.Compare(len(files[b]), len(files[a])) })
	for i, id := range ids {
		if i == maxMarkersTold {
			p.notice(markerKind, "", func(ev *alarm.Event) {
				ev.Detail = fmt.Sprintf("%d more values; the next start names them", len(ids)-i)
			})
			break
		}
		p.notice(markerKind, files[id][0], func(ev *alarm.Event) {
			ev.MarkerID, ev.Type = id, string(types[id])
			ev.Detail = fmt.Sprintf("files: %d (%s); the value comes back in all of them when you say that it is no secret", len(files[id]), strings.Join(files[id][:min(3, len(files[id]))], ", "))
		})
	}
}
