package fsproj

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/statedir"
)

// writeBack takes the sandbox's change to e to the real disk.
func (p *Projector) writeBack(e *entry, p1 []byte, pfi fs.FileInfo) error {
	m, whole := merged{real: string(p1), proj: string(p1)}, true
	text, enc, read := p.textOf(e, p1)
	written := map[string]map[string]bool{}
	stuck := false // a marker that stays one
	switch {
	case !read && len(e.hidden(string(e.p0))) > 0:
		return p.refused(e, p1, pfi) // no text to put a cut's text back in
	case statedir.Mark(path.Base(e.real), p1):
		// It would make the directory it is in one of the proxy's own.
		p.notice("a file that reads as the proxy's own; not written", e.real)
		e.pKey = keyOf(pfi) // not retried until it changes again
		return nil
	case p.isWrapper(e.real) && !published(p1):
		// The user's own ./gradlew runs it, and no diff shows what it does.
		p.notice("a Gradle wrapper jar that is not in the list of published ones; not written", e.real)
		e.pKey = keyOf(pfi) // not retried until it changes again
		return nil
	case p.staysOut(e):
		e.pKey = keyOf(pfi) // not retried until it changes again
		return nil
	case e.kind == kindText && (read && text != string(p1) || !read && e.r0 != nil) && p.oursIn(p1) > p.ours(text):
		return p.conflict(e, p1, "a marker among bytes that are no text in the file's encoding can't be put back: the sandbox's version is in the state directory")
	case e.kind == kindBinary || !read:
		if hit := p.cfg.Engine.NewSentScanner().All(p1); hit != nil {
			p.raise(alarm.Event{Severity: alarm.InClear(hit.Type), Kind: "known value written to a file", MarkerID: hit.ID, Type: string(hit.Type), Path: e.real,
				Detail: "the write was not taken to the real disk"})
			e.pKey = keyOf(pfi) // not retried until it changes again
			return nil
		}
		real, ok := p.uncover(e, p1)
		if !ok {
			return p.stays(e, p1, pfi)
		}
		if m.real = string(real); m.real != m.proj {
			e.kind = kindBinary
		}
		stuck = p.oursIn(p1) > 0
	default:
		m, whole = p.merge(e, text, enc, written)
	}
	if _, ok := m.enc.bytes(m.real); !ok {
		return p.conflict(e, p1, "a value has a letter that the file's new encoding doesn't have: the sandbox's version is in the state directory")
	}
	maps.Copy(e.written, written)
	mode := hostMode(pfi.Mode().Perm(), e.mode)
	if whole || m.real != string(e.r0) || mode != e.mode {
		if newer, err := p.newer(e); newer || err != nil {
			return err // the next pass sees what both sides did
		}
		if ok, err := p.stayHidden(e.real, e.merged(), &m); err != nil {
			return err
		} else if !ok {
			return p.refused(e, p1, pfi)
		} else if err := p.noteMoved(e.real, e.merged(), &m, e.cuts); err != nil {
			return err
		}
		if newer, err := p.newer(e); newer || err != nil { // that took a while too
			return err
		}
		for _, m := range []*merged{e.merged(), &m} {
			if err := p.settle(e.real, m); err != nil {
				return err
			}
		}
		if p.hostsBySandbox(e.real, string(e.r0), m.real) || len(m.vals) > 0 {
			if err := p.cfg.Store.Flush(); err != nil {
				return err
			}
		}
		if p.staysOut(e) { // a clone can have made it a repository meanwhile
			e.pKey = keyOf(pfi)
			return nil
		}
		real, _ := m.enc.bytes(m.real)
		if err := p.writeReal(e.real, real, mode); err != nil {
			return err
		}
		if p.left[e.proj].Why != "" {
			p.late = append(p.late, e.real)
		}
		if stuck {
			p.notice("a marker or a stand-in written to a binary file stays one: the file has no real value there", e.real)
		}
		rfi, err := p.real.Lstat(e.real)
		if err != nil {
			return err
		}
		for i := range m.vals {
			m.vals[i].as = "" // the file's own from now on
		}
		e.r0, e.p0, e.ends, e.vals, e.enc = []byte(m.real), []byte(m.proj), m.ends, m.vals, m.enc
		e.rKey, e.mode = keyOf(rfi), mode
		p.noteLines(e)
		p.noteURLs(e)
		p.cfg.Log.Info("written back", "path", p.shown(e.real), "bytes", len(e.r0))
	}
	if !whole {
		return p.refused(e, p1, pfi)
	}
	e.pKey = keyOf(pfi)
	return nil
}

// merged is what a merge makes of a file: its real content, what the
// projection shows of it, the ends of its lines (entry.ends), the values in
// it, and how it stands in the file.
type merged struct {
	real, proj string
	ends       []int
	vals       []value
	enc        encoding
}

// merge applies the sandbox's edit of e's projection (now p1) to the real
// content. A line kept from the projection comes back as the real text it
// stands for, unchanged. Lines the sandbox wrote are checked for values in
// clear and get their markers resolved where the file holds the value, and
// the text behind their cuts. written collects those lines in real form,
// but for that text. It reports false when p1 lacks text behind a cut: the
// result then has the real lines where p1 drops it, and if the sandbox
// changed more of the file than it kept, the result is the file as it was.
// So it is when such text would show.
func (p *Projector) merge(e *entry, p1 string, enc encoding, written map[string]map[string]bool) (merged, bool) {
	unchanged := *e.merged()
	if len(e.holders) == 0 { // what it gets is another file's
		e.json = detect.JSONDocument(p1)
	}
	pl, rl := e.lines()
	nl := splitLines(p1)
	hs := hunks(match(pl, nl, 4096), len(pl))
	dropped := e.dropped(p1)
	drops := func(h hunk) bool {
		return len(dropped) > 0 && slices.ContainsFunc(e.hidden(strings.Join(pl[h.j:h.nj], "")), func(c string) bool { return dropped[c] })
	}
	kept, changed := len(pl), 0
	for _, h := range hs {
		kept -= h.nj - h.j
		if h.i < h.ni || !drops(h) { // not a deletion that isn't taken
			changed += h.nj - h.j
		}
	}
	if len(dropped) > 0 && kept < changed {
		return unchanged, false
	}
	var real, proj strings.Builder
	var ends []int
	var vals []value
	put := func(r, l string, in []value) {
		for _, v := range in {
			vals = append(vals, value{v.s + real.Len(), v.e + real.Len(), v.id, v.as})
		}
		real.WriteString(r)
		proj.WriteString(l)
		ends = append(ends, real.Len())
	}
	starts := make([]int, len(nl)) // of the new lines, in p1
	for i := range nl[:max(0, len(nl)-1)] {
		starts[i+1] = starts[i] + len(nl[i])
	}
	code := sync.OnceValue(func() map[int]string { return p.cfg.Engine.WordsInCode(e.real, p1) })
	foreign := false
	j := 0
	for _, h := range append(hs, hunk{len(nl), len(nl), len(pl), len(pl)}) {
		for ; j < h.j; j++ {
			put(rl[j], pl[j], e.valuesOf(j))
		}
		if drops(h) {
			continue // its lines stay
		}
		for i, l := range nl[h.i:h.ni] {
			// A line the sandbox wrote: a value in clear in it (a guess,
			// or a leak) becomes its marker, which then resolves as any
			// marker does, only in a file that holds the value. A word that is a
			// name in the code there stays one: the user's code has to run.
			masked, alarmed := p.mask(e, l, func(at int, id string) bool { return code()[starts[h.i+i]+at] == id })
			line, in, ids := p.resolve(e, masked, alarmed)
			written[line] = ids
			r, in, own := e.fill(line, in)
			put(r, l, in)
			foreign = foreign || !own
		}
		j = h.nj
	}
	out := merged{real.String(), proj.String(), ends, vals, enc}
	if !e.holdsHidden(out.real) || out.real != unchanged.real && p.shows(e, out.proj, out.real) {
		return unchanged, false
	}
	if foreign {
		p.notice("a cut written to a file that doesn't hold its text stays a cut", e.real)
	}
	return out, len(dropped) == 0
}

// tell reports whether the user is still to be told of the large value id in e.
func (e *entry) tell(id string) bool {
	if e.told[id] {
		return false
	}
	if e.told == nil {
		e.told = map[string]bool{}
	}
	e.told[id] = true
	return true
}

// mask turns the dictionary values in clear in a line the sandbox wrote
// into their markers, and alarms each. It returns the IDs it alarmed. A value that code
// says is a name in the code, by where it is in the line and its ID, stays as it is.
func (p *Projector) mask(e *entry, line string, code func(at int, id string) bool) (string, map[string]bool) {
	var names []detect.KnownHit
	out, hits := p.cfg.Engine.MarkKnownBut(line, func(h detect.KnownHit) bool {
		if h.Large || code == nil || !code(h.Start, h.ID) {
			return false
		}
		names = append(names, h)
		return true
	})
	var alarmed map[string]bool
	for i, h := range append(names, hits...) {
		detail := "taken to the real disk as its marker"
		if i < len(names) {
			detail = "taken to the real disk as it is: it is a name in the code there"
		} else if h.Large {
			if !e.tell(h.ID) {
				continue
			}
			detail = "taken to the real disk as it is: it is too large for a marker"
		}
		p.raise(alarm.Event{Severity: alarm.InClear(h.Type), Kind: "known value written to a file", MarkerID: h.ID, Type: string(h.Type), Path: e.real, Detail: detail})
		if alarmed == nil {
			alarmed = map[string]bool{}
		}
		alarmed[h.ID] = true
	}
	return out, alarmed
}

// resolve replaces the markers in a line the sandbox wrote, and their
// stand-ins, with their values, where the file holds them, as they have to
// stand there (spelling). It returns where the values are and the IDs it
// resolved. Those in told stand for a value in clear (mask), which the sandbox
// has: the console was told of it, so that one of them stays a marker is no
// second line.
func (p *Projector) resolve(e *entry, line string, told map[string]bool) (string, []value, map[string]bool) {
	ms := standin.FindAll(p.cfg.Store, line)
	if len(ms) == 0 {
		return line, nil, nil
	}
	ids := map[string]bool{}
	var put []value
	var b strings.Builder
	last := 0
	for _, m := range ms {
		ent, ok := p.cfg.Store.InScope(m.ID)
		if !ok || ent.Type != m.Type {
			continue // marker-shaped text, or another sandbox's marker
		}
		if !(e.secret || p.holds(e, ent)) {
			switch {
			case told[m.ID]:
			case !identifier(m.Type) && strings.HasPrefix(line[m.Start:], "__redacted_"):
				p.notice("a credential's marker written to a file that doesn't hold it stays a marker", e.real,
					func(ev *alarm.Event) { ev.MarkerID, ev.Type, ev.OfMarker = m.ID, string(m.Type), true })
			case !strings.HasPrefix(line[m.Start:], "__redacted_"):
				// A marker left in a file shows; a stand-in reads as a real
				// address, name or key, so the user is told.
				p.notice("a stand-in written to a file that doesn't hold its value stays a stand-in: the file has no real value there", e.real,
					func(ev *alarm.Event) { ev.MarkerID, ev.Type, ev.OfMarker = m.ID, string(m.Type), true })
			}
			continue
		}
		id, real := m.ID, standin.Spelled(line[m.Start:m.End], ent.Value)
		if text := p.spelling(e, line, m, ent); text != ent.Value {
			id, real = p.textOfURL(e, ent, text), text
		}
		if e.json {
			real = detect.InJSON(line, m.Start, real)
		}
		b.WriteString(line[last:m.Start])
		b.WriteString(real)
		last = m.End
		ids[m.ID], ids[id] = true, true
		if !told[m.ID] {
			put = append(put, value{b.Len() - len(real), b.Len(), id, line[m.Start:m.End]})
		}
	}
	b.WriteString(line[last:])
	return b.String(), put, ids
}

// newer reports whether the real file holds another text than e has of it:
// the user saved it while the sandbox's change was worked on, which takes a
// while in a large file (shows). To write or remove it now would take that
// text away.
func (p *Projector) newer(e *entry) (bool, error) {
	b, err := p.real.ReadFile(e.real)
	if err != nil {
		return false, unlessGone(notWritten, err)
	}
	return !bytes.Equal(b, e.file(e.r0)), nil
}

// tmpPrefix begins the names of files that writeReal is not done with.
const tmpPrefix = ".redactproxy-"

func tmpOf(real string) string {
	sum := sha256.Sum256([]byte(real))
	return path.Join(path.Dir(real), fmt.Sprintf(tmpPrefix+"%x.tmp", sum[:6]))
}

// writeReal writes a real file atomically, inside the workspace.
func (p *Projector) writeReal(real string, b []byte, mode fs.FileMode) error {
	if p.barred(real) {
		return fmt.Errorf("fsproj: %q is in .git, in the proxy's own directory or behind a link: not written", real)
	}
	if dir := path.Dir(real); dir != "." {
		if err := p.real.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := tmpOf(real)
	if err := p.real.WriteFile(tmp, b, mode); err != nil {
		p.real.Remove(tmp) // half of it, on a full disk
		return err
	}
	p.real.Chmod(tmp, mode)
	if err := p.real.Rename(tmp, real); err != nil {
		p.real.Remove(tmp)
		return err
	}
	p.lookAnew(p.gits[real])
	return nil
}
