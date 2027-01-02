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
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/statedir"
)

// writeBack takes p1, the sandbox's change to e, to the real disk.
func (p *Projector) writeBack(e *entry, p1 []byte, pfi fs.FileInfo) error {
	text, enc, read := p.textOf(e, p1)
	if !read && len(e.hidden(string(e.p0))) > 0 {
		return p.refused(e, p1, pfi) // no text to put a cut's text back in
	}
	if p.wouldRun(e, p1) {
		e.pKey = keyOf(pfi) // not retried until it changes again
		return nil
	}
	if e.kind == kindText && (read && text != string(p1) || !read && e.r0 != nil) && p.oursIn(p1) > p.ours(text) {
		return p.conflict(e, p1, "a marker among bytes that are no text in the file's encoding can't be put back: the sandbox's version is in the state directory")
	}
	var m merged
	whole := true
	written := map[string]map[string]bool{}
	if e.kind == kindBinary || !read {
		if p.sentIn(e, p1) {
			e.pKey = keyOf(pfi) // not retried until it changes again
			return nil
		}
		real, ok := p.uncover(e, p1)
		if !ok {
			return p.stays(e, p1, pfi)
		}
		if !bytes.Equal(real, p1) {
			e.kind = kindBinary
		}
		m = merged{real: string(real), proj: string(p1), stuck: p.oursIn(p1) > 0}
	} else {
		m, whole = p.merge(e, text, enc, written)
	}
	if _, ok := m.enc.bytes(m.real); !ok {
		return p.conflict(e, p1, "a value has a letter that the file's new encoding doesn't have: the sandbox's version is in the state directory")
	}
	maps.Copy(e.written, written)
	if mode := hostMode(pfi.Mode().Perm(), e.mode); whole || m.real != string(e.r0) || mode != e.mode {
		if done, err := p.writeMerged(e, &m, mode, p1, pfi); !done {
			return err
		}
	}
	if !whole {
		return p.refused(e, p1, pfi)
	}
	e.pKey = keyOf(pfi)
	return nil
}

// wouldRun reports whether the proxy, git or Gradle would go by p1 if the real file e had
// it. It stays in the sandbox then, and the user is told.
func (p *Projector) wouldRun(e *entry, p1 []byte) bool {
	switch {
	case statedir.Mark(path.Base(e.real), p1):
		// It would make the directory it is in one of the proxy's own.
		p.notice("a file that reads as the proxy's own; not written", e.real)
	case p.isWrapper(e.real) && !PublishedWrapper(p1):
		// The user's own ./gradlew runs it, and no diff shows what it does.
		p.notice("a Gradle wrapper jar that is not in the list of published ones; not written", e.real)
	default:
		return p.staysOut(e)
	}
	return true
}

// sentIn reports whether p1, a binary file that the sandbox wrote as e, has a known
// value in it that is not taken as it was written (asTyped), and alarms that.
func (p *Projector) sentIn(e *entry, p1 []byte) bool {
	hit := p.cfg.Engine.NewSentScanner().All(p1)
	if hit == nil {
		return false
	}
	if hits := p.cfg.Engine.SentHits(string(p1)); len(hits) > 0 {
		if i := slices.IndexFunc(hits, func(h detect.KnownHit) bool { return !p.asTyped(h, string(p1[h.Start:h.End])) }); i < 0 {
			for _, h := range hits {
				p.tellTyped(e.real, h)
			}
			return false
		} else {
			hit = &hits[i]
		}
	}
	p.raise(alarm.Event{Severity: alarm.InClear(hit.Type), Kind: "known value written to a file", MarkerID: hit.ID, Type: string(hit.Type), Path: e.real,
		Detail: "the write was not taken to the real disk"})
	return true
}

// writeMerged writes m, what p1 makes of e, to the real disk. It reports false if it
// didn't: with an error, or because the next pass has to look again, or p1 is refused.
func (p *Projector) writeMerged(e *entry, m *merged, mode fs.FileMode, p1 []byte, pfi fs.FileInfo) (bool, error) {
	if newer, err := p.newer(e); newer || err != nil {
		return false, err // the next pass sees what both sides did
	}
	if ok, err := p.stayHidden(e.real, e.merged(), m); err != nil {
		return false, err
	} else if !ok {
		return false, p.refused(e, p1, pfi)
	} else if err := p.noteMoved(e.real, e.merged(), m, e.cuts); err != nil {
		return false, err
	}
	if newer, err := p.newer(e); newer || err != nil { // that took a while too
		return false, err
	}
	for _, m := range []*merged{e.merged(), m} {
		if err := p.settle(e.real, m); err != nil {
			return false, err
		}
	}
	if p.hostsBySandbox(e.real, string(e.r0), m.real) || len(m.vals) > 0 {
		if err := p.cfg.Store.Flush(); err != nil {
			return false, err
		}
	}
	if p.staysOut(e) { // a clone can have made it a repository meanwhile
		e.pKey = keyOf(pfi)
		return false, nil
	}
	real, _ := m.enc.bytes(m.real)
	if err := p.writeReal(e.real, real, mode); err != nil {
		return false, err
	}
	if p.left[e.proj].Why != "" {
		p.late = append(p.late, e.real)
	}
	if m.stuck {
		p.notice("a marker or a stand-in written to a binary file stays one: the file has no real value there", e.real)
	}
	rfi, err := p.real.Lstat(e.real)
	if err != nil {
		return false, err
	}
	for i := range m.vals {
		m.vals[i].as = "" // the file's own from now on
	}
	e.r0, e.p0, e.ends, e.vals, e.enc = []byte(m.real), []byte(m.proj), m.ends, m.vals, m.enc
	e.rKey, e.mode = keyOf(rfi), mode
	p.noteLines(e)
	p.noteURLs(e)
	p.cfg.Log.Info("written back", "path", p.shown(e.real), "bytes", len(e.r0))
	return true, nil
}

// merged is what a merge makes of a file: its real content, what the
// projection shows of it, the ends of its lines (entry.ends), the values in
// it, and how it stands in the file.
type merged struct {
	real, proj string
	ends       []int
	vals       []value
	enc        encoding
	stuck      bool // a binary file with a marker in it, which stays one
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
	if len(dropped) > 0 && mostlyNew(hs, len(pl), drops) {
		return unchanged, false
	}
	starts := make([]int, len(nl)) // of the new lines, in p1
	for i := range nl[:max(0, len(nl)-1)] {
		starts[i+1] = starts[i] + len(nl[i])
	}
	code := sync.OnceValue(func() map[int]string { return p.cfg.Engine.WordsInCode(e.real, p1) })
	out := mergeBuilder{merged: merged{enc: enc}}
	foreign := false
	j := 0
	for _, h := range append(hs, hunk{len(nl), len(nl), len(pl), len(pl)}) {
		for ; j < h.j; j++ {
			out.add(rl[j], pl[j], e.valuesOf(j))
		}
		if drops(h) {
			continue // its lines stay
		}
		for i := h.i; i < h.ni; i++ {
			// A line the sandbox wrote: a value in clear in it (a guess,
			// or a leak) becomes its marker, which then resolves as any
			// marker does, only in a file that holds the value. A word that is a
			// name in the code there stays one: the user's code has to run.
			masked, alarmed, typed, said := p.mask(e, nl[i], func(at int, id string) bool { return code()[starts[i]+at] == id })
			line, in, ids := p.resolve(e, masked, alarmed)
			p.tellMasked(said, ids)
			if len(typed) > 0 { // known already: no news when the dictionary grows (scrubAgain)
				ids = union(ids, typed)
			}
			written[line] = ids
			r, in, own := e.fill(line, in)
			out.add(r, nl[i], in)
			foreign = foreign || !own
		}
		j = h.nj
	}
	m := out.done()
	if !e.holdsHidden(m.real) || m.real != unchanged.real && p.shows(e, m.proj, m.real) {
		return unchanged, false
	}
	if foreign {
		p.notice("a cut written to a file that doesn't hold its text stays a cut", e.real)
	}
	return m, len(dropped) == 0
}

// mostlyNew reports whether an edit changed more of the n lines there were than it
// kept, but for the deletions that aren't taken (drops).
func mostlyNew(hs []hunk, n int, drops func(hunk) bool) bool {
	kept, changed := n, 0
	for _, h := range hs {
		kept -= h.nj - h.j
		if h.i < h.ni || !drops(h) {
			changed += h.nj - h.j
		}
	}
	return kept < changed
}

// mergeBuilder is a merged that is put together line by line.
type mergeBuilder struct {
	merged
	r, p strings.Builder // real and proj
}

// add adds a line, as the real file has it and as the projection does, with the values
// in it.
func (b *mergeBuilder) add(real, proj string, vals []value) {
	for _, v := range vals {
		b.vals = append(b.vals, value{v.s + b.r.Len(), v.e + b.r.Len(), v.id, v.as})
	}
	b.r.WriteString(real)
	b.p.WriteString(proj)
	b.ends = append(b.ends, b.r.Len())
}

func (b *mergeBuilder) done() merged {
	b.real, b.proj = b.r.String(), b.p.String()
	return b.merged
}

// union returns a with what b has.
func union(a, b map[string]bool) map[string]bool {
	if a == nil {
		return b
	}
	maps.Copy(a, b)
	return a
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
// into their markers. It returns the IDs of these, and what the console is to hear of
// them (tellMasked). A value that code
// says is a name in the code, by where it is in the line and its ID, stays as it is, and
// so does one that goes as it was typed (asTyped): the IDs of these are typed.
func (p *Projector) mask(e *entry, line string, code func(at int, id string) bool) (_ string, alarmed, typed map[string]bool, said []alarm.Event) {
	var names []detect.KnownHit
	out, hits := p.cfg.Engine.MarkKnownBut(line, func(h detect.KnownHit) bool {
		switch {
		case !h.Large && code != nil && code(h.Start, h.ID):
			names = append(names, h)
		case p.asTyped(h, line[h.Start:h.End]):
			p.tellTyped(e.real, h)
			if typed == nil {
				typed = map[string]bool{}
			}
			typed[h.ID] = true
		default:
			return false
		}
		return true
	})
	for i, h := range append(names, hits...) {
		detail := ""
		if i < len(names) {
			detail = "taken to the real disk as it is: it is a name in the code there"
		} else if h.Large {
			if !e.tell(h.ID) {
				continue
			}
			detail = "taken to the real disk as it is: it is too large for a marker"
		}
		said = append(said, alarm.Event{Severity: alarm.InClear(h.Type), Kind: "known value written to a file", MarkerID: h.ID, Type: string(h.Type), Path: e.real, Detail: detail})
		if alarmed == nil {
			alarmed = map[string]bool{}
		}
		alarmed[h.ID] = true
	}
	return out, alarmed, typed, said
}

// The console says of a known value in clear what became of it in the user's file. A
// marker that mask made is the value again where the file holds it, or the project, if
// it is an address (resolve): then the file is as the sandbox wrote it.
const (
	wentAsMarker = "taken to the real disk as its marker"
	wentAsValue  = "taken to the real disk as it is: the project has the value there already"
)

// tellMasked raises what mask has to say, once it is known which of the markers became
// their values again: those of put.
func (p *Projector) tellMasked(said []alarm.Event, put map[string]bool) {
	for _, ev := range said {
		if ev.Detail == "" {
			ev.Detail = wentAsMarker
			if put[ev.MarkerID] {
				ev.Detail = wentAsValue
			}
		}
		p.raise(ev)
	}
}

// What the sandbox writes to the user's own disk in clear, and what is a known value, is a
// guess or a leak. As its marker it protects little there: the user has the value, and the
// sandbox has it too, since it wrote it. But the file is broken, and the sandbox, which
// reads its own text back, goes on and commits it. So in default mode a value that
// somebody can write without having read it here (detect.Guessable) reaches the disk as it
// was written, and the user is told once, in a notice. One that looks random is a leak, and
// what the user declared is theirs to say: these go as their markers, with an alarm, as
// all do in paranoid mode. What leaves the sandbox for anywhere else is not asked here.
//
// The file doesn't hold the value for that (entry.holders): a marker in the same write is
// no value there, and a host beside it binds nothing (newBindings). From the next
// projection on it is a file of the user's like any other.

// asTyped reports whether h, a known value that the sandbox wrote as text, goes to the
// user's disk as it was written.
func (p *Projector) asTyped(h detect.KnownHit, text string) bool {
	if h.Large || p.cfg.Engine.Paranoid() {
		return false
	}
	ent, ok := p.cfg.Store.Lookup(h.ID)
	return ok && !ent.ByUser() && detect.Guessable(h.Type, text)
}

// typedKind is what the console says of such a value, once in a run.
const typedKind = "the sandbox wrote text that is the same as a known value"

// tellTyped tells the user of h, which went to the file real as it was typed.
func (p *Projector) tellTyped(real string, h detect.KnownHit) {
	if p.typed[h.ID] {
		return
	}
	if p.typed == nil {
		p.typed = map[string]bool{}
	}
	p.typed[h.ID] = true
	p.notice(typedKind, real, func(ev *alarm.Event) {
		ev.MarkerID, ev.Type = h.ID, string(h.Type)
		ev.Detail = "your file has it as it was typed: nothing was changed or held back"
	})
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
		if !e.secret && !p.holds(e, ent) {
			if !told[m.ID] {
				p.tellStays(e, m, strings.HasPrefix(line[m.Start:], "__redacted_"))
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

// tellStays tells the user of m, a marker or a stand-in that the sandbox wrote to e,
// which doesn't hold its value. A marker left in a file shows, and that of an address opens
// nothing; a stand-in reads as a real address, name or key.
func (p *Projector) tellStays(e *entry, m marker.Match, isMarker bool) {
	switch {
	case !isMarker:
		p.notice("a stand-in written to a file that doesn't hold its value stays a stand-in: the file has no real value there", e.real, ofMarker(m.ID, m.Type))
	case !identifier(m.Type):
		p.notice("a credential's marker written to a file that doesn't hold it stays a marker", e.real, ofMarker(m.ID, m.Type))
	}
}

// ofMarker has a notice speak of a marker that the sandbox wrote.
func ofMarker(id string, t marker.Type) func(*alarm.Event) {
	return func(ev *alarm.Event) { ev.MarkerID, ev.Type, ev.OfMarker = id, string(t), true }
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
