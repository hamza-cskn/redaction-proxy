package fsproj

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Containers a text scrubber can't see into, by their magic.
var containers = []struct {
	name  string
	magic []byte
	at    int
}{
	{"zip archive", []byte("PK\x03\x04"), 0},
	{"gzip data", []byte{0x1f, 0x8b}, 0},
	{"xz data", []byte("\xfd7zXZ\x00"), 0},
	{"bzip2 data", []byte("BZh"), 0},
	{"zstd data", []byte{0x28, 0xb5, 0x2f, 0xfd}, 0},
	{"7z archive", []byte("7z\xbc\xaf\x27\x1c"), 0},
	{"SQLite database", []byte("SQLite format 3\x00"), 0},
	{"tar archive", []byte("ustar"), 257},
}

func container(b []byte) string {
	for _, c := range containers {
		if len(b) >= c.at+len(c.magic) && bytes.Equal(b[c.at:c.at+len(c.magic)], c.magic) {
			return c.name
		}
	}
	return ""
}

// origin of a value found in a workspace file.
func (p *Projector) origin(real string) store.Origin {
	o := store.Origin{Source: store.SourceFile, Ref: p.shown(real), Changed: store.Now(), Ignored: p.ignore[real]}
	if fi, err := p.real.Stat(real); err == nil {
		o.Changed = store.ChangedOf(fi)
	}
	return o
}

// ofName is origin for a text that is the file's name or, of a link, its target: what
// the file's content shows as it is, that shows too (detect.Unredacted). The content is
// read by its name, and needs no telling.
func (p *Projector) ofName(real string) store.Origin {
	o := p.origin(real)
	o.AsIs = p.cfg.Engine.AsIs(real, p.profile(real), o.Ignored)
	return o
}

// ShownAsIs returns how many of the files that the sandbox has show as it is what only
// a rule would hide: the project's tests by their names, and what the user approved.
func (p *Projector) ShownAsIs() (tests, approved int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for real, e := range p.byReal {
		if e.kind != kindText {
			continue
		}
		switch p.cfg.Engine.AsIs(real, p.profile(real), p.ignore[real]) {
		case store.AsIsTests:
			tests++
		case store.AsIsAll:
			approved++
		}
	}
	return tests, approved
}

// project projects one real path, or records why it is withheld. Of one that can't
// be searched for secrets (detect.Failed) the sandbox has nothing.
func (p *Projector) project(real string, info fileInfo) error {
	fi, err := p.real.Lstat(real)
	if err != nil {
		return nil // gone meanwhile
	}
	err = p.search(real, fi, notShownYet, func() error { return p.projectFile(real, fi, info) })
	if e := p.byReal[real]; e != nil && unsearched(err) {
		p.unproject(e.proj)
		p.forget(e)
	}
	return err
}

// projectFile is project for what is at the real path: fi.
func (p *Projector) projectFile(real string, fi fs.FileInfo, info fileInfo) error {
	e := &entry{real: real, mode: fi.Mode().Perm(), rKey: keyOf(fi), tracked: info.tracked, secret: info.secret,
		holders: map[string]bool{}, written: map[string]map[string]bool{}}
	var spans []detect.Span
	var ok bool
	var err error
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		ok, err = p.redactLink(e)
	case !fi.Mode().IsRegular():
		p.Withheld[real] = "not a regular file"
	case fi.Size() > p.cfg.MaxFile:
		p.Withheld[real] = "larger than the projection limit"
	default:
		spans, ok, err = p.redactFile(e)
	}
	if err != nil || !ok {
		return err
	}
	ms := standin.FindAll(p.cfg.Store, string(e.p0))
	for _, m := range ms {
		if ent, ok := p.cfg.Store.InScope(m.ID); ok && ent.Type == m.Type {
			p.hold(e, m.ID, m.Type)
		}
	}
	e.vals = p.valuesIn(ms, spans)
	e.json = len(e.holders) > 0 && detect.JSONDocument(string(e.r0))
	if e.proj, err = p.projectName(real); err != nil {
		return err
	}
	if !p.isLeft(e) { // or e.pKey stays none, and the next pass sees a change
		if err := p.room(e); err != nil {
			return err
		}
		if err := p.writeProj(e); err != nil {
			// Half of it, or nothing, is there now. It is a new file for the next
			// pass, not one that the sandbox deleted or changed.
			p.proj.RemoveAll(e.proj)
			if old := p.byReal[real]; old != nil {
				p.proj.Remove(old.proj)
				p.forget(old)
			}
			return err
		}
	}
	p.byReal[real], p.byProj[e.proj] = e, e
	p.noteLines(e)
	p.noteURLs(e)
	delete(p.deleted, e.proj)
	delete(p.local, e.proj)
	if p.profile(real) != p.nextProfile(real) {
		return p.keepHidden(real, e)
	}
	return nil
}

// hold notes that the sandbox gets the marker id in e.
func (p *Projector) hold(e *entry, id string, t marker.Type) {
	e.holders[id] = true
	if identifier(t) {
		p.held[id] = true
	}
}

// redactLink reads the link e and redacts its target. It reports false if there is
// none any more.
func (p *Projector) redactLink(e *entry) (bool, error) {
	target, err := p.real.Readlink(e.real)
	if err != nil {
		return false, nil
	}
	res, err := p.cfg.Engine.Redact(target, detect.ProfileDefault, p.ofName(e.real))
	e.kind, e.r0, e.p0, e.seen = kindLink, []byte(target), []byte(res.Text), res.Seen
	return true, err
}

// redactFile reads the file e and redacts it. It reports false if it is gone, or
// withheld.
func (p *Projector) redactFile(e *entry) (spans []detect.Span, ok bool, err error) {
	b, err := p.real.ReadFile(e.real)
	if err != nil {
		return nil, false, unlessGone(notShown, err)
	}
	if c := container(b); c != "" && !PublishedWrapper(b) {
		p.Withheld[e.real] = c + ": a scrubber can't see into it"
		return nil, false, nil
	}
	text, enc, isText := readText(b)
	if !isText {
		ok, err = p.redactBinary(e, b)
		return nil, ok, err
	}
	e.r0, e.enc = []byte(text), enc
	return p.redactText(e, text)
}

// redactBinary is redactFile for b, a file that is no text.
func (p *Projector) redactBinary(e *entry, b []byte) (bool, error) {
	e.kind, e.r0, e.seen = kindBinary, b, p.cfg.Store.Version()
	var covered []store.Entry
	e.p0, covered = p.cover(b)
	if moved, err := p.byPlace(p.shown(e.real), string(b), false); err != nil {
		return false, err
	} else if e.p0 == nil || moved != nil {
		p.Withheld[e.real] = "binary file holding a known value"
		return false, nil
	}
	for _, ent := range covered {
		p.hold(e, ent.ID, ent.Type)
	}
	if len(covered) > 0 {
		p.cfg.Log.Info("projected with the addresses in it covered", "path", p.shown(e.real), "addresses", len(covered))
		return true, nil
	}
	mixed, err := p.mixed(e.real, b)
	if err != nil {
		return false, err
	}
	if mixed {
		p.Withheld[e.real] = mixedText
	}
	return !mixed, nil
}

// redactText is redactFile for the text of e. The spans are what is hidden in it.
func (p *Projector) redactText(e *entry, text string) (spans []detect.Span, ok bool, err error) {
	if p.byGit != nil {
		was := ""
		if old := p.byReal[e.real]; old != nil {
			was = string(old.r0)
		}
		p.hostsBySandbox(e.real, was, text) // kept with what brought finds
		if err := p.brought(e.real, text, e.enc); err != nil {
			return nil, false, err
		}
	}
	if err := p.comes(e.real, text); err != nil {
		return nil, false, err
	}
	bs := p.newBindings(e.real, text)
	res, err := p.cfg.Engine.RedactFile(e.real, text, p.profile(e.real), p.origin(e.real))
	if err != nil {
		return nil, false, err
	}
	e.p0, e.seen = []byte(res.Text), res.Seen
	if p.names != nil {
		maps.Copy(p.names, res.Names)
	}
	if e.ends, e.cuts, ok = align(text, res); !ok {
		p.Withheld[e.real] = "what the sandbox changed in it could not be brought back"
		return nil, false, nil
	}
	if out := e.file(e.p0); !bytes.Equal(out, e.p0) {
		if open, err := p.inTheOpen(e.real, out, e.p0); err != nil {
			return nil, false, err
		} else if open {
			p.Withheld[e.real] = mixedText
			return nil, false, nil
		}
	}
	bindCredentials(p.cfg.Store, p.cfg.Engine, e.real, text, bs, false)
	return res.Spans, true, nil
}

// projectName redacts each component of a real path.
func (p *Projector) projectName(real string) (string, error) {
	parts := strings.Split(real, "/")
	for i, c := range parts {
		res, err := p.cfg.Engine.Redact(c, detect.ProfileDefault, p.ofName(real))
		if err != nil {
			return "", err
		}
		if res.Text == "" || strings.ContainsAny(res.Text, "/\x00") || res.Text == "." || res.Text == ".." {
			return "", fmt.Errorf("fsproj: a name in %q can't be projected", real)
		}
		if res.Text != c {
			for _, m := range standin.FindAll(p.cfg.Store, res.Text) {
				if identifier(m.Type) {
					p.held[m.ID] = true
				}
			}
		}
		parts[i] = res.Text
	}
	return strings.Join(parts, "/"), nil
}

// standins returns e's projected content as the sandbox gets it: a
// certificate or key the proxy can parse as a stand-in, data only, in place
// of its marker (scrub.Standins.Data). p0 keeps the markers; what the
// sandbox writes is read back through unstandin.
func (p *Projector) standins(e *entry) ([]byte, error) {
	if e.kind != kindText {
		return e.p0, nil
	}
	s, err := (&scrub.Standins{Store: p.cfg.Store}).Data(string(e.p0))
	return e.file([]byte(s)), err
}

// unstandin returns b, which the sandbox wrote as e, with the stand-ins and the
// covers in it as the markers of the values they stand for.
func (p *Projector) unstandin(e *entry, b []byte) []byte {
	if text, enc, ok := p.textOf(e, b); ok {
		if marked, ok := enc.bytes(scrub.StandinMarkers(p.cfg.Store, p.coverMarkers(text))); ok {
			return marked
		}
	}
	return b
}

// writeProj writes e's projected content and records its stat.
func (p *Projector) writeProj(e *entry) error {
	if dir := path.Dir(e.proj); dir != "." {
		if err := p.proj.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("fsproj: projection: %w", err)
		}
	}
	p.proj.RemoveAll(e.proj)
	if e.kind == kindLink {
		if err := p.proj.Symlink(string(e.p0), e.proj); err != nil {
			return fmt.Errorf("fsproj: projection: %w", err)
		}
	} else if b, err := p.standins(e); err != nil {
		return err
	} else if err := p.proj.WriteFile(e.proj, b, e.mode|0o200); err != nil {
		return fmt.Errorf("fsproj: projection: %w", err)
	} else if err := p.proj.Chmod(e.proj, e.mode|0o200); err != nil {
		return err
	}
	fi, err := p.proj.Lstat(e.proj)
	if err != nil {
		return err
	}
	e.pKey = keyOf(fi)
	return nil
}

// reproject takes a real-side change to the projection, unless the change
// would turn bytes the sandbox wrote into markers. If the real file can't be
// read, what the sandbox has of it stays, and so does what is known of that.
func (p *Projector) reproject(e *entry) error {
	err := p.project(e.real, fileInfo{tracked: e.tracked, secret: e.secret})
	ne := p.byReal[e.real]
	switch {
	case ne == e && err == nil: // gone, or withheld
		p.unproject(e.proj)
		p.forget(e)
		if why := p.Withheld[e.real]; why != "" {
			p.notice("the sandbox doesn't see this file any more", e.real, func(ev *alarm.Event) { ev.Detail = why })
		}
	case ne != e && ne != nil:
		ne.written, ne.told = e.written, e.told
		if ne.proj != e.proj {
			p.proj.Remove(e.proj)
			delete(p.byProj, e.proj)
		}
		// What was hidden in a text can still be in the file when it is none
		// any more, where no rule reads it: packed, or in an encoding unread here.
		if e.kind == kindText && ne.kind == kindBinary && !bytes.Equal(e.r0, e.p0) {
			p.unproject(ne.proj)
			p.forget(ne)
			p.Withheld[ne.real] = "it was a text with hidden values, and is no text any more"
			p.notice("was a text with hidden values, and is no text any more; the sandbox doesn't see it until the next launch", ne.real)
		}
	}
	return staysUndone(notShown, err)
}

// forget drops e: there is no such file any more, or it is a new one from now on.
func (p *Projector) forget(e *entry) {
	p.repoOf(e) // if it was a piece of one
	delete(p.byReal, e.real)
	delete(p.byProj, e.proj)
}

// rescrub projects e again with the grown dictionary. A newly known value in
// a line the sandbox wrote is a value the sandbox wrote in clear: it is
// alarmed, and redacted in the projection like any other.
func (p *Projector) rescrub(e *entry) {
	if err := alone(func() error { return p.scrubAgain(e) }); err != nil {
		p.hide(e, err)
	}
}

func (p *Projector) scrubAgain(e *entry) error {
	e.behind = false
	if e.kind != kindText {
		return nil
	}
	for line, ids := range e.written {
		for _, h := range p.cfg.Engine.SentHits(line) {
			if !ids[h.ID] && (!h.Large || e.tell(h.ID)) {
				p.raise(alarm.Event{Kind: "a value the sandbox wrote became known", MarkerID: h.ID, Type: string(h.Type), Path: e.real,
					Detail: "redacted in the projection"})
				if ids == nil {
					ids = map[string]bool{}
					e.written[line] = ids
				}
				ids[h.ID] = true
			}
		}
	}
	res, err := p.cfg.Engine.RedactFile(e.real, string(e.r0), p.profile(e.real), p.origin(e.real))
	if err != nil || res.Text == string(e.p0) {
		return err
	}
	pfi, err := p.proj.Lstat(e.proj)
	if err != nil {
		return nil
	}
	if !e.pKey.is(pfi) {
		if b, err := p.proj.ReadFile(e.proj); err != nil || !bytes.Equal(p.unstandin(e, b), e.file(e.p0)) {
			e.behind = true // the sandbox changed it meanwhile: the next pass merges, then this
			return nil
		}
	}
	return p.reproject(e)
}
