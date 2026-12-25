package fsproj

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// A marker or a stand-in is longer or shorter than its value, and in a binary
// file everything behind it would move, while programs find what is in the
// file by its place. So a binary file with a known value in it is withheld,
// and the sandbox does without it.
//
// For two kinds of file that costs too much. A catalogue of gettext holds the
// address of who translated it, a font that of who drew it, and without them
// an app has lost its languages or a page its font. Their formats say where
// text stands that nothing goes by, and an address there is covered: written
// over with as many bytes (cover). A password, a token or a key in the file
// withholds it all the same, and so does an address in any other place.
//
// The cover is the value's own, made of its marker ID, and as long as the
// value. So whatever the sandbox makes of such a file, the value goes back
// into its place (uncover): into a copy, a file under another name, a changed
// one. A text with it in it gets the value's marker (unstandin). What can't be
// put back, an archive with its checksums or a piece of a cover, stays in the
// sandbox, and the user is told.

// coverLead begins every cover: it says what it is, and is what covers are
// found by. At least coverOwn letters of the value's own follow, so that no
// other value and no word reads like it.
const (
	coverLead = "redacted"
	coverOwn  = 6
)

var coverRE = regexp.MustCompile(coverLead + `[a-z2-7]{` + strconv.Itoa(coverOwn) + `}`)

// coverOf returns the cover of a value of n bytes with marker ID id, or "" for
// one that is too short for it.
func coverOf(id string, n int) string {
	if n < len(coverLead)+coverOwn {
		return ""
	}
	sum := sha256.Sum256([]byte("cover " + id))
	own := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
	return (coverLead + strings.Repeat(own, n/len(own)+1))[:n]
}

// coverable reports whether a value of type t can be covered: it says who or
// where somebody is, and opens nothing.
func coverable(t marker.Type) bool {
	return t == marker.Email || t == marker.Phone || t == marker.IP || t == marker.Hostname
}

// A reading is a way that text stands in a binary file: every byte is a
// character, or every second one, from the first byte on or from the next, as
// in UTF-16 of either order. A font has its names in both.
type reading struct{ first, step int }

var readings = []reading{{0, 1}, {0, 2}, {1, 2}}

func (r reading) of(b []byte) string {
	if r.step == 1 {
		return string(b)
	}
	out := make([]byte, 0, len(b)/r.step+1)
	for i := r.first; i < len(b); i += r.step {
		out = append(out, b[i])
	}
	return string(out)
}

// span returns the bytes of n characters, from the character at on.
func (r reading) span(at, n int) span {
	return span{r.first + at*r.step, r.first + (at+n-1)*r.step + 1}
}

// write puts text into b, from the character at on.
func (r reading) write(b []byte, at int, text string) {
	for i := range len(text) {
		b[r.first+(at+i)*r.step] = text[i]
	}
}

// cover returns the binary file b as the sandbox may see it, with the
// addresses in it covered, and the entries of those; nil if it may not. Without
// a known value that is b itself.
func (p *Projector) cover(b []byte) ([]byte, []store.Entry) {
	if p.cfg.Engine.ScanKnown(b) == nil {
		return b, nil
	}
	f, ok := fieldsOf(b)
	if !ok || p.cfg.Engine.Paranoid() { // what else is in it nobody knows
		return nil, nil
	}
	out := bytes.Clone(b)
	var ents []store.Entry
	var at []span
	for _, r := range readings {
		text, end := r.of(b), 0
		for _, h := range p.cfg.Engine.KnownHits(text) {
			if h.End <= end {
				continue // the host in an address that is covered
			}
			ent, ok := p.cfg.Store.InScope(h.ID)
			s := r.span(h.Start, h.End-h.Start)
			if !ok || h.Start < end || !coverable(ent.Type) || text[h.Start:h.End] != ent.Value || !f.hold(s) {
				return nil, nil
			}
			c := p.coverFor(ent)
			if c == "" {
				return nil, nil
			}
			r.write(out, h.Start, c)
			ents, at, end = append(ents, ent), append(at, s), h.End
		}
	}
	for _, r := range readings {
		if len(p.cfg.Engine.KnownHits(r.of(out))) > 0 {
			return nil, nil
		}
	}
	if !f.sameOrder(b, out) {
		return nil, nil
	}
	for _, s := range at {
		p.remember(out, s)
	}
	return out, ents
}

// coverFor returns the cover of ent's value, and remembers whose it is for as
// long as the sandbox may have it: the user can say meanwhile that the value is
// no secret, and the store forgets it (Exempt). It is "" if another value has
// the same one.
func (p *Projector) coverFor(ent store.Entry) string {
	c := coverOf(ent.ID, len(ent.Value))
	if c == "" {
		return ""
	}
	begins := c[:len(coverLead)+coverOwn]
	known := false
	for _, o := range p.coverOwner[begins] {
		if o.ID == ent.ID {
			known = true
		} else if coverOf(o.ID, len(o.Value)) == c {
			c = ""
		}
	}
	if !known {
		p.coverOwner[begins] = append(p.coverOwner[begins], ent)
	}
	return c
}

// ownerOf returns whose cover s begins with. all are those whose covers begin
// with the same letters: of ten thousand addresses two do so in one of twenty
// stores. ok is false if it is nobody's, or of two.
func ownerOf(all []store.Entry, s string) (ent store.Entry, ok bool) {
	for _, o := range all {
		switch c := coverOf(o.ID, len(o.Value)); {
		case !strings.HasPrefix(s, c) || len(c) < len(ent.Value):
		case len(c) == len(ent.Value):
			ok = false
		default:
			ent, ok = o, true
		}
	}
	return ent, ok
}

// covered is a cover in a text: where it begins, and whose it is.
type covered struct {
	at  int
	ent store.Entry
}

// covers finds the covers in s. whole is false if only the beginning of one is
// there.
func (p *Projector) covers(s string) (found []covered, whole bool) {
	const n = len(coverLead) + coverOwn
	var at []int
	for i := 0; ; i += len(coverLead) { // the word can stand before a cover: "redactedredacted..."
		next := strings.Index(s[i:], coverLead)
		if next < 0 {
			break
		}
		i += next
		if i+n <= len(s) && coverRE.MatchString(s[i:i+n]) {
			at = append(at, i)
		}
	}
	if at == nil {
		return nil, true
	}
	// Any value can have one: of another launch, or of another directory.
	if v := p.cfg.Store.Version(); p.coversAt != v {
		p.coversAt = v
		for _, ent := range p.cfg.Store.Entries() {
			if _, ok := p.cfg.Store.InScope(ent.ID); ok && coverable(ent.Type) {
				p.coverFor(ent)
			}
		}
	}
	whole = true
	for _, i := range at {
		all := p.coverOwner[s[i:i+n]]
		if len(all) == 0 {
			continue // another word
		}
		ent, ok := ownerOf(all, s[i:])
		if ok {
			found = append(found, covered{i, ent})
		}
		whole = whole && ok
	}
	return found, whole
}

// coverMarkers returns a text the sandbox wrote with the covers in it as
// markers: it printed a catalogue, and keeps what it read. What is no secret
// any more is itself.
func (p *Projector) coverMarkers(s string) string {
	found, _ := p.covers(s)
	var b strings.Builder
	last := 0
	for _, c := range found {
		b.WriteString(s[last:c.at])
		if _, ok := p.cfg.Store.InScope(c.ent.ID); ok {
			b.WriteString(c.ent.Marker())
		} else {
			b.WriteString(c.ent.Value)
		}
		last = c.at + len(c.ent.Value)
	}
	return b.String() + s[last:]
}

// uncover returns the binary file b, which the sandbox wrote as e, with the
// values back in the places of their covers, and false if the real disk can't
// have it. A value goes where its marker would (resolve).
func (p *Projector) uncover(e *entry, b []byte) ([]byte, bool) {
	if e.kind == kindBinary && !bytes.Equal(e.r0, e.p0) && len(standin.FindAll(p.cfg.Store, string(b))) > 0 {
		return nil, false // a catalogue made anew from its source, with the stand-in in that
	}
	out := b
	var put []span
	for _, r := range readings {
		found, whole := p.covers(r.of(b))
		if !whole || len(found) > 0 && container(b) != "" {
			return nil, false
		}
		for _, c := range found {
			if !e.holders[c.ent.ID] && !(identifier(c.ent.Type) && p.held[c.ent.ID]) {
				return nil, false
			}
			if !detect.Matched(c.ent) {
				return nil, false // hidden only in its place, which is another file: this one would show it
			}
			if &out[0] == &b[0] {
				out = bytes.Clone(b)
			}
			r.write(out, c.at, c.ent.Value)
			s := r.span(c.at, len(c.ent.Value))
			p.remember(b, s)
			put = append(put, s)
		}
	}
	return out, !p.piece(b, put)
}

// beside is how many bytes on either side of a cover are kept, with some of
// those it begins or ends with.
const (
	beside = 8
	some   = 5
)

// besideAt returns those of b from at on. Behind its end they are 0xff.
func besideAt(b []byte, at int) uint64 {
	k := [beside]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	copy(k[:], b[at:])
	return binary.LittleEndian.Uint64(k[:])
}

// remember keeps what the cover s in b begins and ends with, and what stands
// beside it, for piece. Many can stand beside the same bytes: a catalogue has a
// line per translator.
func (p *Projector) remember(b []byte, s span) {
	keep := func(pieces map[uint64]map[string]bool, k uint64, piece func(n int) []byte) {
		if pieces[k] == nil {
			pieces[k] = map[string]bool{}
		}
		for n := 1; n <= some; n++ {
			pieces[k][string(piece(n))] = true
		}
	}
	if s.lo >= beside {
		keep(p.coversAfter, besideAt(b, s.lo-beside), func(n int) []byte { return b[s.lo : s.lo+n] })
	}
	keep(p.coversBefore, besideAt(b, s.hi), func(n int) []byte { return b[s.hi-n : s.hi] })
}

// piece reports whether a piece of a cover is in b beside the whole ones: the
// sandbox cut a covered file, or changed a letter of the cover. Few letters
// don't say what they are, so a piece is known by what stands beside it, on one
// side at least, in a file of this launch. At the end of the file one letter is
// enough. Elsewhere it takes some: the sandbox may have put another address
// there, which begins or ends as the cover does.
func (p *Projector) piece(b []byte, whole []span) bool {
	if len(p.coversBefore) == 0 {
		return false
	}
	begins, ends := map[int]bool{}, map[int]bool{}
	for _, s := range whole {
		begins[s.lo], ends[s.hi] = true, true
	}
	for i := range len(b) + 1 {
		k, at := besideAt(b, i), min(i+beside, len(b))
		if !begins[at] && p.coversAfter[k][string(b[at:min(at+some, len(b))])] ||
			!ends[i] && p.coversBefore[k][string(b[max(i-some, 0):i])] {
			return true
		}
	}
	return false
}

// stays leaves the sandbox's version of e, p1, where it is: the real disk can't
// have it. A file that is still being written is looked at again.
func (p *Projector) stays(e *entry, p1 []byte, pfi fs.FileInfo) error {
	k := keyOf(pfi)
	k.racy = false
	switch {
	case e.pKey == k: // told already
		return nil
	case p.waits(e, pfi):
		if e.r0 == nil {
			p.waiting[e.proj] = e
		}
		return nil
	}
	if e.r0 == nil {
		p.notice("a binary file the sandbox created has a covered address in it that can't be put back; not written", e.real)
	} else if err := p.setAside(e, p1, "a change to a binary file with a covered address can't be taken: the sandbox's version is in the state directory"); err != nil {
		return err
	}
	e.pKey = k
	return nil
}

// span is a part of a file: its first byte and the one behind it.
type span struct{ lo, hi int }

// fields are the parts of a binary file that hold text.
type fields struct {
	text []span // by where they begin
	keys []span // those of them that the file is searched by, in its order
}

// fieldsOf reads the formats an address is covered in; false for another one,
// or for a file that doesn't keep to its format.
func fieldsOf(b []byte) (f fields, ok bool) {
	for _, read := range []func([]byte) (fields, bool){catalogueFields, fontFields, wrappedFontFields} {
		if f, ok = read(b); ok {
			break
		}
	}
	slices.SortFunc(f.text, func(a, b span) int { return cmp.Compare(a.lo, b.lo) })
	return f, ok
}

// hold reports whether the bytes s are in one of the fields.
func (f fields) hold(s span) bool {
	i, _ := slices.BinarySearchFunc(f.text, s.lo+1, func(t span, at int) int { return cmp.Compare(t.lo, at) })
	return i > 0 && s.hi <= f.text[i-1].hi
}

// sameOrder reports whether the keys are in out in the order they are in b in:
// a program finds one by it, and would miss others too.
func (f fields) sameOrder(b, out []byte) bool {
	for i := 1; i < len(f.keys); i++ {
		x, y := f.keys[i-1], f.keys[i]
		if bytes.Compare(b[x.lo:x.hi], b[y.lo:y.hi]) != bytes.Compare(out[x.lo:x.hi], out[y.lo:y.hi]) {
			return false
		}
	}
	return true
}

// catalogueFields reads a catalogue of gettext (messages.mo): the texts of the
// source, sorted, and their translations.
func catalogueFields(b []byte) (f fields, ok bool) {
	var o binary.ByteOrder = binary.LittleEndian
	switch {
	case bytes.HasPrefix(b, []byte("\x95\x04\x12\xde")):
		o = binary.BigEndian
	case !bytes.HasPrefix(b, []byte("\xde\x12\x04\x95")):
		return f, false
	}
	table := func(at int64, n int64) (out []span) {
		if at+8*n > int64(len(b)) {
			return nil
		}
		all := int64(0)
		for ; n > 0; n, at = n-1, at+8 {
			lo := int64(o.Uint32(b[at+4:]))
			hi := lo + int64(o.Uint32(b[at:]))
			if hi > int64(len(b)) {
				return nil
			}
			if all += hi - lo; all > int64(len(b)) {
				return nil // each text is there once: one that lies in others is no catalogue's
			}
			out = append(out, span{int(lo), int(hi)})
		}
		return out
	}
	if len(b) < 20 {
		return f, false
	}
	n := int64(o.Uint32(b[8:]))
	f.keys = table(int64(o.Uint32(b[12:])), n)
	texts := table(int64(o.Uint32(b[16:])), n)
	f.text = slices.Concat(f.keys, texts)
	return f, len(f.keys) > 0 && len(texts) > 0
}

// fontFields reads a TrueType or OpenType font: its table of names. One that is
// signed has none, since the signature is over that too. The sum of the table
// that a font has as well is not looked at by what loads fonts.
func fontFields(b []byte) (f fields, ok bool) {
	if len(b) < 12 || !slices.Contains([]string{"\x00\x01\x00\x00", "OTTO", "true"}, string(b[:4])) {
		return f, false
	}
	n := int(binary.BigEndian.Uint16(b[4:]))
	if 12+16*n > len(b) {
		return f, false
	}
	for i := range n {
		t := b[12+16*i:]
		lo := int64(binary.BigEndian.Uint32(t[8:]))
		hi := lo + int64(binary.BigEndian.Uint32(t[12:]))
		switch tag := string(t[:4]); {
		case hi > int64(len(b)):
			return f, false
		case tag == "name":
			f.text = append(f.text, span{int(lo), int(hi)})
		case tag == "DSIG" && hi-lo > 8: // eight bytes say that there is no signature
			return f, false
		}
	}
	return f, len(f.text) > 0
}

// wrappedFontFields reads a font behind the head that old browsers want there
// (.eot), unless the font is packed or encrypted.
func wrappedFontFields(b []byte) (f fields, ok bool) {
	if len(b) < 36 || string(b[34:36]) != "LP" || binary.LittleEndian.Uint32(b[12:])&0x10000004 != 0 {
		return f, false
	}
	at := int64(binary.LittleEndian.Uint32(b)) - int64(binary.LittleEndian.Uint32(b[4:]))
	if at < 36 || at > int64(len(b)) {
		return f, false
	}
	f, ok = fontFields(b[at:])
	for i := range f.text {
		f.text[i].lo += int(at)
		f.text[i].hi += int(at)
	}
	return f, ok
}
