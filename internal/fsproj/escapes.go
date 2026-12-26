package fsproj

import (
	"slices"
	"sort"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// The password of a URL has the marker of what a program reads there, without the escapes
// of the URL: the one that .env has too (detect.InURL). A line that the sandbox left as it
// was comes back byte for byte. In one that it wrote, the marker says nothing of escapes:
// where it stands does, and of several ways to write them the project knows its own.

// urlLine is a line of the projection where a URL has a password that needs escapes.
type urlLine struct {
	file          string
	before, after string // what is around the marker (around)
	times         int    // detect.InURL
	text          string // what the real file has for it
}

// around returns what stands beside line[s:e], as far as it tells one line from another:
// one can be a whole file.
func around(line string, s, e int) (before, after string) {
	const far = 512
	return strings.TrimLeft(line[max(0, s-far):s], " \t"), strings.TrimRight(line[e:min(len(line), e+far)], " \t\r\n")
}

// mostURLLines is how many lines are kept for one password. A project has a few, and what
// the sandbox writes gets a text that is read the same without them.
const mostURLLines = 200

// noteURLs notes how the passwords of URLs stand in e, those that need escapes there.
func (p *Projector) noteURLs(e *entry) {
	if e.kind != kindText || e.ends == nil {
		return
	}
	texts := map[string]store.Entry{} // of the values in e that need them
	seen := map[string]bool{}
	needs := func(v value) bool {
		if !seen[v.id] {
			seen[v.id] = true
			if ent, ok := p.cfg.Store.Lookup(v.id); ok && detect.NeedsEscapes(ent) {
				texts[v.id] = ent
			}
		}
		return texts[v.id].ID != ""
	}
	var lines []string
	for i := 0; i < len(e.vals); {
		j, from := sort.SearchInts(e.ends, e.vals[i].s+1), i
		for i++; i < len(e.vals) && j < len(e.ends) && e.vals[i].s < e.ends[j]; i++ {
		}
		vals := e.vals[from:i]
		if !slices.ContainsFunc(vals, needs) {
			continue
		}
		if lines == nil {
			lines = splitLines(string(e.p0))
		}
		if j < len(lines) {
			p.noteLine(e, lines[j], vals, texts)
		}
	}
}

// noteLine is noteURLs for one line of e's projection: vals are the values in it, texts
// those that need escapes.
func (p *Projector) noteLine(e *entry, line string, vals []value, texts map[string]store.Entry) {
	ms := standin.FindAll(p.cfg.Store, line)
	for _, v := range vals {
		ent, ok := texts[v.id]
		n := slices.IndexFunc(ms, func(m marker.Match) bool { return m.ID == v.id || ok && m.ID == readAs(ent) })
		if n < 0 {
			return // it is there in another way
		}
		if m := ms[n]; ok {
			if times := detect.InURL(line, m.Start, m.End); times > 0 {
				before, after := around(line, m.Start, m.End)
				p.noteURL(readAs(ent), urlLine{e.real, strings.Clone(before), strings.Clone(after), times, ent.Value})
			}
		}
		ms = ms[n+1:]
	}
}

// readAs returns the marker ID of what a program reads where a URL has ent's value.
func readAs(ent store.Entry) string {
	if ent.Reads == "" {
		return ent.ID
	}
	return ent.Reads
}

func (p *Projector) noteURL(id string, l urlLine) {
	known := p.inURLs[id]
	if i := slices.IndexFunc(known, func(k urlLine) bool {
		return k.file == l.file && k.before == l.before && k.after == l.after
	}); i >= 0 {
		known[i] = l
		return
	}
	if p.inURLs == nil {
		p.inURLs = map[string][]urlLine{}
	}
	if len(known) < mostURLLines {
		p.inURLs[id] = append(known, l)
	}
}

// spelling returns how the value of ent has to stand in the place of its marker m in line,
// one that the sandbox wrote into e: as it is, or in the password of a URL as it stood
// there in the same line, wherever that was, or else in the most similar one of the file.
// In a new line it is one that every program reads (detect.Spellings), of several the one
// that the most similar line has.
func (p *Projector) spelling(e *entry, line string, m marker.Match, ent store.Entry) string {
	times := detect.InURL(line, m.Start, m.End)
	if times == 0 {
		return ent.Value
	}
	texts := detect.Spellings(p.cfg.Store, ent, times)
	if ent.Reads != "" && texts[0] == ent.Value {
		return ent.Value // it is the marker of the text itself
	}
	before, after := around(line, m.Start, m.End)
	best, most := texts[0], -1
	for _, l := range p.inURLs[readAs(ent)] {
		same := l.before == before && l.after == after
		if l.times != times || l.file != e.real && !same && !slices.Contains(texts, l.text) {
			continue
		}
		n := alike(l.before, before, l.after, after)
		if same {
			n += 2 * (len(before) + len(after))
		}
		if l.file == e.real {
			n += len(before) + len(after)
		}
		if n > most {
			best, most = l.text, n
		}
	}
	return best
}

// alike returns how much two lines have in common around a place: from there to the left in
// a and b, and to the right in c and d.
func alike(a, b, c, d string) int {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	k := 0
	for k < len(c) && k < len(d) && c[k] == d[k] {
		k++
	}
	return n + k
}

// textOfURL returns the marker ID of text, by which a URL in the real file e gets ent's
// value. It is known from now on like any other that a file has.
func (p *Projector) textOfURL(e *entry, ent store.Entry, text string) string {
	o := p.origin(e.real)
	o.Rule, o.Unmatched = "url-password", ent.Unmatched
	mk, err := p.cfg.Store.Register(text, ent.Type, o)
	if err != nil {
		return ent.ID
	}
	id := marker.FindAll(mk)[0].ID
	p.cfg.Store.ReadAs(id, readAs(ent))
	return id
}
