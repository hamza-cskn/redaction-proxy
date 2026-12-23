package fsproj

import (
	"slices"
	"sort"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// value is where in a real text a value is that the sandbox has the marker
// of there, or the stand-in.
type value struct {
	s, e int
	id   string // the marker's
	as   string // what the sandbox wrote for it, "" in a line that it left as it was
}

// stayHidden is asked before m becomes what the real file name holds in place
// of old. The sandbox can put a marker where its value is none: where no rule
// finds a word that is hidden only where one does (detect.Matched), on another
// line, in code without its quotes, or where any value is none by what stands
// around it (detect's exemptions), under a key that says version. It can change
// what stands around a marker too. The next projection would show the value
// there. So what it would show is matched everywhere from then on, as a word
// if that hides it there, and is a value wherever it stands. The store is on
// the disk before the file is: git reads the real files, and so does the next
// run.
//
// This is tried on the text, not taken for granted, so that no exemption opens
// a way out, a new one neither. What shows all the same, one to three
// characters for instance, is not put back: m has the marker there then. In a
// line that the sandbox left as it was that would take the user's own text
// away. stayHidden reports false for it, and the change is not to be taken.
func (p *Projector) stayHidden(name string, old, m *merged) (bool, error) {
	if len(m.vals) == 0 {
		return true, nil
	}
	moved := map[string]bool{}
	for tries := 0; ; tries++ {
		open, err := p.inClear(name, m)
		if err == nil && len(open) == 0 {
			open, err = p.inClearAlone(name, old, m)
		}
		if err != nil {
			return false, err
		}
		if len(open) == 0 {
			return true, p.cfg.Store.Flush()
		}
		if p.widen(name, open, moved) {
			continue
		}
		if tries > 10 {
			open = m.vals // each hides the next one: a text made for that
		}
		if slices.ContainsFunc(open, func(v value) bool { return v.as == "" }) {
			return false, p.cfg.Store.Flush()
		}
		m.takeBack(open)
		for _, v := range open {
			ent, _ := p.cfg.Store.InScope(v.id)
			p.notice("a marker written where nothing would hide its value stays a marker: the file has no real value there", name,
				func(ev *alarm.Event) { ev.MarkerID, ev.Type, ev.OfMarker = v.id, string(ent.Type), true })
		}
	}
}

// widen has the values vals matched in more places than now: as a word, or
// what is that already, or more, wherever its bytes are. It reports whether
// that changes anything. moved has the ones the user was told of.
func (p *Projector) widen(name string, vals []value, moved map[string]bool) bool {
	wider := map[string]bool{}
	for _, v := range vals {
		ent, ok := p.cfg.Store.InScope(v.id)
		if _, done := wider[v.id]; done || !ok || detect.TooShort(ent.Value) {
			continue
		}
		how := store.AsWord
		if ent.Everywhere == store.AsWord || detect.Anywhere(ent) {
			how = store.AsBytes
		}
		wider[v.id] = p.cfg.Store.MatchEverywhere(v.id, how)
		if wider[v.id] && !moved[v.id] {
			moved[v.id] = true
			kind := "a marker written where no rule would hide its value"
			if p.byGit != nil {
				kind = "git put a value where no rule would hide it"
			}
			// The console offers "fp" with it: this is what undoes the change,
			// for what was only a guess.
			p.notice(kind, name, func(ev *alarm.Event) {
				ev.MarkerID, ev.Type = v.id, string(ent.Type)
				ev.Detail = "the value is hidden everywhere from now on, until you say it is no secret"
			})
		}
	}
	for _, w := range wider {
		if w {
			return true
		}
	}
	return false
}

// inClear returns the values of m that the next projection of the file name
// would show, in the next run too.
func (p *Projector) inClear(name string, m *merged) ([]value, error) {
	if len(m.vals) == 0 {
		return nil, nil
	}
	hidden, at, err := p.nextHidden(name, m)
	var out []value
	for _, v := range m.vals {
		if ent, ok := p.cfg.Store.InScope(v.id); ok && !p.cfg.Store.Exempted(ent.Value) && !hides(hidden, at(v.s), at(v.e)) && !p.readInClear(ent) {
			out = append(out, v)
		}
	}
	return out, err
}

// nextHidden returns the parts of m that the next projection of the file name
// hides, and where in them what has an offset in m.real is: in the file, if it
// will be read in another encoding than m's. One letter that the sandbox adds can
// do that, and then a word may be a part of one, or the file no text at all.
func (p *Projector) nextHidden(name string, m *merged) ([][2]int, func(int) int, error) {
	b, _ := m.enc.bytes(m.real)
	text, enc, ok := readText(b)
	if enc == m.enc {
		hidden, err := p.cfg.Engine.Hidden(name, m.real, p.nextProfile(name))
		return hidden, func(at int) int { return at }, err
	}
	var hidden [][2]int
	if !ok {
		for _, h := range p.cfg.Engine.KnownHits(string(b)) {
			hidden = append(hidden, [2]int{h.Start, h.End})
		}
		return hidden, m.enc.offsets(m.real), nil
	}
	hidden, err := p.cfg.Engine.Hidden(name, text, p.nextProfile(name))
	at := enc.offsets(text)
	for i, h := range hidden {
		hidden[i] = [2]int{at(h[0]), at(h[1])}
	}
	return hidden, m.enc.offsets(m.real), err
}

// inClearAlone returns the values the sandbox wrote into m that its line alone
// would show. The file has them hidden by another line, or by what its name
// says of the code in it, and git can print a line without both (git diff -U0).
// What a line of old shows as well is left out: that is nothing new. So are
// names of the code's, which git shows in any case (detect's Redact), what is
// too short to be matched, and what the sandbox reads elsewhere (readInClear).
func (p *Projector) inClearAlone(name string, old, m *merged) ([]value, error) {
	profile, mark := p.nextProfile(name), "+"
	if profile == detect.ProfileSecretHeavy {
		mark = "" // as gitexec reads the lines of a secret file
	}
	read := map[string][][2]int{} // many lines are the same
	var err error
	alone := func(m *merged, of func(v value) bool) (out []value) {
		from, to := 0, 0
		var hidden [][2]int
		for _, v := range m.vals {
			if err != nil || !of(v) {
				continue
			}
			if v.s >= to {
				from, to = m.lineAt(v.s)
				line, ok := mark+m.real[from:to], false
				if hidden, ok = read[line]; !ok {
					hidden, err = p.cfg.Engine.HiddenInOutput(line, profile)
					read[line] = hidden
				}
			}
			if !hides(hidden, v.s-from+len(mark), v.e-from+len(mark)) {
				out = append(out, v)
			}
		}
		return out
	}
	open := alone(m, func(v value) bool {
		ent, ok := p.cfg.Store.InScope(v.id)
		return v.as != "" && ok && !ent.Name && !detect.Anywhere(ent) && !detect.TooShort(ent.Value) && !p.readInClear(ent)
	})
	ids, was := map[string]bool{}, map[string]bool{}
	for _, v := range open {
		ids[v.id] = true
	}
	for _, v := range alone(old, func(v value) bool { return ids[v.id] }) {
		was[v.id] = true
	}
	return slices.DeleteFunc(open, func(v value) bool { return was[v.id] }), err
}

// hides reports whether the parts hidden, which are in order, hide all of
// text[s:e].
func hides(hidden [][2]int, s, e int) bool {
	for i := sort.Search(len(hidden), func(i int) bool { return hidden[i][1] > s }); i < len(hidden) && hidden[i][0] <= s && s < e; i++ {
		s = hidden[i][1]
	}
	return s >= e
}

// valuesIn returns where in the real text the values are that a redaction with
// these spans hides, whose text has the markers ms.
func (p *Projector) valuesIn(ms []marker.Match, spans []detect.Span) []value {
	var out []value
	longer := 0 // the real text before a span, up to there
	for _, s := range spans {
		at := s.Start + longer
		longer += len(s.Real) - (s.End - s.Start)
		for len(ms) > 0 && ms[0].Start < s.Start {
			ms = ms[1:]
		}
		if len(ms) == 0 || ms[0].Start != s.Start || ms[0].End != s.End {
			continue // a cut, or a string written in another way
		}
		if ent, ok := p.cfg.Store.InScope(ms[0].ID); ok && ent.Type == ms[0].Type {
			out = append(out, value{s: at, e: at + len(s.Real), id: ent.ID})
		}
	}
	return out
}

// valuesOf returns the values in line j of e's projection, counted from the
// start of the real text it stands for.
func (e *entry) valuesOf(j int) []value {
	if e.ends == nil {
		return nil // the projection is the real text
	}
	from := 0
	if j > 0 {
		from = e.ends[j-1]
	}
	var out []value
	for i := sort.Search(len(e.vals), func(i int) bool { return e.vals[i].s >= from }); i < len(e.vals) && e.vals[i].s < e.ends[j]; i++ {
		v := e.vals[i]
		out = append(out, value{s: v.s - from, e: v.e - from, id: v.id})
	}
	return out
}

// fill puts the text behind e's cuts in their place in line, one that the
// sandbox wrote, and moves its values along. It reports false when the line
// has a cut of another file's.
func (e *entry) fill(line string, vals []value) (string, []value, bool) {
	all := true
	var b strings.Builder
	last, n := 0, 0
	move := func(to int) { // those before to, by what is longer up to last
		for ; n < len(vals) && vals[n].s < to; n++ {
			vals[n].s, vals[n].e = vals[n].s+b.Len()-last, vals[n].e+b.Len()-last
		}
	}
	for _, c := range detect.CutPattern.FindAllStringIndex(line, -1) {
		text, ok := e.cuts[line[c[0]:c[1]]]
		if !ok {
			all = false
			continue
		}
		move(c[0])
		b.WriteString(line[last:c[0]])
		b.WriteString(text)
		last = c[1]
	}
	move(len(line))
	b.WriteString(line[last:])
	return b.String(), vals, all
}

// lineAt returns where the line of m that has the offset at starts and ends.
func (m *merged) lineAt(at int) (int, int) {
	i := sort.SearchInts(m.ends, at+1)
	if i == 0 {
		return 0, m.ends[0]
	}
	return m.ends[i-1], m.ends[i]
}

// takeBack puts what the sandbox wrote for vals, some of m's and in their
// order, in the place of the values.
func (m *merged) takeBack(vals []value) {
	var b strings.Builder
	var left []value
	last, i, j := 0, 0, 0
	until := func(at int) { // the text from last on, with the lines that end in it and the values
		longer := b.Len() - last
		for ; i < len(m.ends) && m.ends[i] <= at; i++ {
			m.ends[i] += longer
		}
		for ; j < len(m.vals) && m.vals[j].s < at; j++ {
			v := m.vals[j]
			left = append(left, value{v.s + longer, v.e + longer, v.id, v.as})
		}
		b.WriteString(m.real[last:at])
	}
	for _, v := range vals {
		until(v.s)
		b.WriteString(v.as)
		last = v.e
		j++ // v
	}
	until(len(m.real))
	m.real, m.vals = b.String(), left
}

// keepHidden is stayHidden for a file as it is, that other rules read from now
// on, under the name real. What they can't hide is seen.
func (p *Projector) keepHidden(real string, e *entry) error {
	_, err := p.stayHidden(real, &merged{}, e.merged())
	return err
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

// movedFrom returns the files gone that had something hidden, by their size and
// their content: a directory that gets another name can have thousands of files
// with the same size. Files that are the same in all are there once.
func movedFrom(gone []*entry) map[int64]map[string][]*entry {
	from := map[int64]map[string][]*entry{}
	for _, e := range gone {
		if len(e.vals) == 0 {
			continue
		}
		text := string(e.file(e.r0))
		n := int64(len(text))
		if from[n] == nil {
			from[n] = map[string][]*entry{}
		}
		if !slices.ContainsFunc(from[n][text], func(o *entry) bool { return slices.Equal(o.vals, e.vals) }) {
			from[n][text] = append(from[n][text], e)
		}
	}
	return from
}

// arrived projects a real file that is new since the last pass. It may be one
// that got another name (movedFrom), and by that name other rules read it: what
// is a password in config.yml is code in config.go.
func (p *Projector) arrived(real string, info fileInfo, moved map[int64]map[string][]*entry) error {
	fi, err := p.real.Lstat(real)
	if err != nil {
		return nil // gone meanwhile
	}
	if same := moved[fi.Size()]; same != nil {
		for _, e := range same[string(mustRead(p.real, real))] {
			if err := p.keepHidden(real, e); err != nil {
				return err
			}
		}
	}
	return p.project(real, info)
}

// merged is e as it is.
func (e *entry) merged() *merged {
	return &merged{string(e.r0), string(e.p0), e.ends, e.vals, e.enc}
}
