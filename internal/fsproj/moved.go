package fsproj

import (
	"cmp"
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
	id   string // the marker's, or that of the text by which a URL has the value (store.Entry.Reads)
	as   string // what the sandbox wrote for it, "" in a line that it left as it was
}

// stayHidden is asked before m becomes what the real file name holds in place
// of old. The sandbox can put a marker where its value is none: where no rule
// finds a word that is hidden only where one does (detect.InPlaceOnly), on
// another line, in code without its quotes, or where any value is none by what
// stands around it (detect's exemptions), under a key that says version. It can
// change what stands around a marker too. The next projection would show the
// value there.
//
// So such a word is hidden at that place from then on (place), and any other
// value everywhere (widen). The first is an ordinary edit, and as a marker in
// all files the word would break the project. What stands at an exempt place is
// matched as a word if that hides it there, and is a value wherever it stands.
// The caller has the store on the disk before the file is, or as soon as it can,
// if somebody else wrote that: git reads the real files, and so does the next run.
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
	told := map[string]bool{}
	if err := p.placeNew(name, old, m, told); err != nil {
		return false, err
	}
	for tries := 0; ; tries++ {
		open, err := p.inClear(name, m, p.shown(name))
		if err == nil && len(open) == 0 {
			open, err = p.inClearAlone(name, old, m)
		}
		if err != nil || len(open) == 0 {
			return err == nil, err
		}
		can := m.inStrings(open)
		if placed, err := p.place(name, m, can, told); err != nil {
			return false, err
		} else if placed || p.widen(name, can, told) {
			continue
		}
		if tries > 10 {
			open = m.vals // each hides the next one: a text made for that
		}
		if slices.ContainsFunc(open, func(v value) bool { return v.as == "" }) {
			return false, nil
		}
		m.takeBack(open)
		for _, v := range open {
			ent, _ := p.cfg.Store.InScope(v.id)
			p.notice("a marker written where nothing would hide its value stays a marker: the file has no real value there", name, ofMarker(v.id, ent.Type))
		}
	}
}

// newFile is a file that the store knows nothing of: a value is hidden in it at
// the places that are known, and not elsewhere because of them.
const newFile = "\x00new"

// placeNew has the values hidden where they stand in m that no rule finds there,
// and that only the rest of the file hides: a copy of it can lack the rest.
func (p *Projector) placeNew(name string, old, m *merged, told map[string]bool) error {
	if !slices.ContainsFunc(m.vals, func(v value) bool { return p.cfg.Store.Holds(v.id, p.shown(name)) }) {
		return nil // the rest hides none
	}
	open, err := p.newly(name, old, m, newFile)
	if err != nil || len(open) == 0 {
		return err
	}
	_, err = p.place(name, m, m.inStrings(open), told)
	return err
}

// inStrings returns those of vals that can be hidden where they stand in m: elsewhere in
// a JSON document than in its strings nothing hides one.
func (m *merged) inStrings(vals []value) (out []value) {
	in := detect.InStrings(m.real)
	for _, v := range vals {
		if in(v.s, v.e) {
			out = append(out, v)
		}
	}
	return out
}

// newly returns the values of m that would show in the file name if the store
// knew of it what ref says (detect.Hidden, newFile). A line that the user wrote,
// and that was so in old too, is left out.
func (p *Projector) newly(name string, old, m *merged, ref string) ([]value, error) {
	open, err := p.inClear(name, m, ref)
	if err != nil || !slices.ContainsFunc(open, func(v value) bool { return v.as == "" }) {
		return open, err
	}
	was, err := p.inClear(name, old, ref)
	if err != nil {
		return nil, err
	}
	theirs := map[string][]int{} // where in a line
	eachLine(old.real, was, func(l string, at int, vals []value) {
		if len(vals) > 0 {
			in := make([]int, len(vals))
			for i, v := range vals {
				in[i] = v.s - at
			}
			theirs[l] = in
		}
	})
	same := map[int]bool{}
	eachLine(m.real, open, func(l string, at int, vals []value) {
		if len(vals) > 0 {
			for _, s := range theirs[l] {
				same[at+s] = true
			}
		}
	})
	return slices.DeleteFunc(open, func(v value) bool { return v.as == "" && same[v.s] }), nil
}

// noteMoved is told of what stayHidden let pass, the sandbox's work or git's for
// it. A value of m that is matched everywhere can stand there where no rule finds
// it. Then this store alone knows it, once the line is gone that gave it away
// (store.SetMoved). cuts are those that the sandbox has of the file (entry.cuts).
func (p *Projector) noteMoved(name string, old, m *merged, cuts map[string]string) error {
	if large := p.behindCuts(m, cuts); len(large) > 0 {
		hidden, at, err := p.nextHidden(name, m, detect.RulesOnly)
		if err != nil {
			return err
		}
		for _, v := range large {
			if !hides(hidden, at(v.s), at(v.e)) {
				p.cfg.Store.SetMoved(v.id)
			}
		}
	}
	strong := *m
	strong.vals = slices.DeleteFunc(slices.Clone(m.vals), func(v value) bool {
		ent, ok := p.cfg.Store.InScope(v.id)
		return !ok || ent.Moved || detect.InPlaceOnly(ent)
	})
	if len(strong.vals) == 0 {
		return nil
	}
	open, err := p.newly(name, old, &strong, detect.RulesOnly)
	for _, v := range open {
		p.cfg.Store.SetMoved(v.id)
	}
	return err
}

// behindCuts returns where in m the values are that are too large for a marker
// (store.Large).
func (p *Projector) behindCuts(m *merged, cuts map[string]string) (out []value) {
	if len(cuts) == 0 || m.ends == nil {
		return nil
	}
	from := 0
	for j, line := range splitLines(m.proj) {
		for _, c := range detect.CutPattern.FindAllString(line, -1) {
			if at := strings.Index(m.real[from:m.ends[j]], cuts[c]); at >= 0 && cuts[c] != "" {
				out = append(out, value{s: from + at, e: from + at + len(cuts[c]), id: p.cfg.Store.ID(cuts[c])})
			}
		}
		from = m.ends[j]
	}
	return out
}

// place has those of vals that are hidden only where a rule finds them hidden
// where they stand in m too, and reports whether that is new. The file name is
// then one that holds them at places of its own: what is said there besides
// stays hidden as well (store.SeenAt), but for what the sandbox reads (settle).
func (p *Projector) place(name string, m *merged, vals []value, told map[string]bool) (placed bool, err error) {
	if !detect.HasPlaces(name) {
		return false, nil
	}
	for _, v := range vals {
		ent, ok := p.cfg.Store.InScope(v.id)
		if !ok || !detect.InPlaceOnly(ent) || detect.TooShort(ent.Value) {
			continue
		}
		at, how, err := p.cfg.Engine.PlaceOf(m.real, v.s, v.e)
		if err != nil {
			return placed, err
		}
		first := !p.cfg.Store.Holds(v.id, p.shown(name))
		isNew, _ := p.cfg.Store.Move(v.id, p.shown(name), how, at)
		placed = placed || isNew
		if isNew && first && !told[v.id] {
			told[v.id] = true
			p.tellMoved(name, ent, "the value is hidden there from now on, and in the rest of this file; other files stay as they are")
		}
	}
	return placed, nil
}

// tellMoved tells the user of a value where no rule hides it. The console offers
// "fp" with it: this is what undoes the change, for what was only a guess.
func (p *Projector) tellMoved(name string, ent store.Entry, detail string) {
	kind := "a marker written where no rule would hide its value"
	if p.byGit != nil {
		kind = "git put a value where no rule would hide it"
	}
	p.notice(kind, name, func(ev *alarm.Event) { ev.MarkerID, ev.Type, ev.Detail = ent.ID, string(ent.Type), detail })
}

// widen has the values vals matched in more places than now: as a word, or
// what is that already, or more, wherever its bytes are. It reports whether
// that changes anything. told has the ones the user was told of.
func (p *Projector) widen(name string, vals []value, told map[string]bool) bool {
	wider, done := false, map[string]bool{}
	for _, v := range vals {
		ent, ok := p.cfg.Store.InScope(v.id)
		if done[v.id] || !ok || detect.TooShort(ent.Value) {
			continue
		}
		done[v.id] = true
		how := store.AsWord
		if ent.Everywhere == store.AsWord || detect.Anywhere(ent) {
			how = store.AsBytes
		}
		if !p.cfg.Store.MatchEverywhere(v.id, how) {
			continue
		}
		if wider = true; !told[v.id] {
			told[v.id] = true
			p.tellMoved(name, ent, "the value is hidden everywhere from now on, until you say it is no secret")
		}
	}
	return wider
}

// settle has the next projection of the file name hide and show the moved
// values where m does, the file as the sandbox has it. A line that was moved
// stays hidden in the file, whatever becomes of the words around it. The word
// that the sandbox reads there in clear, or wrote itself, is no news to it.
func (p *Projector) settle(name string, m *merged) error {
	hidden := make([][2]int, len(m.vals))
	for i, v := range m.vals {
		hidden[i] = [2]int{v.s, v.e}
	}
	return p.settleAs(name, m, hidden)
}

// settleAs is settle for a text that has the parts hidden from the sandbox.
func (p *Projector) settleAs(name string, m *merged, hidden [][2]int) error {
	file := p.shown(name)
	at, err := p.cfg.Engine.MovedIn(m.real, false, file)
	if p.joins(file, slices.DeleteFunc(slices.Clone(at), func(v detect.MovedValue) bool { return !hides(hidden, v.Start, v.End) })) {
		at, err = p.cfg.Engine.MovedIn(m.real, false, file)
	}
	var lines []string
	for _, v := range at {
		if v.Seen == store.InClear || hides(hidden, v.Start, v.End) {
			continue
		}
		if m.ends != nil {
			if lines == nil {
				lines = splitLines(m.proj)
			}
			if detect.CutPattern.MatchString(lines[sort.SearchInts(m.ends, v.Start+1)]) {
				continue // it can be behind the cut
			}
		}
		p.cfg.Store.Show(v.ID, file, v.Place)
	}
	return err
}

// joins notes the places of file that it has from another one, or where a part
// of what is around the value changed, and reports whether there are any. Of one
// that nobody knows it notes how its line looks to git.
func (p *Projector) joins(file string, at []detect.MovedValue) bool {
	any := false
	for _, v := range at {
		switch v.Seen {
		case store.ByPlace:
			isNew, _ := p.cfg.Store.Move(v.ID, file, 0, v.Place)
			any = any || isNew
		case store.ByFile:
			p.cfg.Store.Move(v.ID, file, 0, store.Place{Loose: v.Place.Loose})
		}
	}
	return any
}

// comes is asked before the real file is projected with a text that it has now.
// The user can have renamed the file, copied or split it, or changed a line that
// a value was moved to: what is known of the places goes along.
func (p *Projector) comes(real, text string) error {
	old := &merged{}
	if e := p.byReal[real]; e != nil && e.kind == kindText {
		old = e.merged()
	}
	if err := p.settle(real, old); err != nil {
		return err
	}
	at, err := p.cfg.Engine.MovedIn(text, false, p.shown(real))
	if err != nil || !p.joins(p.shown(real), at) {
		return err
	}
	return p.settle(real, old)
}

// brought is asked before a file is projected that git changed for the sandbox.
// The lines stay hidden in it that staysHidden says. In a file that had no value
// at such a place so far, that says nothing about the other lines.
func (p *Projector) brought(real, text string, enc encoding) error {
	m := &merged{real: text, enc: enc, vals: p.staysHidden(text, p.byGit.joined[real])}
	before, err := p.byPlace(p.shown(real), text, false)
	if err != nil {
		return err
	}
	// What can't be hidden is seen, as with keepHidden.
	if _, err := p.stayHidden(real, &merged{}, m); err != nil {
		return err
	}
	if p.byGit.joined[real] {
		if err := p.noteMoved(real, &merged{}, m, nil); err != nil {
			return err
		}
	}
	now, err := p.byPlace(p.shown(real), text, false)
	if err != nil {
		return err
	}
	if before == nil && now != nil {
		hidden, _, err := p.nextHidden(real, m, newFile)
		if err != nil {
			return err
		}
		if err := p.settleAs(real, m, hidden); err != nil {
			return err
		}
	}
	return p.cfg.Store.Flush()
}

// settleAll is settle for all files, when a value has a new place: a file that
// has the same line in clear goes on having it so.
func (p *Projector) settleAll() {
	for p.moves != p.cfg.Store.Moves() {
		p.moves = p.cfg.Store.Moves()
		for _, e := range p.byReal {
			if e.kind != kindText {
				continue
			}
			if err := alone(func() error { return p.settle(e.real, e.merged()) }); err != nil {
				p.cfg.Log.Error("what a file has in clear is not known", "path", p.shown(e.real), "err", err) // more is hidden in it
			}
		}
	}
}

// byPlace returns the parts of text, a file's content or, alone, lines of it,
// where a moved value is hidden by its place in the file with Origin.Ref ref.
func (p *Projector) byPlace(ref, text string, alone bool) (hidden [][2]int, err error) {
	at, err := p.cfg.Engine.MovedIn(text, alone, ref)
	for _, v := range at {
		if v.Seen != store.InClear {
			hidden = append(hidden, [2]int{v.Start, v.End})
		}
	}
	return hidden, err
}

// inClear returns the values of m that the next projection of the file name
// would show, in the next run too. ref is the file that has the moved ones.
func (p *Projector) inClear(name string, m *merged, ref string) ([]value, error) {
	if len(m.vals) == 0 {
		return nil, nil
	}
	hidden, at, err := p.nextHidden(name, m, ref)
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
func (p *Projector) nextHidden(name string, m *merged, ref string) ([][2]int, func(int) int, error) {
	b, _ := m.enc.bytes(m.real)
	text, enc, ok := readText(b)
	if enc == m.enc {
		hidden, err := p.cfg.Engine.Hidden(name, m.real, p.nextProfile(name), ref)
		return hidden, func(at int) int { return at }, err
	}
	if !ok {
		if ref == detect.RulesOnly { // which read no such file
			return nil, m.enc.offsets(m.real), nil
		}
		hidden, err := p.byPlace(ref, string(b), false)
		for _, h := range p.cfg.Engine.KnownHits(string(b)) {
			hidden = append(hidden, [2]int{h.Start, h.End})
		}
		return inOrder(hidden), m.enc.offsets(m.real), err
	}
	hidden, err := p.cfg.Engine.Hidden(name, text, p.nextProfile(name), ref)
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
	read := map[string][][2]int{} // many lines are the same
	open := func(m *merged, of func(v value) bool) (out []value, err error) {
		from, to := 0, 0
		var hidden [][2]int
		for _, v := range m.vals {
			if !of(v) {
				continue
			}
			if v.s >= to {
				from, to = m.lineAt(v.s)
				line, ok := m.real[from:to], false
				if hidden, ok = read[line]; !ok {
					if hidden, err = p.hiddenAlone(name, line); err != nil {
						return nil, err
					}
					read[line] = hidden
				}
			}
			if !hides(hidden, v.s-from, v.e-from) {
				out = append(out, v)
			}
		}
		return out, nil
	}
	now, err := open(m, func(v value) bool {
		ent, ok := p.cfg.Store.InScope(v.id)
		return v.as != "" && ok && !ent.Name && !detect.Anywhere(ent) && !detect.TooShort(ent.Value) && !p.readInClear(ent)
	})
	if err != nil {
		return nil, err
	}
	ids, before := map[string]bool{}, map[string]bool{}
	for _, v := range now {
		ids[v.id] = true
	}
	was, err := open(old, func(v value) bool { return ids[v.id] })
	for _, v := range was {
		before[v.id] = true
	}
	return slices.DeleteFunc(now, func(v value) bool { return before[v.id] }), err
}

// hiddenAlone returns the parts of line that are hidden when git prints it alone, as a
// line of the file name.
func (p *Projector) hiddenAlone(name, line string) ([][2]int, error) {
	profile, mark := p.nextProfile(name), "+"
	if profile == detect.ProfileSecretHeavy {
		mark = "" // as gitexec reads the lines of a secret file
	}
	hidden, err := p.cfg.Engine.HiddenInOutput(mark+line, profile)
	if err != nil {
		return nil, err
	}
	for i := range hidden {
		hidden[i][0] -= len(mark)
		hidden[i][1] -= len(mark)
	}
	at, err := p.byPlace(p.shown(name), line, true)
	return inOrder(append(hidden, at...)), err
}

// inOrder returns the parts of a text as hides wants them.
func inOrder(parts [][2]int) [][2]int {
	slices.SortFunc(parts, func(a, b [2]int) int { return cmp.Or(a[1]-b[1], a[0]-b[0]) })
	return parts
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
			id := ent.ID
			if s.Real != ent.Value {
				if text, ok := p.cfg.Store.Find(s.Real); ok && text.Reads == id {
					id = text.ID
				}
			}
			out = append(out, value{s: at, e: at + len(s.Real), id: id})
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
	if _, err := p.stayHidden(real, &merged{}, e.merged()); err != nil {
		return err
	}
	if err := p.settle(real, e.merged()); err != nil {
		return err
	}
	return p.cfg.Store.Flush()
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
		b, _ := p.real.ReadFile(real)
		for _, e := range same[string(b)] {
			if err := p.keepHidden(real, e); err != nil {
				return err
			}
			if p.byGit == nil {
				continue // the user's work
			}
			if err := p.noteMoved(real, &merged{}, e.merged(), e.cuts); err != nil {
				return err
			}
		}
	}
	return p.project(real, info)
}

// merged is e as it is.
func (e *entry) merged() *merged {
	return &merged{real: string(e.r0), proj: string(e.p0), ends: e.ends, vals: e.vals, enc: e.enc}
}
