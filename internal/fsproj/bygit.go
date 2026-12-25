package fsproj

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Git changes the user's files for the sandbox. It brings other versions of
// them, and it puts lines of several versions together: a merge, a revert, a
// rebase. What made a value a secret where somebody wrote it can be missing in
// the result: the line above it, the comment around it, the file's name. No
// marker was written, so nothing asks stayHidden. But git moves lines whole:
//   - A line that the sandbox has seen, with a value hidden in it wherever it
//     stood, has it hidden wherever git puts it.
//   - A line that it hasn't seen has hidden what all versions hide in it that
//     git may have it from.
//   - In a line that none of them has every known value is hidden, a plain word
//     too, which elsewhere is only where a rule finds it. Git changes a line's
//     $Id$, and puts in how somebody solved the same conflict before (rerere).
//     But if one of them can't be read, or not in time, it can be that one's
//     line, with a value that nobody knows: then all of the line is one.
//
// A whole version that git brings, and whose lines the sandbox hasn't seen, is
// taken for what it is: the user's file. Those that git made for the sandbox
// are looked at when it makes them.

// lines has what is hidden in a line of text wherever it stands, by the line,
// counted from its start. Nothing: it is shown in clear somewhere. nil: nobody
// is known to have the line.
type lines map[string][]value

// GitsWork is what a command of the sandbox's that changed files did, as git
// tells it.
type GitsWork struct {
	Repo string // the repository's directory in the workspace, "." or "a/b"
	// Versions of files, as git's hashes by the file's path: those it took
	// lines from, besides the files as they were, and those that it made of
	// them and that are in no file. Both are nil for a command that only brings
	// whole versions.
	From, Made map[string][]string
	// Labels are what it writes itself behind the marks of a conflict: a
	// branch's name, a commit's subject.
	Labels []string
	// Read returns the content of a version by its hash, and false if it can't be
	// read. End is called when no other is asked for now.
	Read func(hash string) (text string, ok bool)
	End  func()
}

// forVersions is how long the versions are searched that git took lines from: a
// command can take them from thousands. Those that it made are read whatever it
// takes, as git shows them later on.
const forVersions = 2 * time.Minute

// gitsWork is one whose files aren't projected yet.
type gitsWork struct {
	GitsWork
	joined map[string]bool // the real files that are none of these versions
	lines  lines           // their lines that the sandbox hasn't seen
	again  bool            // the next pass needs this too (askAgain)
}

// WhileGit runs git for the sandbox, a command that changes the user's files,
// and is Sync then. Until git has ended nothing is projected: half way, a file
// has its new name while the index has the old one, and nobody could say what
// it was.
func (p *Projector) WhileGit(ctx context.Context, git func() GitsWork) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.askAll()
	p.byGit = &gitsWork{GitsWork: git(), joined: map[string]bool{}, lines: lines{}}
	return p.sync(ctx)
}

// noteLines notes what is hidden in the lines of e and what is shown. Git can't
// move a line of a file that it doesn't have: a .env has the lines of its
// template, and what is hidden in it is an example there. A file with a
// conflict in it is no witness: with both sides in it, its brackets don't pair,
// it isn't read as code, and what a guess finds in it stays hidden. Nor is a
// line followed for a value at a place that only the store knows. It is found at
// that in all files, and trace asks the versions that git had it from.
func (p *Projector) noteLines(e *entry) {
	if p.lines == nil || !e.witness() {
		return
	}
	text := string(e.r0)
	eachLine(text, p.byRules(e), func(l string, _ int, vals []value) {
		if _, ok := p.lines[l]; !ok && len(vals) > 0 && !e.secret {
			p.lines[strings.Clone(l)] = nil
			p.unasked = true
		}
	})
	p.lines.note(text, e.vals)
}

// byRules returns those of e's values that a rule hides there.
func (p *Projector) byRules(e *entry) []value {
	if !slices.ContainsFunc(e.vals, func(v value) bool { return p.cfg.Store.Holds(v.id, p.shown(e.real)) }) {
		return e.vals
	}
	hidden, at, err := p.nextHidden(e.real, e.merged(), detect.NoPlaces)
	if err != nil {
		return e.vals
	}
	return slices.DeleteFunc(slices.Clone(e.vals), func(v value) bool { return !hides(hidden, at(v.s), at(v.e)) })
}

func (e *entry) witness() bool {
	return e.kind == kindText && !bytes.HasPrefix(e.r0, []byte(conflict)) && !bytes.Contains(e.r0, []byte("\n"+conflict))
}

// askAll notes what the other files show of the lines that one of them has had a
// value in since the last time: "- admin" can be a line of many, and hidden in
// one.
func (p *Projector) askAll() {
	if !p.unasked {
		return
	}
	p.unasked = false
	for _, e := range p.byReal {
		if e.witness() {
			p.lines.note(string(e.r0), e.vals)
		}
	}
}

// staysHidden returns where text has a value that is hidden wherever its line
// stands. joined: git put the text together.
func (p *Projector) staysHidden(text string, joined bool) []value {
	var out []value
	eachLine(text, nil, func(l string, at int, _ []value) {
		vals, seen := p.lines[l]
		if !seen && joined {
			vals = p.byGit.lines[l]
		}
		for _, v := range vals {
			out = append(out, value{s: v.s + at, e: v.e + at, id: v.id})
		}
	})
	return out
}

// trace finds the files that git put together, and what is hidden in the lines
// of them that the sandbox hasn't seen. set has the workspace's files, gone
// those that aren't there any more.
func (p *Projector) trace(set map[string]fileInfo, gone []*entry) {
	w := p.byGit
	if w.From == nil {
		return // whole versions only
	}
	defer w.End()
	for f, hs := range w.Made {
		w.Made[f] = slices.DeleteFunc(slices.Clone(hs), func(h string) bool { return slices.Contains(w.From[f], h) })
	}
	joined, was := p.joinedFiles(set, gone)
	names := map[string]bool{} // of the files whose lines are asked for
	ask := func(f, text string) {
		names[f] = true
		eachLine(text, nil, func(l string, _ int, _ []value) {
			if _, seen := p.lines[l]; !seen && !w.label(l, set) {
				w.lines[strings.Clone(l)] = nil
			}
		})
	}
	for f, text := range joined {
		ask(f, text)
	}
	every := func(string) bool { return true }
	p.versions(w.Made, every, func(f, text string, _ encoding) error { ask(f, text); return nil })
	if len(names) == 0 {
		return
	}
	for _, e := range was {
		w.lines.note(string(e.r0), e.vals)
	}
	p.hideRest(p.askVersions(names))
	p.versions(w.Made, every, func(f, text string, enc encoding) error {
		if err := alone(func() error { return p.lookAtMade(f, text, enc) }); err != nil {
			p.cfg.Log.Error("a version that git made was not looked at", "path", p.shown(f), "err", err)
		}
		return nil
	})
}

// joinedFiles returns the texts of the real files that changed and are none of the
// versions that git had them from, and notes them. was are the files that their lines can
// be from, gone and those that git changed, as they were. A version that git made and
// that is in its file is none to look at any more.
func (p *Projector) joinedFiles(set map[string]fileInfo, gone []*entry) (joined map[string]string, was []*entry) {
	w := p.byGit
	joined, was = map[string]string{}, slices.Clone(gone)
	for _, f := range sortedKeys(set) {
		e, made := p.byReal[f], w.Made[f]
		if e != nil && e.kind == kindText && len(made) > 0 {
			was = append(was, e)
		}
		fi, err := p.real.Lstat(f)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > p.cfg.MaxFile || e != nil && e.rKey.is(fi) {
			continue
		}
		b, err := p.real.ReadFile(f)
		if err != nil || e != nil && bytes.Equal(b, e.file(e.r0)) {
			continue
		}
		if e != nil && e.kind == kindText && len(made) == 0 {
			was = append(was, e)
		}
		if text, _, ok := readText(b); ok && !isOne(w.From[f], b) {
			w.joined[f] = true
			joined[f] = text
			if len(made) > 0 {
				id := blob(b, len(made[0]))
				w.Made[f] = slices.DeleteFunc(made, func(h string) bool { return h == id })
			}
		}
	}
	return joined, was
}

// askVersions notes what the versions that git took lines from hide in those that are
// asked for: until each is known, and for as long as p.forVersions. It reports false if one
// could not be read, or not in time. names has the files that the lines are in.
func (p *Projector) askVersions(names map[string]bool) bool {
	w := p.byGit
	all, until := true, time.Now().Add(p.forVersions)
	// Most lines are of a version with the file's own name. Those of a file
	// that got another one are in the others.
	for _, own := range []bool{true, false} {
		if !w.lines.unknown() {
			break
		}
		read := p.versions(w.From, func(f string) bool { return names[f] == own }, func(f, text string, _ encoding) error {
			if !w.lines.about(text) {
				return nil
			} else if time.Now().After(until) {
				return context.DeadlineExceeded
			}
			res, err := p.cfg.Engine.RedactFile(f, text, p.profile(f), p.origin(f))
			if err == nil {
				w.lines.note(text, p.valuesIn(standin.FindAll(p.cfg.Store, res.Text), res.Spans))
			}
			return err
		})
		all = all && read
	}
	return all
}

// hideRest says what is hidden in the lines that no version has: every known value, or if
// not all versions were read, all of the line.
func (p *Projector) hideRest(all bool) {
	w, known := p.byGit, p.cfg.Engine.MatchingAll()
	for l, vals := range w.lines {
		switch {
		case vals != nil:
		case !all:
			w.lines[l] = p.lineAsValue(l)
		default:
			for _, h := range known.KnownHits(l) {
				w.lines[l] = append(w.lines[l], value{s: h.Start, e: h.End, id: h.ID})
			}
		}
	}
}

// lookAtMade has hidden, wherever git shows it, what is hidden in the lines of text: a
// version of the file f that git made.
func (p *Projector) lookAtMade(f, text string, enc encoding) error {
	m := &merged{real: text, enc: enc, vals: p.staysHidden(text, true)}
	if _, err := p.stayHidden(f, &merged{}, m); err != nil {
		return err
	}
	if err := p.noteMoved(f, &merged{}, m, nil); err != nil {
		return err
	}
	return p.cfg.Store.Flush()
}

// lineAsValue is all of a line as one value, which is hidden in its place alone. One
// of nothing but signs has none.
func (p *Projector) lineAsValue(l string) []value {
	if strings.IndexFunc(l, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) < 0 {
		return nil
	}
	s, e := len(l)-len(strings.TrimLeft(l, " \t")), len(strings.TrimRight(l, " \t"))
	mk, err := p.cfg.Store.Register(l[s:e], marker.Token, store.Origin{Source: store.SourceFile, Rule: "git", Unmatched: true})
	if err != nil {
		p.cfg.Log.Error("a line of a version that can't be read is not hidden", "err", err)
		return nil
	}
	return []value{{s: s, e: e, id: marker.FindAll(mk)[0].ID}}
}

// versions calls f with the texts of versions, those of the files with one of
// the names. It reports whether all of them could be read, by f too.
func (p *Projector) versions(versions map[string][]string, names func(name string) bool, f func(name, text string, enc encoding) error) bool {
	all := true
	for _, name := range sortedKeys(versions) {
		for _, h := range versions[name] {
			if !names(name) {
				break
			}
			b, ok := p.byGit.Read(h)
			if !ok {
				all = false
			} else if text, enc, ok := readText([]byte(b)); ok && f(name, text, enc) != nil {
				all = false
			}
		}
	}
	return all
}

// conflict starts the line above the first side of a conflict, and its end the
// one below the second. Behind it stands whose lines these are.
const conflict, conflictEnd = "<<<<<<< ", ">>>>>>> "

// label reports whether git wrote line itself, around one side of a conflict:
// with the file's name there, if it has different ones. No value of a file is
// in it, and the sandbox reads the same in git log. set has the files' names.
func (w *gitsWork) label(line string, set map[string]fileInfo) bool {
	of, ok := strings.CutPrefix(line, conflict)
	if !ok {
		of, ok = strings.CutPrefix(line, conflictEnd)
	}
	return ok && slices.ContainsFunc(w.Labels, func(l string) bool {
		name, ok := strings.CutPrefix(of, l)
		if !ok || name == "" {
			return ok
		}
		name, ok = strings.CutPrefix(name, ":")
		name = path.Join(w.Repo, name)
		_, there := set[name]
		return ok && (there || len(w.From[name]) > 0)
	})
}

// note adds how a file has its lines, those that ls has, with the values vals
// hidden. What it shows of a line is no secret of another file's: it stands
// there for everybody to read.
func (ls lines) note(text string, vals []value) {
	eachLine(text, vals, func(l string, at int, vals []value) {
		was, ok := ls[l]
		if !ok {
			return
		}
		here := make([]value, len(vals))
		for i, v := range vals {
			here[i] = value{s: v.s - at, e: v.e - at, id: v.id}
		}
		if was != nil {
			here = both(was, here)
		}
		ls[l] = here
	})
}

// unknown reports whether nobody is known to have one of the lines.
func (ls lines) unknown() bool {
	for _, vals := range ls {
		if vals == nil {
			return true
		}
	}
	return false
}

// about reports whether text has a line of which it could say something new.
func (ls lines) about(text string) bool {
	found := false
	eachLine(text, nil, func(l string, _ int, _ []value) {
		vals, ok := ls[l]
		found = found || ok && (vals == nil || len(vals) > 0)
	})
	return found
}

// both returns the values of a that those of b hide, and those of b that a's
// hide, in order and each once.
func both(a, b []value) []value {
	out := []value{}
	for _, of := range [][2][]value{{a, b}, {b, a}} {
		var hidden [][2]int
		for _, v := range of[1] {
			hidden = append(hidden, [2]int{v.s, v.e})
		}
		for _, v := range of[0] {
			if hides(hidden, v.s, v.e) {
				out = append(out, v)
			}
		}
	}
	slices.SortFunc(out, func(a, b value) int { return cmp.Or(a.s-b.s, a.e-b.e, strings.Compare(a.id, b.id)) })
	return slices.Compact(out)
}

// eachLine calls f with every line of text that has something in it, without
// its end, where it starts, and those of vals, which are in order, that are in
// it as a whole.
func eachLine(text string, vals []value, f func(line string, at int, vals []value)) {
	at := 0
	for l := range strings.Lines(text) {
		line := strings.TrimRight(l, "\r\n") // git may write another end
		for len(vals) > 0 && vals[0].s < at {
			vals = vals[1:]
		}
		n := 0
		for n < len(vals) && vals[n].e <= at+len(line) {
			n++
		}
		if line != "" {
			f(line, at, vals[:n])
		}
		vals, at = vals[n:], at+len(l)
	}
}

// isOne reports whether b, a file's content, is one of the versions.
func isOne(versions []string, b []byte) bool {
	if len(versions) == 0 {
		return false
	}
	n, lf := len(versions[0]), bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return slices.Contains(versions, blob(b, n)) || len(lf) < len(b) && slices.Contains(versions, blob(lf, n))
}

// blob is git's hash of a file with the content b, in so many hex digits.
func blob(b []byte, digits int) string {
	var h hash.Hash = sha1.New()
	if digits == 2*sha256.Size {
		h = sha256.New()
	}
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
