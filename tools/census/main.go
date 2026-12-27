// census PROJECT_DIR OUT says what the sandbox sees of a project otherwise than its user, for
// whoever changes a rule: what does it do to real projects? It needs no Docker. It does what a
// launch does before the agent starts, the launcher's search and the proxy's first projection,
// in a directory that is gone at the end. Of the project it runs nothing, and it writes nothing
// into it.
//
// OUT has a line for each difference, and in it with tabs between them:
//
//	what     "line"; "name" of a file or folder; "link", where one leads; "binary", a font or a
//	         catalogue with addresses in it that are written over; or "left out"
//	file     its path in the project
//	line     where in it
//	type     what kind of value it is, as its marker says
//	rule     the rule that finds it there; if none does, the one that found it where it was
//	         learned. "known-value-partial of assignment" hides a piece of what that rule found
//	learned  that place: the file, the line, and what the value is called there if the search at
//	         the start knows. Nothing if a rule finds the value where it stands
//	value    what is hidden
//	project  the line as the user has it, or what is near the value in a long one
//	sandbox  the same as the sandbox has it, or why it has nothing
//
// The values are written out, so it is for projects whose secrets everybody may read. Markers
// are the same in each run: diff shows what a change of a rule does. Not shown is what is not in
// a file's text: a key or a certificate has a marker here and a stand-in in the sandbox, and
// each file is as old there as the projection.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/gitexec"
	"redactproxy/internal/launch"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

func main() {
	mode := flag.String("mode", string(gateway.ModeDefault), "default or paranoid")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "census [-mode paranoid] PROJECT_DIR OUT")
		flag.PrintDefaults()
	}
	flag.Parse()
	if m := gateway.Mode(*mode); flag.NArg() != 2 || m != gateway.ModeDefault && m != gateway.ModeParanoid {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Arg(0), flag.Arg(1), gateway.Mode(*mode) == gateway.ModeParanoid); err != nil {
		fmt.Fprintln(os.Stderr, "census:", err)
		os.Exit(1)
	}
}

func run(dir, out string, paranoid bool) error {
	rows, err := census(context.Background(), dir, paranoid, os.Stderr)
	if err != nil {
		return err
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "what\tfile\tline\ttype\trule\tlearned\tvalue\tproject\tsandbox")
	for _, r := range rows {
		fmt.Fprintln(w, r)
	}
	return errors.Join(w.Flush(), f.Close())
}

// row is one difference.
type row struct {
	what, file          string
	line                int // 0: none
	kind, rule, learned string
	value               string
	project, sandbox    string
}

func (r row) String() string {
	line := ""
	if r.line > 0 {
		line = fmt.Sprint(r.line)
	}
	cells := []string{r.what, r.file, line, r.kind, r.rule, r.learned, short(r.value), short(r.project), short(r.sandbox)}
	for i, c := range cells {
		cells[i] = visible(c)
	}
	return strings.Join(cells, "\t")
}

// short is the beginning of s, if that is a long one.
func short(s string) string {
	const most = 700
	if len(s) <= most {
		return s
	}
	return strings.ToValidUTF8(s[:most], "") + "…"
}

// visible writes the control characters of s as Go does, \t and \n.
func visible(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			b.WriteString(strings.Trim(fmt.Sprintf("%q", r), "'"))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// project is a project on disk, and what a sandbox would have of it.
type project struct {
	cfg   detect.Config
	none  string // where the store of a file by itself would be, but it is never written
	files map[string]fsproj.File
	alone map[string]alone
	known knowledge
}

// knowledge is what is known from one file, or from all.
type knowledge struct {
	st      *store.Store
	eng     *detect.Engine
	learned map[string]place // by the value: the first place that teaches it
	from    map[string]place // by the marker's ID: what from said
}

func know(st *store.Store, cfg detect.Config) knowledge {
	return knowledge{st, detect.New(st, cfg), map[string]place{}, map[string]place{}}
}

// place is where a rule finds a value.
type place struct {
	file, key string
	line      int
	rule      string
}

func (p place) String() string {
	s := p.file
	if p.line > 0 {
		s += ":" + fmt.Sprint(p.line)
	}
	if p.key != "" {
		s += " (" + p.key + ")"
	}
	return s
}

// census returns what a sandbox would have otherwise than dir. log gets what a launch says of
// the project.
func census(ctx context.Context, dir string, paranoid bool, log io.Writer) ([]row, error) {
	dir, err := filepath.Abs(dir)
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp("", "census")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	st, err := newStore(filepath.Join(scratch, "store"))
	if err != nil {
		return nil, err
	}
	p := project{cfg: detect.Config{Paranoid: paranoid}, none: filepath.Join(scratch, "none"), files: map[string]fsproj.File{}, alone: map[string]alone{}}
	if p.cfg.ProjectNames, err = launch.Learn(ctx, st, dir, paranoid, log); err != nil {
		return nil, err
	}
	p.known = know(st, p.cfg)
	// What the projector says is in its files too, but for what goes wrong.
	quiet := alarm.New(alarm.Config{Log: slog.New(slog.DiscardHandler)})
	fc := fsproj.Config{Real: dir, Proj: filepath.Join(scratch, "projection"), State: filepath.Join(scratch, "state"), Git: gitexec.Lister(dir),
		Engine: p.known.eng, Store: st, Alarms: quiet, Log: slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	for _, d := range []string{fc.Proj, fc.State} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	proj, err := fsproj.New(fc)
	if err != nil {
		return nil, err
	}
	defer proj.Close()
	if err := proj.Initial(ctx); err != nil {
		return nil, err
	}
	all := proj.Files()
	for _, f := range all {
		p.files[f.Real] = f
		if err := p.readAlone(f); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Real, err)
		}
	}
	var rows []row
	named := map[string]bool{}
	for _, f := range all {
		more, err := p.compare(dir, f, named)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Real, err)
		}
		rows = append(rows, more...)
	}
	more, err := p.unlisted(dir)
	if err != nil {
		return nil, err
	}
	rows = append(rows, more...)
	slices.SortStableFunc(rows, func(a, b row) int { return cmp.Compare(a.file, b.file) })
	return rows, nil
}

// newStore returns an empty store. Its key is no secret here: with that a value has the same
// marker in each run.
func newStore(file string) (*store.Store, error) {
	return store.Open(file, bytes.Repeat([]byte{3}, 32), "census")
}

// hidden is a part of a text that the sandbox doesn't get.
type hidden struct {
	s, e   int // where it is in the text
	at, to int // and what is there instead, in the other one
	id     string
	rule   string // what found it there
	value  string // as the rule reads it: without a JSON string's escapes
	from   place  // where it was learned, in what is hidden of a file alone
}

// hiddenBy returns what res hides, in order. st is the store that it went by.
func hiddenBy(res detect.Result, st *store.Store) ([]hidden, error) {
	var all []hidden
	moved := 0
	for _, s := range res.Spans {
		h := hidden{s: s.Start + moved, at: s.Start, to: s.End}
		h.e = h.s + len(s.Real)
		moved = h.e - s.End
		by := res.Text[s.Start:s.End]
		if ms := standin.FindAll(st, by); len(ms) > 0 {
			h.id = ms[0].ID
		} else if len(res.Spans) > len(res.Findings) && !detect.IsCut(by) {
			continue // a JSON string is only written in another way there
		}
		all = append(all, h)
	}
	if len(all) != len(res.Findings) {
		return nil, fmt.Errorf("%d places for %d findings", len(all), len(res.Findings))
	}
	for i, f := range res.Findings {
		all[i].rule, all[i].value = f.Rule, f.Value
	}
	return all, nil
}

// alone is what would be hidden of a file if there were no other one.
type alone struct {
	rules []hidden // what a rule finds where it stands
	all   []hidden // and what is known from such a place
}

// at returns the part of all that s to e is in, or meets.
func at(all []hidden, s, e int) (hidden, bool) {
	i, _ := slices.BinarySearchFunc(all, s, func(h hidden, s int) int { return cmp.Compare(h.e, s+1) })
	if i < len(all) && all[i].s < e {
		return all[i], true
	}
	return hidden{}, false
}

func origin(f fsproj.File) store.Origin {
	return store.Origin{Source: store.SourceFile, Ref: f.Real}
}

// readAlone reads f as if there were no other file, and notes what it teaches.
func (p *project) readAlone(f fsproj.File) error {
	if f.Why != "" || f.Link || f.Binary || bytes.Equal(f.Was, f.Is) {
		return nil // it teaches nothing, or that would be hidden in it
	}
	st, err := newStore(p.none)
	if err != nil {
		return err
	}
	k, text := know(st, p.cfg), string(f.Was)
	read := func(eng *detect.Engine) ([]hidden, error) {
		res, err := eng.RedactFile(f.Real, text, f.Profile, origin(f))
		if err != nil {
			return nil, err
		}
		return hiddenBy(res, st)
	}
	var a alone
	if a.rules, err = read(k.eng.RulesAlone()); err != nil {
		return err
	}
	for _, h := range a.rules {
		if ent, ok := st.Find(h.value); ok && !ent.Unmatched && k.learned[h.value].file == "" {
			k.learned[h.value] = place{file: f.Real, line: lineOf(text, h.s), rule: h.rule}
			if p.known.learned[h.value].file == "" {
				p.known.learned[h.value] = k.learned[h.value]
			}
		}
	}
	if a.all, err = read(k.eng); err != nil {
		return err
	}
	for i, h := range a.all {
		a.all[i].from = p.from(k, h)
	}
	p.alone[f.Real] = a
	return nil
}

func lineOf(text string, at int) int { return 1 + strings.Count(text[:at], "\n") }

// lineOfKey is the line of text where value stands behind the name of key, or the first that has
// value if none does: a word that is a secret can stand in a comment above it. It is 0 if text
// doesn't have it.
func lineOfKey(text, key, value string) (line int) {
	key, _, _ = strings.Cut(key, " (")
	key = key[strings.LastIndexAny(key, ":.")+1:]
	for i, from := 0, 0; value != ""; from = i + 1 {
		if i = strings.Index(text[from:], value); i < 0 {
			break
		}
		i += from
		if strings.Contains(text[strings.LastIndexByte(text[:i], '\n')+1:i], key) {
			return lineOf(text, i)
		}
		if line == 0 {
			line = lineOf(text, i)
		}
	}
	return line
}

// from is where the value of h was learned, by what k knows. One that is a piece of another
// value, that value in another form, or what stands around it, is from where that is.
func (p *project) from(k knowledge, h hidden) place {
	ent, ok := k.st.Lookup(h.id)
	if !ok { // too large for the store
		return place{rule: h.rule}
	}
	if pl, ok := k.from[h.id]; ok {
		return pl
	}
	through, seen := "", map[string]bool{h.id: true}
	for more := true; more && strings.Contains(ent.Rule, "known-value"); {
		more = false
		rule := ent.Rule
		for _, hit := range k.eng.KnownHits(ent.Value) {
			if of, ok := k.st.Lookup(hit.ID); ok && !seen[hit.ID] {
				if ent, more = of, true; !strings.Contains(of.Rule, "known-value") {
					break
				}
			}
		}
		if more {
			through, seen[ent.ID] = through+rule+" of ", true
		}
	}
	pl, ok := k.learned[ent.Value]
	if !ok || ent.Rule == "discover" {
		pl = place{file: ent.Ref, key: ent.Key, rule: ent.Rule}
		pl.line = lineOfKey(string(p.files[ent.Ref].Was), ent.Key, ent.Value)
	}
	pl.rule = through + pl.rule
	k.from[h.id] = pl
	return pl
}

// compare returns what the sandbox has otherwise than f, a file of dir. named are the folders
// whose names were compared already.
func (p *project) compare(dir string, f fsproj.File, named map[string]bool) (rows []row, err error) {
	if f.Why != "" {
		return p.leftOut(dir, f), nil
	}
	real, proj := strings.Split(f.Real, "/"), strings.Split(f.Proj, "/")
	for i := range real {
		if at := path.Join(real[:i+1]...); real[i] != proj[i] && !named[at] {
			named[at] = true
			rows = append(rows, p.marked(row{what: "name", file: at, project: real[i], sandbox: proj[i]})...)
		}
	}
	switch {
	case bytes.Equal(f.Was, f.Is):
	case f.Link:
		rows = append(rows, p.marked(row{what: "link", file: f.Real, project: string(f.Was), sandbox: string(f.Is)})...)
	case f.Binary:
		rows = append(rows, p.holding(row{what: "binary", file: f.Real, sandbox: "written over"}, f.Was)...)
	default:
		more, err := p.lines(f)
		if err != nil {
			return nil, err
		}
		rows = append(rows, more...)
	}
	return rows, nil
}

// lines returns the places of f, a text, that the sandbox reads otherwise.
func (p *project) lines(f fsproj.File) (rows []row, err error) {
	was := string(f.Was)
	res, err := p.known.eng.RedactFile(f.Real, was, f.Profile, origin(f))
	if err != nil {
		return nil, err
	}
	if res.Text != string(f.Is) {
		return nil, errors.New("read once more, it is hidden otherwise")
	}
	all, err := hiddenBy(res, p.known.st)
	if err != nil {
		return nil, err
	}
	a, line, last := p.alone[f.Real], 1, 0
	for _, h := range all {
		line, last = line+strings.Count(was[last:h.s], "\n"), h.s
		r := row{what: "line", file: f.Real, line: line, kind: "cut", value: was[h.s:h.e],
			project: around(was, h.s, h.e), sandbox: around(res.Text, h.at, h.to)}
		if ent, ok := p.known.st.Lookup(h.id); ok {
			r.kind = string(ent.Type)
		}
		if by, ok := at(a.rules, h.s, h.e); ok {
			r.rule = by.rule
		} else {
			from := p.from(p.known, h)
			if by, ok := at(a.all, h.s, h.e); ok { // this file alone would do
				from = by.from
			}
			r.rule, r.learned = from.rule, from.String()
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// around returns the line of text that s to e is in, or of a long one what is near.
func around(text string, s, e int) string {
	const before, behind = 200, 80
	from, to := strings.LastIndexByte(text[:s], '\n')+1, len(text)
	if n := strings.IndexByte(text[e:], '\n'); n >= 0 {
		to = e + n
	}
	head, tail := "", ""
	if s-from > before {
		head, from = "…", s-before
	}
	if to-e > behind {
		tail, to = "…", e+behind
	}
	return head + strings.ToValidUTF8(text[from:to], "") + tail
}

// marked returns r for each value whose marker or stand-in is in what the sandbox has.
func (p *project) marked(r row) []row {
	var ids []string
	for _, m := range standin.FindAll(p.known.st, r.sandbox) {
		ids = append(ids, m.ID)
	}
	return p.each(r, ids)
}

// holding returns r for each known value in b.
func (p *project) holding(r row, b []byte) []row {
	var ids []string
	end := 0
	for _, h := range p.known.eng.KnownHits(string(b)) {
		if h.End > end { // not a piece of the one before it
			ids, end = append(ids, h.ID), h.End
		}
	}
	return p.each(r, ids)
}

// each returns r for each value once, by their marker IDs, or r itself if there is none.
func (p *project) each(r row, ids []string) (rows []row) {
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		if ent, ok := p.known.st.Lookup(id); ok {
			from, of := p.from(p.known, hidden{id: id}), r
			of.kind, of.rule, of.learned, of.value = string(ent.Type), from.rule, from.String(), ent.Value
			rows = append(rows, of)
		}
	}
	if len(rows) == 0 {
		return []row{r}
	}
	return rows
}

// leftOut returns why the sandbox doesn't have f. If that is for the known values in it, there
// is a row for each.
func (p *project) leftOut(dir string, f fsproj.File) []row {
	r := row{what: "left out", file: f.Real, sandbox: f.Why}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Real)))
	if err != nil || f.Why != "binary file holding a known value" {
		return []row{r}
	}
	return p.holding(r, b)
}

// unlisted returns the files of dir that the projector didn't look at, and the folders that it
// left out whole. .git is none: what the sandbox has for that is no file.
func (p *project) unlisted(dir string) (rows []row, err error) {
	has := map[string]bool{".": true} // the folders of those that it did
	for f := range p.files {
		for d := path.Dir(f); !has[d]; d = path.Dir(d) {
			has[d] = true
		}
	}
	err = filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // the projector said so of it
		}
		rel, _ := filepath.Rel(dir, name)
		rel = filepath.ToSlash(rel)
		if _, looked := p.files[rel]; looked || has[rel] {
			return nil
		}
		if !d.IsDir() {
			rows = append(rows, row{what: "left out", file: rel, sandbox: "git ignores it"})
			return nil
		}
		if d.Name() == ".git" {
			return fs.SkipDir
		}
		n := 0
		filepath.WalkDir(name, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				n++
			}
			return nil
		})
		why := "an empty folder"
		if n > 0 {
			why = fmt.Sprintf("a folder of packages or of a cache, or git ignores it (files in it: %d)", n)
		}
		rows = append(rows, row{what: "left out", file: rel + "/", sandbox: why})
		return fs.SkipDir
	})
	return rows, err
}
