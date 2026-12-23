package gitexec

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"redactproxy/internal/detect"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/store"
)

// Git prints lines of files: a few of a version that the projection may never
// have seen, with signs before them. What makes one of them a secret can be all
// that is missing there: the language that the file is in, the name above the
// value, the BEGIN of a key. A password that was in the code once, and has long
// moved to a settings file, is in clear then in every patch that has it.
//
// So each version is read as the projection reads a file (detect.RedactShown),
// once per command, and its lines are printed with what is hidden in them there.
// After that the whole output is read as the text that it is (Server.redact),
// with all that became known. That a line is one of this version is not taken
// from what stands around it, which can be made up in a message or a format: the
// version has that very line.
//
// A line that can't be read like this isn't shown: its version is too large, git
// has it no more, the time is up. The sandbox chooses what else git prints, and
// can bring about each of these. In the line's place stands why.

// gitLines are the lines of files in what git printed.
type gitLines struct {
	s        *Server
	ctx      context.Context
	dir      string // where git ran
	root     string // the repository's directory
	repo     string // and that in the workspace
	out      []byte
	lines    []gitLine
	files    []gitFile // in the order in which they are printed
	versions map[string]*version
	blobs    *blobs
}

// gitLine is a line of a file, out[s:e], or all of one. What git puts before it
// is out[from:s], and nothing if from is s: then it goes on in that line.
type gitLine struct {
	from, s, e  int
	file        int       // in files
	patch, both bool      // it is a patch's, and in both versions
	place       bool      // it stands behind the numbers of a hunk
	read        bool      // a version has it
	in          *lineText // if something is hidden in it, or it isn't UTF-8
}

// lineText is what is printed for a line: text, but for what each of the
// versions that have it hides. A patch's old versions are the first ones, and
// the new one is the last.
type lineText struct {
	text  string
	sides map[int][]detect.Cut
}

// gitFile is what git prints of one file, in out[from:to].
type gitFile struct {
	name     string
	from, to int
	of       []*version // whose lines these are, nil for one that is none
	encoding string     // "" for UTF-8, as which it is printed
	quoted   bool       // it is a patch in a message, and can say anything
	why      string     // it is not shown
}

// version is a file's content, as it is in a commit, in the index or on disk.
type version struct {
	name  string // the file's, in the workspace; "" if nothing says it
	file  string // where it is on the disk, if it is this version there
	id    string // the hash of the content, "" for the file on disk
	heavy bool   // read by the stricter rules too, whatever its name says
	blame bool   // before each of its lines stands who wrote it
	apart bool   // only lines of it are there, and not what stands around them
	asked bool   // for the content
	why   string // it can't be read
	uses  []shownAt
}

// shownAt is where a line of a version is printed.
type shownAt struct {
	line int // in gitLines.lines
	n    int // its number in the version, from 0; whole; or above
	side int
	hunk int // a value of several lines is printed once in each
}

const (
	whole = -1 // all of the version
	above = -2 // a line above the first one; above-n: above the line n
)

// forText is what is left of a command's time when no further file is read: for
// the output as a text.
const forText = timeout / 4

var (
	hunkRE  = regexp.MustCompile(`^(@@+) ((?:-[0-9]+(?:,[0-9]+)? )+)\+([0-9]+)(?:,([0-9]+))? @@+ ?`)
	indexRE = regexp.MustCompile(`^index ([0-9a-f]{4,64}(?:,[0-9a-f]{4,64})*)\.\.([0-9a-f]{4,64})(?: [0-7]{6})?$`)
	noFile  = regexp.MustCompile(`^0+$`) // the hash of none
	// noContent is said of a link, whose lines are where it leads, and of a
	// commit in a commit.
	noContent = regexp.MustCompile(`^(?:(?:new|deleted) file mode|(?:old|new) mode|index .*) 1[26]0000$`)

	errBinary = errors.New("the output is binary; it can't be redacted")
)

// Why a file's lines are not shown.
const (
	mixedText = "a text in more than one encoding, with a value in it that can't be hidden"
	unread    = "one that can't be searched for secrets"
	noText    = "no text; it can't be redacted"
	noTime    = "one of too many to be searched for secrets in one command; ask for fewer files or commits"
	tooLarge  = "larger than 16 MiB, and none so large is searched for secrets"
	noVersion = "one that git has no such version of; if it has just changed, ask again"
)

// printing are the commands that print lines of files.
var printing = []string{"diff", "log", "show", "stash", "blame"}

// readFiles returns out, which git printed, with the lines of files in it read as
// such, and what there is to say of them. why is the reason to refuse the command.
func (s *Server) readFiles(ctx context.Context, dir string, req Request, o output, out []byte) (text []byte, said string, why, err error) {
	if len(out) == 0 || !slices.Contains(printing, req.Args[0]) {
		return out, "", nil, nil
	}
	g := &gitLines{s: s, ctx: ctx, dir: dir, root: s.repoOf(dir), versions: map[string]*version{}, blobs: s.blobsOf(ctx, dir)}
	defer g.blobs.end()
	rel, _ := filepath.Rel(s.cfg.WorkTree, g.root)
	g.repo = filepath.ToSlash(rel)
	if req.Args[0] == "blame" {
		g.out = out
		g.blame(req)
	} else {
		var first, last []content
		if req.Args[0] == "show" {
			if first, last, out, why = g.contents(req, out); why != nil {
				return nil, "", why, nil
			}
		}
		for _, c := range first {
			g.whole(c)
		}
		from := len(g.out)
		g.out = append(g.out, wholePlaces(out)...)
		g.patches(req, o, from)
		for _, c := range last {
			g.whole(c)
		}
	}
	if err := g.read(); err != nil {
		return nil, "", nil, err
	}
	text, said, why = g.print()
	return text, said, why, nil
}

// lineAt returns the line of b at i, without its end, and where the next begins.
func lineAt(b []byte, i int) (line []byte, next int) {
	if n := bytes.IndexByte(b[i:], '\n'); n >= 0 {
		return b[i : i+n], i + n + 1
	}
	return b[i:], len(b)
}

// patches notes the lines in patches, from out[i] on.
func (g *gitLines) patches(req Request, o output, i int) {
	var ids, names []string // of the versions: the old ones, then the new one
	var vs []*version
	skip, quoted, seen := true, false, i // up to where the fences are counted
	for i < len(g.out) {
		l, next := lineAt(g.out, i)
		at := i + bytes.LastIndexByte(l, 0) + 1
		if z := g.out[at : i+len(l)]; bytes.HasPrefix(z, []byte("diff --")) {
			l = z // -z ends what stood before with a NUL
		}
		switch {
		case bytes.HasPrefix(l, []byte("diff --")):
			ids, names, vs, skip = nil, nil, nil, false
			if o.fence != "" {
				quoted = quoted != (bytes.Count(g.out[seen:at], []byte(o.fence))%2 == 1)
				seen = at
			}
		case skip:
		case noContent.Match(l):
			skip = true
		case bytes.HasPrefix(l, []byte("index ")):
			if m := indexRE.FindSubmatch(l); m != nil {
				ids = append(strings.Split(string(m[1]), ","), string(m[2]))
			}
		case vs == nil && (bytes.HasPrefix(l, []byte("--- ")) || bytes.HasPrefix(l, []byte("+++ "))):
			names = append(names, patchName(string(l[4:])))
		case bytes.HasPrefix(l, []byte("@@")):
			m := hunkRE.FindSubmatchIndex(l)
			if m == nil {
				break
			}
			if vs == nil {
				vs = make([]*version, m[3]-m[2]) // git says of which files: this is somebody else's
				if len(names) == 2 && len(ids) == len(vs) {
					vs = g.sides(req, o, ids, names)
				}
				names = append(names, "", "")
				g.files = append(g.files, gitFile{name: cmp(names[1], names[0]), from: i, of: vs, quoted: quoted})
			}
			if len(vs) != m[3]-m[2] {
				break
			}
			next = g.hunk(l, m, next, vs)
			g.files[len(g.files)-1].to = next
		}
		i = next
	}
}

// patchName is a file's name as a patch has it, "" for none.
func patchName(s string) string {
	s = strings.TrimSuffix(s, "\t") // behind a name with a blank in it
	if strings.HasPrefix(s, `"`) {
		s = unquoted(s)
	}
	if s == "/dev/null" {
		return ""
	}
	_, s, _ = strings.Cut(s, "/") // a/ or b/ (gitCmd)
	return s
}

// unquoted is the name that git quotes as C does (core.quotePath).
func unquoted(s string) string {
	s = strings.TrimSuffix(strings.TrimPrefix(s, `"`), `"`)
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b = append(b, s[i])
			continue
		}
		i++
		if n, err := strconv.ParseUint(s[i:min(i+3, len(s))], 8, 8); err == nil && i+3 <= len(s) {
			b = append(b, byte(n))
			i += 2
		} else if at := strings.IndexByte("abtnvfr", s[i]); at >= 0 {
			b = append(b, "\a\b\t\n\v\f\r"[at])
		} else {
			b = append(b, s[i])
		}
	}
	return string(b)
}

// sides returns the versions of a patch by their ids, nil for one that is none.
// If one name asks for the stricter rules, they are for all: a line that is the
// same in both versions has the values of both.
func (g *gitLines) sides(req Request, o output, ids, names []string) []*version {
	heavy := o.unnamed || g.secret(names[0]) || g.secret(names[1])
	vs := make([]*version, len(ids))
	for i, id := range ids {
		name := cmp(names[0], names[1])
		if i == len(ids)-1 {
			name = names[1]
		}
		if name == "" || i < len(ids)-1 && noFile.MatchString(id) {
			continue
		}
		file := name
		if o.unnamed && slices.Contains(req.Paths, name) {
			name = "" // git calls a blob by what the command calls it
		}
		vs[i] = g.version(name, id, heavy)
		vs[i].file = path.Join(g.repo, file)
	}
	return vs
}

// secret reports whether the file name of the repository is read by the stricter
// rules.
func (g *gitLines) secret(name string) bool {
	return name != "" && g.s.secretFile(path.Join(g.repo, name))
}

// version returns the version id of the file name of the repository.
func (g *gitLines) version(name, id string, heavy bool) *version {
	if name != "" {
		name = path.Join(g.repo, name)
	}
	key := fmt.Sprint(id, heavy, name)
	v := g.versions[key]
	if v == nil {
		v = &version{name: name, file: name, id: id, heavy: heavy}
		g.versions[key] = v
	}
	return v
}

// hunk notes the lines of a hunk, whose first line l has the parts m. It returns
// where the output goes on behind it: at is where it does behind l.
func (g *gitLines) hunk(l []byte, m []int, at int, vs []*version) int {
	marks, file := len(vs)-1, len(g.files)-1
	next, left := make([]int, len(vs)), make([]int, len(vs)) // the next line of each version, and how many come
	for i, part := range strings.Fields(string(l[m[4]:m[1]])) {
		if i > marks {
			break // @@
		}
		start, count, ok := strings.Cut(part[1:], ",")
		next[i], _ = strconv.Atoi(start)
		if left[i] = 1; ok {
			left[i], _ = strconv.Atoi(count)
		}
		if left[i] > 0 { // else it is the line before
			next[i] = max(next[i]-1, 0)
		}
	}
	if place := l[m[1]:]; marks == 1 && len(place) > 0 {
		// A line of the old version, from somewhere above the hunk.
		e := at
		if g.out[e-1] == '\n' {
			e--
		}
		g.lines = append(g.lines, gitLine{from: e - len(place), s: e - len(place), e: e, file: file, place: true})
		if vs[0] != nil {
			vs[0].uses = append(vs[0].uses, shownAt{line: len(g.lines) - 1, n: above - next[0], hunk: -len(g.lines)})
		}
	}
	hunk := len(g.lines) + 1
	for at < len(g.out) && slices.ContainsFunc(left, func(n int) bool { return n > 0 }) {
		l, end := lineAt(g.out, at)
		signs := strings.Repeat(" ", marks) // an empty line can come without (diff.suppressBlankEmpty)
		if len(l) > 0 {
			if len(l) < marks || strings.Trim(string(l[:marks]), " +-") != "" {
				break
			}
			signs = string(l[:marks])
		}
		gone := strings.Contains(signs, "-")
		g.lines = append(g.lines, gitLine{from: at, s: at + min(len(l), marks), e: at + len(l), file: file, patch: true, both: signs == " "})
		for i, v := range vs {
			if i == marks && gone || i < marks && (signs[i] == '+' || signs[i] == ' ' && gone) {
				continue // it doesn't have the line
			}
			if v != nil {
				v.uses = append(v.uses, shownAt{line: len(g.lines) - 1, n: next[i], side: i, hunk: hunk})
			}
			next[i], left[i] = next[i]+1, left[i]-1
		}
		if at = end; at < len(g.out) && g.out[at] == '\\' { // "\ No newline at end of file"
			_, at = lineAt(g.out, at)
		}
	}
	return at
}

// inRepo is a file of a command's, which names it from where it runs, as the
// repository has it.
func (g *gitLines) inRepo(file string) string {
	rel, _ := filepath.Rel(g.root, filepath.Join(g.dir, filepath.FromSlash(file)))
	return filepath.ToSlash(rel)
}

// blame notes the lines of the file that blame was asked for.
func (g *gitLines) blame(req Request) {
	args := slices.DeleteFunc(slices.Clone(req.Paths), func(a string) bool { return strings.HasPrefix(a, "^") }) // where it stops
	if len(args) == 0 {
		return
	}
	last := len(args) - 1
	file, rev := args[last], ""
	if last > 0 {
		rev = args[last-1]
		if _, kind := g.object(rev + ":./" + file); !slices.Contains(req.Args, "--") && kind != "blob" {
			file, rev = rev, file // git takes them in this order too
		}
		if _, end, ok := cutLast(rev, ".."); ok {
			rev = cmp(end, "HEAD")
		}
	}
	name, id := g.inRepo(file), ""
	if rev != "" {
		id, _ = g.object(rev + ":./" + file)
	}
	v := g.version(name, id, g.secret(name))
	if v.blame = true; rev != "" && id == "" {
		v.asked, v.why = true, noVersion
	}
	g.files = append(g.files, gitFile{name: name, to: len(g.out), of: []*version{v}})
	porcelain := slices.Contains(req.Opts, "--porcelain") || slices.Contains(req.Opts, "--line-porcelain")
	for i := 0; i < len(g.out); {
		l, next := lineAt(g.out, i)
		n, s := len(g.lines), i // the line starts behind a tab, or its number
		if porcelain {
			s++
		} else if at := bytes.Index(l, lineNumber(n)); at >= 0 {
			s += at + len(lineNumber(n))
		}
		if !porcelain || bytes.HasPrefix(l, []byte("\t")) {
			g.lines = append(g.lines, gitLine{from: i, s: s, e: i + len(l)})
			v.uses = append(v.uses, shownAt{line: n, n: n})
		}
		i = next
	}
}

// lineNumber is what blame prints before the line n, from 0.
func lineNumber(n int) []byte { return fmt.Appendf(nil, " %d) ", n+1) }

// content is a file that show was asked for, all of it: b, which is in v. Without
// a v it is what a tag says, or else nothing is known of it.
type content struct {
	name string
	v    *version
	b    []byte
}

// contents returns the files that show was asked for by their name in a commit or
// in the index, or by a hash or a tag alone, and rest, what else it has printed in
// out. Git says nothing of where a file begins and ends there. That is certain for
// those that come first, and for those that come last.
func (g *gitLines) contents(req Request, out []byte) (first, last []content, rest []byte, why error) {
	var asked []content
	paths := slices.Index(req.Args, "--")
	for _, a := range req.Paths {
		if paths >= 0 && slices.Index(req.Args, a) > paths {
			break
		}
		_, file, named := strings.Cut(a, ":")
		if n := strings.TrimLeft(file, "0123"); strings.HasPrefix(a, ":") && len(n) < len(file) && strings.HasPrefix(n, ":") {
			file = n[1:] // :0:file
		}
		if strings.HasPrefix(file, "./") {
			file = g.inRepo(file)
		}
		id, kind := g.object(a)
		if kind == "tag" { // git prints what it says, and then what it is on
			tag, _ := g.s.command(g.ctx, g.dir, []string{"cat-file", "tag", id}).Output()
			_, says, _ := bytes.Cut(tag, []byte("\n\n"))
			asked = append(asked, content{b: says})
			id, kind = g.object(a + "^{}")
		}
		if kind != "blob" {
			asked = append(asked, content{})
			continue
		}
		b, why := g.blobs.get(id)
		if why != "" {
			return nil, nil, nil, fmt.Errorf("%s is %s", a, why)
		}
		asked = append(asked, content{cmp(file, a), g.version(file, id, !named || g.secret(file)), b})
	}
	for ; len(asked) > 0; asked = asked[1:] {
		c, n := asked[0], 0
		if c.v == nil { // before what a tag says stands its name, who made it and when
			if n = bytes.Index(out, []byte("\n\n")) + 2; n < 2 || len(c.b) == 0 {
				break
			}
		}
		if !bytes.HasPrefix(out[n:], c.b) {
			break
		}
		c.b = out[:n+len(c.b)]
		first, out = append(first, c), out[len(c.b):]
	}
	for n := len(asked) - 1; n >= 0 && asked[n].v != nil && bytes.HasSuffix(out, asked[n].b); n-- {
		last, out, asked = append(last, asked[n]), out[:len(out)-len(asked[n].b)], asked[:n]
	}
	slices.Reverse(last)
	for _, c := range asked {
		if c.v != nil {
			return nil, nil, nil, fmt.Errorf("where %s begins can't be told from what git prints before it; ask for it alone", c.name)
		}
	}
	return first, last, out, nil
}

// whole notes a file that comes next in what git has printed.
func (g *gitLines) whole(c content) {
	at := len(g.out)
	if g.out = append(g.out, c.b...); c.v == nil || len(c.b) == 0 {
		return
	}
	g.files = append(g.files, gitFile{name: c.name, from: at, to: len(g.out), of: []*version{c.v}})
	g.lines = append(g.lines, gitLine{from: at, s: at, e: len(g.out), file: len(g.files) - 1})
	c.v.uses = append(c.v.uses, shownAt{line: len(g.lines) - 1, n: whole, hunk: len(g.lines)})
}

// object returns the hash and the type of what name says, "" for nothing.
func (g *gitLines) object(name string) (id, kind string) {
	out, _ := g.s.command(g.ctx, g.dir, []string{"rev-parse", "-q", "--verify", name}).Output()
	if id = strings.TrimSpace(string(out)); id != "" {
		out, _ = g.s.command(g.ctx, g.dir, []string{"cat-file", "-t", id}).Output()
	}
	return id, strings.TrimSpace(string(out))
}

// read reads the versions, file by file, and notes what they hide in the lines. A
// file has all of its versions read, or it isn't shown: a value can have its name
// in one of them only. If the time is up that goes for all files that come then.
func (g *gitLines) read() error {
	for i := range g.files {
		f := &g.files[i]
		for _, v := range f.of {
			if v == nil || v.asked {
				continue
			}
			if g.late(i > 0) {
				f.why = noTime
				break
			}
			v.asked = true
			if err := g.readVersion(v); err != nil {
				return err
			}
		}
		for _, v := range f.of {
			if v != nil && f.why == "" && !f.quoted {
				f.why = v.why
			}
		}
	}
	for i := range g.lines { // now, as a version can have lines in many files
		l := &g.lines[i]
		if f := &g.files[l.file]; !l.read && !l.place && !f.quoted && f.why == "" {
			f.why = noVersion
		}
	}
	return nil
}

// late reports whether no version is to be read any more. The first file is, if
// there is any time (more).
func (g *gitLines) late(more bool) bool {
	end, ok := g.ctx.Deadline()
	return g.ctx.Err() != nil || more && ok && time.Until(end) < g.s.forText
}

// readVersion reads v, and notes what is hidden in its lines, or why it can't.
func (g *gitLines) readVersion(v *version) error {
	b, why := g.contentOf(v)
	rest := slices.Clone(v.uses)
	if v.why = why; why == "" {
		var err error
		if rest, err = g.shows(v, rest, b); err != nil {
			return err
		}
	}
	// What a message says of a file needn't be so. In a patch that stands there,
	// what no version has is read by the lines alone, each hunk as a text.
	rest = slices.DeleteFunc(rest, func(u shownAt) bool { return u.hunk < 0 || !g.files[g.lines[u.line].file].quoted })
	v.apart = true
	for len(rest) > 0 {
		n := slices.IndexFunc(rest, func(u shownAt) bool { return u.hunk != rest[0].hunk })
		if n < 0 {
			n = len(rest)
		}
		var lines [][]byte
		hunk := rest[:n]
		for i, u := range hunk {
			l := g.lines[u.line]
			lines, hunk[i].n = append(lines, g.out[l.s:l.e]), i
		}
		if _, err := g.shows(v, hunk, bytes.Join(lines, []byte("\n"))); err != nil {
			return err
		}
		rest = rest[n:]
	}
	return nil
}

// contentOf returns what is in v, or why it can't be read. A patch names a file on
// the disk by a hash that git has nothing for.
func (g *gitLines) contentOf(v *version) (b []byte, why string) {
	if v.id != "" && !noFile.MatchString(v.id) {
		if b, why = g.blobs.get(v.id); why != noVersion || v.blame {
			return b, why
		}
	}
	if v.file == "" {
		return nil, noVersion
	}
	file := filepath.Join(g.s.cfg.WorkTree, filepath.FromSlash(v.file))
	fi, err := os.Lstat(file)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, noVersion
	} else if fi.Size() > maxVersion {
		return nil, tooLarge
	}
	if b, err = os.ReadFile(file); err != nil {
		return nil, noVersion
	}
	return b, ""
}

// blobs reads the contents of files from a repository: one git gives all of them.
type blobs struct {
	git func() *exec.Cmd
	cmd *exec.Cmd // that runs, nil for none
	in  io.WriteCloser
	out io.Closer
	r   *bufio.Reader
}

// blobsOf is one for the repository that dir is in. end ends its git.
func (s *Server) blobsOf(ctx context.Context, dir string) *blobs {
	return &blobs{git: func() *exec.Cmd { return s.command(ctx, dir, []string{"cat-file", "--batch"}) }}
}

func (b *blobs) end() {
	if b.cmd != nil {
		b.in.Close()
		b.out.Close() // it can still be writing
		b.cmd.Wait()
		b.cmd = nil
	}
}

// get returns the content whose hash begins with id, or why there is none to read.
func (b *blobs) get(id string) (content []byte, why string) {
	if b.cmd == nil {
		cmd := b.git()
		in, err := cmd.StdinPipe()
		out, oerr := cmd.StdoutPipe()
		if err != nil || oerr != nil || cmd.Start() != nil {
			return nil, noVersion
		}
		b.cmd, b.in, b.out, b.r = cmd, in, out, bufio.NewReaderSize(out, 1<<16)
	}
	fmt.Fprintln(b.in, id)
	head, err := b.r.ReadString('\n') // <hash> blob <size>, or <id> missing
	h := strings.Fields(head)
	if err == nil && len(h) != 3 {
		return nil, noVersion
	}
	if err == nil {
		size, _ := strconv.ParseInt(h[2], 10, 64)
		switch {
		case h[1] != "blob" || !strings.HasPrefix(h[0], id): // a ref can have a hash's name, and goes first
			why = noVersion
		case size > maxVersion:
			why = tooLarge
		}
		if why != "" {
			_, err = io.CopyN(io.Discard, b.r, size)
		} else {
			content = make([]byte, size)
			_, err = io.ReadFull(b.r, content)
		}
	}
	if err != nil {
		// Git ends at a file that a partial clone lacks. The next one is asked for
		// anew.
		b.end()
		return nil, noVersion
	}
	b.r.Discard(1) // a line break
	return content, why
}

// place is where a line that is printed stands in a version's text.
type place struct {
	shownAt
	s, e int
}

// shows is show. If a reader fails on b, the file that the lines are of is left out,
// and no other.
func (g *gitLines) shows(v *version, uses []shownAt, b []byte) (not []shownAt, err error) {
	not, err = func() (_ []shownAt, err error) {
		defer detect.Caught(&err)
		return g.show(v, uses, b)
	}()
	if f := (*detect.Failed)(nil); !errors.As(err, &f) {
		return not, err
	}
	for _, u := range uses {
		g.files[g.lines[u.line].file].why = unread + ": " + err.Error()
	}
	return nil, nil
}

// show reads b, the content of v, and notes what is hidden in the lines that uses
// are. It returns those that b doesn't have.
func (g *gitLines) show(v *version, uses []shownAt, b []byte) (not []shownAt, err error) {
	t, ok := fsproj.ReadVersion(b)
	if !ok {
		if !v.apart {
			v.why = noText
		}
		return uses, nil
	}
	var places []place
	var shown [][2]int
	for _, u := range uses {
		if s, e, ok := g.find(t, v, u); ok {
			places, shown = append(places, place{u, s, e}), append(shown, [2]int{s, e})
		} else {
			not = append(not, u)
		}
	}
	if len(places) == 0 {
		return not, nil
	}
	readings, err := g.readings(v, t.Text, joined(shown))
	if err != nil {
		return nil, err
	}
	seen := map[[2]int]bool{} // the cuts that were printed in the hunk
	var printed strings.Builder
	for i, p := range places {
		if i > 0 && p.hunk != places[i-1].hunk {
			clear(seen)
		}
		var cuts []detect.Cut
		for r := range readings {
			cuts = with(cuts, cutsIn(readings[r], p, func(i int) bool {
				was := seen[[2]int{r, i}]
				seen[[2]int{r, i}] = true
				return was
			}))
		}
		l := &g.lines[p.line]
		l.read = true
		text := t.Text[p.s:p.e]
		if t.Encoding() != "" {
			printed.WriteString(applied(text, cuts) + "\n")
			if text != string(g.out[l.s:l.e]) {
				g.files[l.file].encoding = t.Encoding()
			}
		}
		if len(cuts) == 0 && text == string(g.out[l.s:l.e]) {
			continue // as git has it
		}
		if l.in == nil {
			l.in = &lineText{text: strings.Clone(text), sides: map[int][]detect.Cut{}}
		}
		l.in.sides[p.side] = with(l.in.sides[p.side], cuts)
	}
	if printed.Len() > 0 {
		open, err := t.InTheOpen(g.s.engine, v.name, printed.String(), g.profile(v), g.refs(v)[0])
		if err != nil {
			return nil, err
		}
		for _, p := range places {
			if open {
				g.files[g.lines[p.line].file].why = mixedText
			}
		}
	}
	return not, nil
}

// joined returns the parts of a text in order, and as one those that touch, but
// for a line break between them.
func joined(parts [][2]int) [][2]int {
	slices.SortFunc(parts, func(a, b [2]int) int { return a[0] - b[0] })
	out := parts[:1]
	for _, p := range parts[1:] {
		if last := &out[len(out)-1]; p[0] <= last[1]+1 {
			last[1] = max(last[1], p[1])
		} else {
			out = append(out, p)
		}
	}
	return out
}

func (g *gitLines) profile(v *version) detect.Profile {
	if v.name == "" || g.s.secretFile(v.name) {
		return detect.ProfileSecretHeavy
	}
	return detect.ProfileDefault
}

// refs are the names by which the store can have the places in v. It has none of
// a file whose name nothing says.
func (g *gitLines) refs(v *version) []string {
	if v.name == "" {
		return []string{""}
	}
	return g.s.refs(v.name)
}

// readings returns what is hidden in the shown parts of text, by each of the ways
// in which v is read, and by the place where the sandbox put it.
func (g *gitLines) readings(v *version, text string, shown [][2]int) ([][]detect.Cut, error) {
	o := store.Origin{Source: store.SourceFile, Ref: v.name + ", in a version that git has"}
	if v.name == "" {
		o = store.Origin{Source: store.SourceSandbox, Ref: "git show"}
	}
	p := g.profile(v)
	cuts, err := g.s.engine.RedactShown(v.name, text, shown, p, o)
	out := [][]detect.Cut{cuts}
	if err == nil {
		cuts, err = g.s.engine.MovedShown(text, shown, v.apart, g.refs(v)...)
		out = append(out, cuts)
	}
	if err == nil && v.heavy && p != detect.ProfileSecretHeavy {
		cuts, err = g.s.engine.RedactShown(v.name, text, shown, detect.ProfileSecretHeavy, o)
		out = append(out, cuts)
	}
	if err == nil && v.name == "" {
		cuts, err := g.s.engine.RedactUnnamed(text, o)
		return append(out, cuts...), err
	}
	return out, err
}

// find returns where in t, the text of v, the line stands that u is. It reports
// false if that isn't the line which git printed.
func (g *gitLines) find(t *fsproj.Version, v *version, u shownAt) (s, e int, ok bool) {
	l := &g.lines[u.line]
	if u.n == whole {
		return 0, len(t.Text), true
	}
	printed := bytes.TrimSuffix(g.out[l.s:l.e], []byte("\r"))
	if u.n <= above {
		// The nearest one that begins so. Git ends it before a byte that is not
		// UTF-8: that can be in the middle of a value.
		for n := min(above-u.n, t.Lines()) - 1; n >= 0; n-- {
			if s, e, ok := t.Begins(n, printed); ok {
				return s, e, true
			}
		}
		return 0, 0, false
	}
	if u.n >= t.Lines() {
		return 0, 0, false
	}
	raw, s, e := t.Line(u.n)
	if v.blame && len(raw) < len(printed) { // who wrote it can have the line's number in the name
		if before := g.out[l.from : l.s+len(printed)-len(raw)]; bytes.HasSuffix(before, lineNumber(u.n)) {
			l.s, printed = l.from+len(before), printed[len(printed)-len(raw):]
		}
	}
	if ok = bytes.Equal(raw, printed); ok {
		l.e = l.s + len(printed)
	}
	return s, e, ok
}

// cutsIn returns those of cuts that are in p, counted from its start. The first
// line that a cut is in has what the sandbox gets for it: had reports whether it
// was printed.
func cutsIn(cuts []detect.Cut, p place, had func(i int) bool) []detect.Cut {
	first, _ := slices.BinarySearchFunc(cuts, p.s, func(c detect.Cut, s int) int {
		if c.End < s || c.End == s && c.Start < s {
			return -1
		}
		return 1
	})
	var out []detect.Cut
	for i := first; i < len(cuts) && (cuts[i].Start < p.e || cuts[i].Start < p.s); i++ {
		c := detect.Cut{Start: max(cuts[i].Start, p.s) - p.s, End: min(cuts[i].End, p.e) - p.s, By: cuts[i].By}
		if had(i) {
			c.By = ""
		}
		out = append(out, c)
	}
	return out
}

// with returns cuts and more of the same line. What both hide is hidden as the
// wider one of them says it, or else as cuts does.
func with(cuts, more []detect.Cut) []detect.Cut {
	if len(more) == 0 {
		return cuts
	}
	out := slices.Clone(cuts)
	for _, c := range more {
		var apart []detect.Cut
		for _, o := range out {
			switch {
			case o.End <= c.Start && o != c || c.End <= o.Start && o != c:
				apart = append(apart, o)
			case o.Start <= c.Start && c.End <= o.End:
				c = o
			case c.Start <= o.Start && o.End <= c.End:
			default:
				if o.Start > c.Start {
					o, c = c, o
				}
				c = detect.Cut{Start: o.Start, End: c.End, By: o.By + c.By}
			}
		}
		out = append(apart, c)
	}
	slices.SortFunc(out, func(a, b detect.Cut) int { return a.Start - b.Start })
	return out
}

// applied is text with its cuts.
func applied(text string, cuts []detect.Cut) string {
	var b strings.Builder
	last := 0
	for _, c := range cuts {
		b.WriteString(text[last:c.Start] + c.By)
		last = c.End
	}
	b.WriteString(text[last:])
	return b.String()
}

// as returns the text of a line as the sandbox gets it, with what each of the
// sides hides, and whether nothing is left of it: all of it is in a value that
// began above.
func (l *lineText) as(sides ...int) (string, bool) {
	var cuts []detect.Cut
	for _, n := range sides {
		cuts = with(cuts, l.sides[n])
	}
	gone := len(cuts) == 1 && cuts[0] == detect.Cut{End: len(l.text)}
	return fsproj.Readable(applied(l.text, cuts)), gone
}

// print returns the output with the lines as the versions have them. why is the
// reason that nothing of it can be shown.
func (g *gitLines) print() (out []byte, said string, why error) {
	for _, l := range g.lines {
		if f := &g.files[l.file]; !l.read && f.quoted && f.why == "" {
			if _, ok := fsproj.ReadVersion(g.out[l.s:l.e]); !ok || isWide(g.out[l.s:l.e]) {
				f.why = noText
			}
		}
	}
	var b bytes.Buffer
	at := 0
	copied := func(to int) {
		if isWide(g.out[at:to]) && why == nil {
			why = errBinary
		}
		b.WriteString(fsproj.ReadLines(g.out[at:to]))
		at = to
	}
	for _, l := range g.lines {
		f := g.files[l.file]
		lost := l.place && !l.read && !f.quoted // another beginning of a line, or its middle
		if l.from < at || l.in == nil && f.why == "" && !lost {
			continue // printed already, or as git has it
		}
		if f.why != "" {
			copied(f.from)
			if at = f.to; f.to-f.from == len(g.out) { // there is nothing else
				why = fmt.Errorf("%s is %s", f.name, f.why)
			}
			fmt.Fprintf(&b, "redactproxy: these lines are not shown, the file is %s\n", f.why)
			continue
		}
		if lost {
			copied(l.from - 1) // and no blank
			at = l.e
			continue
		}
		copied(l.from)
		before := fsproj.ReadLines(g.out[l.from:l.s])
		at = l.e
		if !l.patch {
			text, _ := l.in.as(0)
			b.WriteString(before + text)
			continue
		}
		_, at = lineAt(g.out, l.e)
		put := func(signs, text string, gone bool) {
			if !gone {
				b.WriteString(signs + strings.ReplaceAll(text, "\n", "\n"+signs) + string(g.out[l.e:at]))
			}
		}
		text, gone := l.in.as(slices.Sorted(maps.Keys(l.in.sides))...)
		if now, nowGone := l.in.as(1, 0); l.both && now != text {
			// A value that is another one now, and began above: git has the line in
			// both, the sandbox gets what stands for each.
			put("-", text, gone)
			put("+", now, nowGone)
			continue
		}
		put(before, text, gone)
	}
	copied(len(g.out))
	return b.Bytes(), g.said(), why
}

// said says which files aren't in UTF-8, as which they are printed.
func (g *gitLines) said() string {
	files := map[string][]string{}
	for _, f := range g.files {
		if f.encoding != "" && f.why == "" && !slices.Contains(files[f.encoding], f.name) {
			files[f.encoding] = append(files[f.encoding], f.name)
		}
	}
	said := ""
	for _, encoding := range slices.Sorted(maps.Keys(files)) {
		names, more := files[encoding], ""
		if n := len(names) - 3; n > 0 {
			names, more = names[:3], fmt.Sprintf(" and %d more", n)
		}
		said += "redactproxy: shown in UTF-8, on disk in " + encoding + ": " + strings.Join(names, ", ") + more + "\n"
	}
	return said
}
