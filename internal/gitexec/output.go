package gitexec

import (
	"context"
	"crypto/rand"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
	"redactproxy/internal/store"
)

// Git runs on the host, and the sandbox chooses how it prints the user's text:
// what stands around it (a format), how wide it is, which part of a file is
// shown and under which name. None of that decides here what is hidden, and
// none of it cuts a value in pieces that nothing recognizes.

// The placeholders of a format, for log and show and for a list of refs. A
// ref's condition is taken as one, since what is in it is not printed.
var (
	logPlaceholder = regexp.MustCompile(`(?s)%(?:%|n|x[0-9A-Fa-f]{2}|C(?:\([^)]*\)|red|green|blue|reset)|[-+ ]?(?:\([^)]*\)|[acGg].|.))`)
	refPlaceholder = regexp.MustCompile(`(?s)%(?:%|[0-9A-Fa-f]{2}|\(if[^)]*\).*?%\(then\)|\([^)]*\))`)
	// Those that print nothing of the repository's.
	logText = regexp.MustCompile(`^%[%nxC]`)
	refText = regexp.MustCompile(`^%(?:[%0-9A-Fa-f]|\((?:if|then|else|end|align|color)\b)`)
	// What the format puts around each of the values that one prints.
	around = regexp.MustCompile(`\b((?:key_value_)?separator|prefix|suffix|pointer|tag)=([^,)]*)`)
	// Those that change the characters of what they print.
	rewriting = regexp.MustCompile(`^%[-+ ]?[wf]|:sanitize\b`)
	// What can stand between a trailer's key and its value, and the keys whose
	// values are no secret: people, and what a commit belongs to.
	keyValue = regexp.MustCompile(`^(?: |%x20)*(?:[:=]|%x3[ADad])(?: |%x20)*$`)
	openKey  = regexp.MustCompile(`(?i)^(?:[a-z]+(?:-[a-z]+)*-by|change-id|fixes|closes|refs|cc|link|issue|bug):?$`)
)

// eachFormat puts what f returns for a format in its place among the
// arguments of a command.
func eachFormat(args []string, f func(format string, placeholder, text *regexp.Regexp) string) []string {
	placeholder, text := logPlaceholder, logText
	if args[0] == "branch" || args[0] == "tag" {
		placeholder, text = refPlaceholder, refText
	}
	args = slices.Clone(args)
	for i := range options(args) {
		if opt, v, ok := strings.Cut(args[i], "="); ok && (opt == "--format" || opt == "--pretty") {
			args[i] = opt + "=" + f(v, placeholder, text)
		} else if args[i] == "--format" && i+1 < len(args) {
			args[i+1] = f(args[i+1], placeholder, text)
		}
	}
	return args
}

// options returns the arguments up to a "--".
func options(args []string) []string {
	if i := slices.Index(args, "--"); i >= 0 {
		return args[:i]
	}
	return args
}

// plainFormat refuses a format that wraps lines or makes a file's name of a
// subject, or that leaves out what a value is called: a value is not recognized in
// what is left of it.
func plainFormat(args []string) (err error) {
	eachFormat(args, func(format string, placeholder, _ *regexp.Regexp) string {
		for _, ph := range placeholder.FindAllString(format, -1) {
			if rewriting.MatchString(ph) {
				err = fmt.Errorf("argument %q: formats that wrap lines or write a file name are not available in this sandbox", format)
			} else if nameless(ph) {
				err = fmt.Errorf("argument %q: in this sandbox a trailer is printed with its key, and with : or = between the two; only those like key=Reviewed-by can go without", format)
			}
		}
		return format
	})
	return err
}

// nameless reports whether ph prints the values of trailers, and not that they are
// theirs.
func nameless(ph string) bool {
	_, opts, _ := strings.Cut(ph, "trailers:")
	keys, open, apart := 0, 0, false
	for _, opt := range strings.Split(strings.TrimSuffix(opts, ")"), ",") {
		switch name, v, _ := strings.Cut(opt, "="); name {
		case "key":
			if keys++; openKey.MatchString(v) {
				open++
			}
		case "valueonly":
			apart = true
		case "key_value_separator":
			apart = apart || !keyValue.MatchString(v)
		}
	}
	return apart && (keys == 0 || open < keys)
}

// output is how to run a command, and to read what git prints.
type output struct {
	args []string
	// fence stands before and after everything that git fills into a format,
	// and a date's own text. What is between two of them is read alone. It is
	// random, so nothing the sandbox wrote has it, and it is of control
	// characters: git gives them no width in a column.
	fence   string
	content bool   // a secret file's content is printed as it is
	blame   bool   // or line by line, by blame
	unnamed bool   // a file's content is printed under another name or none
	file    bool   // a file's content is printed as it is
	setting string // the one whose value is printed, without its name
	from    naming
	numbers map[string]bool // what git printed of these is no secret (numbersIn)
}

func newFence() string {
	const signs = "\x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f\x10\x11\x12\x13\x14\x15"
	b := make([]byte, 20)
	rand.Read(b)
	for i := range b {
		b[i] = signs[b[i]%16]
	}
	return string(b)
}

var (
	tagLines = regexp.MustCompile(`^-n(|0*[1-9][0-9]*)$`)
	ownDate  = regexp.MustCompile(`^(--date=format(?:-local)?:)(.*)$`)
	patch    = regexp.MustCompile(`^(?:-p|-u|--patch|-U.*|--unified.*)$`)
)

// outputOf looks at a command of the sandbox's before it runs in dir.
func (s *Server) outputOf(ctx context.Context, dir string, req Request) output {
	var o output
	fence, sub, args := newFence(), req.Args[0], slices.Clone(req.Args)
	for i, a := range options(args) {
		switch m := tagLines.FindStringSubmatch(a); {
		case strings.HasPrefix(a, "--stat="):
			args[i] = "--stat" // a width cuts the files' names (see gitCmd)
		case m != nil && sub == "tag":
			// What git does with this option: the sandbox chose the name in
			// front of a commit's message.
			lines := m[1]
			if lines == "" {
				lines = "1"
			}
			args = slices.Insert(args, 1, "--format=%(align:15)%(refname:lstrip=2)%(end) %(contents:lines="+lines+")")
		}
	}
	// A graph is drawn before every line of a patch too, which then doesn't
	// say what it is.
	if sub == "show" || sub == "log" && slices.ContainsFunc(options(args), patch.MatchString) {
		args = slices.DeleteFunc(args, func(a string) bool { return a == "--graph" })
	}
	o.args = eachFormat(args, func(format string, placeholder, text *regexp.Regexp) string {
		return placeholder.ReplaceAllStringFunc(format, func(ph string) string {
			if text.MatchString(ph) {
				return ph
			}
			o.fence = fence
			return fence + around.ReplaceAllString(ph, "${1}="+fence+"${2}"+fence) + fence
		})
	})
	for i, a := range options(o.args) {
		if m := ownDate.FindStringSubmatch(a); m != nil && sub != "blame" { // there a line's number is between
			o.fence = fence
			o.args[i] = m[1] + fence + m[2] + fence
		}
	}
	if sub == "config" && len(req.Paths) == 1 {
		o.setting = req.Paths[0]
	}
	if sub == "show" || sub == "diff" {
		s.objects(ctx, dir, req, &o)
	}
	for _, a := range req.Paths {
		_, file, named := inTree(a)
		switch {
		case sub == "blame":
			o.blame = o.blame || s.secretFile(a)
		case sub == "show" && named:
			o.file = true
			o.content = o.content || s.secretFile(file) || o.from.lost && scrub.SecretSomewhere(file)
		}
	}
	return o
}

// number is the whole number of a commit or of another object, as git prints it: alone, or
// where describe says so.
var number = regexp.MustCompile(`(?:^|[^0-9A-Za-z_]|-g)([0-9a-f]{40}(?:[0-9a-f]{24})?)\b`)

// numbersIn returns the numbers in git's output that something in the repository dir is in
// has. Such a number is no secret, whatever the rules take it for: it is random like a key,
// and a list of them reads like a key over many lines. A secret that looks like one has
// nothing in the repository, and nobody can make a thing for it.
func (s *Server) numbersIn(ctx context.Context, dir string, outs ...[]byte) map[string]bool {
	asked, ask := map[string]bool{}, strings.Builder{}
	for _, out := range outs {
		for _, m := range number.FindAllSubmatch(out, -1) {
			if n := string(m[1]); !asked[n] {
				asked[n] = true
				ask.WriteString(n + "\n")
			}
		}
	}
	if len(asked) == 0 {
		return nil
	}
	cmd := s.command(ctx, dir, []string{"cat-file", "--batch-check=%(objectname)"})
	cmd.Env = append(cmd.Env, "GIT_NO_LAZY_FETCH=1") // of a partial clone what it lacks isn't fetched for this
	cmd.Stdin = strings.NewReader(ask.String())
	said, err := cmd.Output()
	if err != nil {
		s.cfg.Log.Warn("the numbers in git's output not looked up", "err", s.told(err))
	}
	numbers := map[string]bool{}
	for l := range strings.Lines(string(said)) {
		if n := strings.TrimSuffix(l, "\n"); asked[n] { // of any other it says that it is missing
			numbers[n] = true
		}
	}
	return numbers
}

// spared returns where the numbers are in a part of the output.
func (o output) spared(text string) (spans [][2]int) {
	for _, m := range number.FindAllStringSubmatchIndex(text, -1) {
		if o.numbers[text[m[2]:m[3]]] {
			spans = append(spans, [2]int{m[2], m[3]})
		}
	}
	return spans
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return "", s, false
}

// secretFile reports whether file is read by the stricter rules in the
// projection.
func (s *Server) secretFile(file string) bool {
	return scrub.SecretFile(file) || s.cfg.Secret != nil && s.cfg.Secret(file)
}

// redact returns what the sandbox sees of raw, and the number of its findings. If a
// reader fails on one file of a patch, or on what stands above it, that alone is left
// out, and a sentence says so in its place.
func (s *Server) redact(o output, sub, raw string) (string, int, error) {
	text, n, err := s.read(o, sub, raw)
	if err == nil {
		return text, n, nil
	}
	parts := o.parts(raw)
	if len(parts) < 2 {
		return "", 0, err
	}
	var out strings.Builder
	for range 2 { // what the last part teaches is hidden in the first one too
		out.Reset()
		n = 0
		for _, part := range parts {
			text, found, err := s.read(o, sub, part)
			if err != nil {
				head, _, _ := strings.Cut(part, "\n")
				text, found, _ = s.read(o, sub, head+"\n")
				text += fmt.Sprintf("redactproxy: the rest isn't shown, as it can't be searched for secrets: %v\n", err)
			}
			out.WriteString(text)
			n += found
		}
	}
	return out.String(), n, nil
}

// partLine begins what git prints of a commit, and in a patch of a file. In a file's
// lines there is always something before it.
var partLine = regexp.MustCompile(`(?m)^(?:commit [0-9a-f]{7,64}\b|diff --(?:git|cc|combined) )`)

// parts takes git's output apart where a commit or a file begins: neither says anything
// on how to read the other. A file that is printed as it is has no parts.
func (o output) parts(raw string) []string {
	if o.file || o.unnamed {
		return nil
	}
	var parts []string
	from, seen, inside := 0, 0, false // of a value that a format prints
	for _, m := range partLine.FindAllStringIndex(raw, -1) {
		if o.fence != "" {
			inside = inside != (strings.Count(raw[seen:m[0]], o.fence)%2 == 1)
			seen = m[0]
		}
		if !inside && m[0] > from {
			parts = append(parts, raw[from:m[0]])
			from = m[0]
		}
	}
	return append(parts, raw[from:])
}

// read is redact for all of raw at once.
func (s *Server) read(o output, sub, raw string) (_ string, _ int, err error) {
	defer detect.Caught(&err)
	n, engine := 0, s.engine
	if len(o.numbers) > 0 {
		engine = engine.Sparing(o.spared)
	}
	read := func(text string, p detect.Profile) (string, error) {
		// The default profile, for log and blame too: the authorship one
		// leaves every email as it is, in file content and messages as well.
		res, err := engine.Redact(text, p, store.Origin{Source: store.SourceSandbox, Ref: "git " + sub})
		n += len(res.Findings)
		return res.Text, err
	}
	if o.setting != "" && raw != "" { // as the list of all prints it
		text, err := read(o.setting+"="+raw, detect.ProfileDefault)
		return strings.TrimPrefix(text, o.setting+"="), n, err
	}
	parts := []string{raw}
	if o.fence != "" {
		parts = strings.Split(raw, o.fence)
	}
	seen := map[string]string{} // an author's name comes with every commit
	for i, part := range parts {
		text, ok := seen[part]
		if !ok {
			var err error
			if text, err = s.secretLines(o, part, read); err == nil && len(parts) > 1 {
				text, err = read(text, detect.ProfileDefault)
			}
			if err != nil {
				return "", 0, err
			}
			seen[part] = text
		}
		parts[i] = text
	}
	p := detect.ProfileDefault
	if o.content || o.unnamed {
		p = detect.ProfileSecretHeavy
	}
	// A rule costs more by far in a text that has something for each of them, so
	// a long output is read piece by piece.
	pieces := sections(strings.Join(parts, ""))
	known := make([]uint64, len(pieces)) // of the store, by what the piece was read
	piece := func(i int) error {
		res, err := engine.Redact(pieces[i], p, store.Origin{Source: store.SourceSandbox, Ref: "git " + sub})
		n += len(res.Findings)
		pieces[i], known[i] = res.Text, res.Seen
		return err
	}
	for i := range pieces {
		if err := piece(i); err != nil {
			return "", 0, err
		}
	}
	for again := len(pieces) > 1; again; { // what one of them taught, those before can have
		again = false
		later := engine.Later()
		for i := range pieces {
			if !later.In(pieces[i], p, known[i]) {
				continue
			}
			v := later.Version
			if err := piece(i); err != nil {
				return "", 0, err
			}
			again = again || known[i] > v
		}
	}
	return strings.Join(pieces, ""), n, nil
}

// sectionLine is where git begins with a commit or with a file. A line of a file
// has a sign before it, and one of a message blanks.
var sectionLine = regexp.MustCompile(`(?m)^(?:diff --(?:git|cc|combined) |commit [0-9a-f]{40})`)

// maxPiece is how long a text is read as one.
const maxPiece = 64 << 10

// sections returns the parts of a long output.
func sections(text string) []string {
	if len(text) <= maxPiece {
		return []string{text}
	}
	var out []string
	last := 0
	for _, m := range sectionLine.FindAllStringIndex(text, -1) {
		if m[0] > last {
			out, last = append(out, text[last:m[0]]), m[0]
		}
	}
	return append(out, text[last:])
}

var (
	fileLine  = regexp.MustCompile(`^diff --(?:git|cc|combined) (.*)`)
	hunkLine  = regexp.MustCompile(`^@@(@+) .*? @@+ ?|^@@() .*? @@ ?`)
	placeLine = regexp.MustCompile(`(?m)^(?:(@@ -[0-9,]+ \+[0-9,]+ @@)|(@@@+ [-+0-9, ]+ @@@+)) .*$`)
)

// minCut is how many bytes git prints, at least, of a line that it cuts behind
// a hunk's place: 80, or fewer where they end in a character. In a merge's diff
// it is 40, and there none is left.
const minCut = 77

// wholePlaces is what git printed without the lines that it cut there.
func wholePlaces(out []byte) []byte {
	return placeLine.ReplaceAllFunc(out, func(l []byte) []byte {
		m := placeLine.FindSubmatch(l)
		if m[2] == nil && len(l) < len(m[1])+len(" ")+minCut {
			return l
		}
		return slices.Concat(m[1], m[2])
	})
}

// secretLines redacts the lines of secret files in text: under any name a word
// can be a password there. Git puts something before each line that no rule
// knows, so they are read without it.
func (s *Server) secretLines(o output, text string, read func(string, detect.Profile) (string, error)) (string, error) {
	if !o.blame && !strings.Contains(text, "diff --") {
		return text, nil
	}
	var out strings.Builder
	var before, lines []string // of one hunk
	marked := ""               // what stands before the next line
	flush := func() error {
		if len(lines) > 0 {
			hunk := strings.Join(lines, "")
			all, err := read(hunk, detect.ProfileSecretHeavy)
			if err != nil {
				return err
			}
			red := strings.SplitAfter(all, "\n")
			apart := len(red) != strings.Count(hunk, "\n")+1 // a value has several lines: the whole output is read for it
			for i, l := range lines {
				if !apart {
					l = red[i]
				} else if l, err = read(l, detect.ProfileSecretHeavy); err != nil {
					return err
				}
				out.WriteString(before[i] + l)
			}
		}
		out.WriteString(marked)
		before, lines, marked = nil, nil, ""
		return nil
	}
	add := func(line string, at int) {
		if marked += line[:at]; at < len(line) {
			before, lines, marked = append(before, marked), append(lines, line[at:]), ""
		}
	}
	secret, marks := false, 0 // a hunk's lines have as many marks
	for i, l := range strings.SplitAfter(text, "\n") {
		if o.blame {
			number := fmt.Sprintf(" %d) ", i+1)
			if at := strings.Index(l, number); strings.HasPrefix(l, "\t") {
				add(l, 1)
			} else if at >= 0 {
				add(l, at+len(number))
			} else {
				add(l, len(l))
			}
			continue
		}
		at := hunkLine.FindStringSubmatchIndex(l)
		file := fileLine.FindStringSubmatch(l)
		switch {
		case marks > 0 && (l == "\n" || l != "" && strings.Contains(" +-\\", l[:1])):
			if secret {
				add(l, min(marks, len(strings.TrimSuffix(l, "\n"))))
				continue
			}
		case at != nil:
			if marks = 1; at[2] >= 0 {
				marks += at[3] - at[2]
			}
			if secret {
				add(l, at[1])
				continue
			}
		case file != nil:
			secret, marks = o.unnamed, 0
			for _, name := range strings.Split(strings.ReplaceAll(file[1], `"`, ""), " b/") {
				secret = secret || s.secretFile(strings.TrimPrefix(name, "a/"))
			}
		case marks > 0:
			secret, marks = false, 0
		}
		if err := flush(); err != nil {
			return "", err
		}
		out.WriteString(l)
	}
	err := flush()
	return out.String(), err
}
