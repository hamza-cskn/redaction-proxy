package fsproj

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/testkit"
)

// What a sandbox and its user do, in random order, to files with text behind
// a cut: edits of every kind, deletes, renames, copies, old versions written
// back, the user's saves, git, restarts. After every pass each such text is
// in its own file on the real disk, or in the trash and the user was told;
// it is in no other file, and the projection shows none of it.
//
// A seed names a sequence, and repeats it exactly. The fixed ones do every
// kind of step between them, and at least two of them fail when one of these
// is taken out: Projector.shows (text in clear), the ids in the cuts (text in
// the wrong place), dropped with holdsHidden (text gone), and the notice of a
// deleted file. Every run tries one new seed as well, with the files in a random
// encoding. To try more of them, or one again, in every encoding:
//
//	RANDOM_RUNS=500 go test ./internal/fsproj -run TestCutRandomSequences -timeout 1h
//	RANDOM_SEED=1234 go test ./internal/fsproj -run TestCutRandomSequences
func TestCutRandomSequences(t *testing.T) {
	number := func(name string, or uint64) uint64 {
		s := os.Getenv(name)
		if s == "" {
			return or
		}
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return n
	}
	type run struct {
		seed uint64
		enc  encoding
	}
	runs := []run{{7, encUTF8}, {19, encUTF8}, {35, encUTF8}, {36, encUTF8}}
	for range number("RANDOM_RUNS", 1) {
		runs = append(runs, run{uint64(rand.Uint32()), encUTF8 + encoding(rand.IntN(len(encodings)))})
	}
	if seed := number("RANDOM_SEED", 0); seed != 0 {
		runs = nil
		for _, enc := range encodings {
			runs = append(runs, run{seed, enc})
		}
	}
	for _, r := range runs {
		seed := r.seed
		t.Run(fmt.Sprintf("%d in %d", seed, r.enc), func(t *testing.T) {
			s := newCutSequence(t, seed, r.enc)
			defer func() {
				if t.Failed() {
					t.Logf("RANDOM_SEED=%d repeats it. What was done:\n%s", seed, strings.Join(s.did, "\n"))
				}
			}()
			s.run(14)
		})
	}
}

// cutSequence is one sequence: its files, what they hide, and what the
// sandbox has seen of them.
type cutSequence struct {
	*rig
	g     *rand.Rand
	enc   encoding // of all files at the start, and of what is written
	git   bool
	names []string // the files there are, and may be
	texts []*cutText
	seen  map[string][]string // the versions of each file
	cuts  []string            // the cuts in them
	did   []string
}

// cutText is a text behind a cut, the file it is in, and pieces of it.
type cutText struct {
	file, text string
	pieces     []string
	left       bool // it is in the trash
}

func newCutSequence(t *testing.T, seed uint64, enc encoding) *cutSequence {
	one, two, val := bigKey(8300, 41), bigKey(8300, 42), testkit.Entropy(8300, 43)
	raw := strings.ReplaceAll(bigKey(8300, 44), "\n", `\n`)
	var block strings.Builder
	for body := testkit.Entropy(64*260, 45); body != ""; body = body[64:] {
		block.WriteString("    " + body[:64] + "\n")
	}
	s := &cutSequence{g: rand.New(rand.NewPCG(seed, 7)), enc: enc, seen: map[string][]string{},
		names: []string{"app.env", "d/block.yaml", "d/new.py", "d/v.json", "e/new.json", "keys.py", "new.txt", "plain.txt"}}
	s.git = s.g.IntN(3) == 0
	files := map[string]string{
		"keys.py":      "import os\n\ndef f():\n    k1 = \"\"\"" + one + "\"\"\"\n    use(k1)\nk2 = \"" + two + "\"\nuse(k2)\nend = 1\n",
		"d/v.json":     "{\n  \"a\": \"caf\\u00e9\",\n  \"password\": \"" + val + "\",\n  \"note\": \"see " + raw + " there\",\n  \"b\": {\n    \"c\": 2\n  }\n}\n",
		"d/block.yaml": "a: 1\ndata: |\n" + block.String() + "b: 2\nc: 3\n",
		"plain.txt":    "one\ntwo\nthree\n",
		"app.env":      "GITHUB_TOKEN=" + testkit.GitHub(47) + "\nMODE=fast\n",
	}
	for f, c := range files {
		files[f] = in(t, enc, c)
	}
	s.rig = newRig(t, s.git, files)
	for _, h := range []cutText{{file: "keys.py", text: one}, {file: "keys.py", text: two}, {file: "d/v.json", text: val},
		{file: "d/v.json", text: raw}, {file: "d/block.yaml", text: strings.TrimSpace(block.String())}} {
		for _, l := range strings.Split(h.text, "\n") {
			l = strings.TrimSpace(l)
			for i := 4; i+32 <= len(l); i += 400 {
				if p := l[i : i+32]; !strings.ContainsAny(p, "- ") { // not of a key's header
					h.pieces = append(h.pieces, p)
				}
			}
		}
		s.texts = append(s.texts, &h)
	}
	return s
}

func (s *cutSequence) note(format string, args ...any) {
	s.did = append(s.did, fmt.Sprintf(format, args...))
}

func (s *cutSequence) run(steps int) {
	s.check("at the start")
	s.impatient()
	for i := range steps {
		s.step(i)
		if s.g.IntN(3) > 0 {
			s.pass(fmt.Sprintf("after step %d", i))
		}
		if s.g.IntN(6) == 0 {
			s.impatient()
		}
	}
	s.p.quiet = 0
	s.sync()
	s.pass("at the end")
	s.relaunch(nil)
	s.check("after a restart")
}

// impatient says whether a change that isn't taken waits (Projector.quiet).
func (s *cutSequence) impatient() {
	s.p.quiet = []time.Duration{0, 0, time.Hour}[s.g.IntN(3)]
}

func (s *cutSequence) pass(when string) {
	s.sync()
	s.note("  synced")
	s.check(when)
}

// step does one thing to one file.
func (s *cutSequence) step(i int) {
	g, f := s.g, s.names[s.g.IntN(len(s.names))]
	path := func(f string) string { return filepath.Join(s.proj, f) }
	write := func(f, c string) {
		if fi, err := os.Lstat(path(f)); err == nil && !fi.Mode().IsRegular() {
			os.RemoveAll(path(f))
		}
		os.MkdirAll(filepath.Dir(path(f)), 0o755)
		b, ok := s.enc.bytes(c)
		if !ok {
			b = []byte(c) // the mark of UTF-8
		}
		os.WriteFile(path(f), b, 0o644)
	}
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", s.real, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		err := cmd.Run() // nothing to stash is an error too
		s.note("  git %v: %v", args, err)
	}
	b, err := os.ReadFile(path(f))
	there, old := err == nil, s.seen[f]
	switch op := g.IntN(20); {
	case op < 8 && there:
		c := change(g, s.enc.text(b), s.cuts)
		for g.IntN(3) == 0 {
			c = change(g, c, s.cuts)
		}
		s.note("%d: %s edited", i, f)
		write(f, c)
	case op == 8:
		s.note("%d: %s deleted", i, f)
		os.RemoveAll(path(f))
	case op == 9:
		to := s.names[g.IntN(len(s.names))]
		s.note("%d: %s renamed to %s", i, f, to)
		os.MkdirAll(filepath.Dir(path(to)), 0o755)
		os.Rename(path(f), path(to))
	case op == 10 && there:
		to := s.names[g.IntN(len(s.names))]
		s.note("%d: %s copied to %s", i, f, to)
		write(to, s.enc.text(b))
	case op == 11 && len(old) > 0:
		s.note("%d: an old version of %s written", i, f)
		write(f, old[g.IntN(len(old))])
	case op == 12 && len(old) > 0:
		s.note("%d: an old version of %s written, with a change", i, f)
		write(f, change(g, old[g.IntN(len(old))], s.cuts))
	case op == 13:
		s.note("%d: a restart", i)
		if g.IntN(2) == 0 {
			s.sync()
		}
		s.relaunch(nil)
		s.impatient()
	case op == 14:
		s.note("%d: a new secret", i)
		s.writeReal(fmt.Sprintf("s%d.env", i), "API_TOKEN="+testkit.GitHub(uint64(1000+i))+"\n")
	case op == 15:
		if b, err := os.ReadFile(filepath.Join(s.real, f)); err == nil {
			s.note("%d: the user saves %s", i, f)
			head := "# the user\n"
			if json.Valid([]byte(s.enc.text(b))) {
				head = "\n"
			}
			s.writeReal(f, in(s.t, s.enc, head)+string(b))
		}
	case op == 16 && s.git:
		s.sync()
		s.note("%d: the user's git", i)
		if g.IntN(2) == 0 {
			git("add", "-A")
			git("commit", "-qm", "c")
			break
		}
		git("stash")
		s.pass("after a stash")
		git("stash", "pop")
	case op == 17:
		s.note("%d: a directory, or a link, in the place of %s", i, f)
		os.RemoveAll(path(f))
		if g.IntN(2) == 0 {
			os.MkdirAll(path(f), 0o755)
		} else {
			os.Symlink("plain.txt", path(f))
		}
	case op == 18:
		s.note("%d: d renamed", i)
		os.Rename(path("d"), path("moved"))
	}
}

// change makes one change to text c, as an editor, a script or a mistake
// does, half of the time where a cut is.
func change(g *rand.Rand, c string, cuts []string) string {
	words := []string{"alpha", "x.y z ", "note = ", "# c ", "- ", "\"", "'", "\"note\": \"", "k: ", "\t", "aGVsbG8gd29ybGQ", "=", "<b>", "`", "\\", "{", "}"}
	word, lines := words[g.IntN(len(words))], splitLines(c)
	if len(lines) == 0 {
		return word + "\n"
	}
	at, i, k := g.IntN(len(c)+1), g.IntN(len(lines)), g.IntN(len(lines))
	if j := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, detect.CutText) }); j >= 0 && g.IntN(2) == 0 {
		i = j
	}
	j := min(len(lines), i+1+g.IntN(4))
	line := strings.TrimRight(lines[i], "\r\n")
	join := func(parts ...[]string) string { return strings.Join(slices.Concat(parts...), "") }
	switch g.IntN(20) {
	case 0:
		lines[i] = word + "\n"
	case 1:
		lines[i] = word + lines[i]
	case 2:
		lines[i] = line + word + "\n"
	case 3: // joined with the next one
		lines[i] = line
	case 4:
		lines[i], lines[k] = lines[k], lines[i]
	case 5: // deleted
		return join(lines[:i], lines[j:])
	case 6: // doubled
		return join(lines[:k], lines[i:j], lines[k:])
	case 7: // the names around a text are no secret's any more
		return strings.NewReplacer("password", "note", "data:", "info:", "k1", "x").Replace(c)
	case 8:
		return strings.ReplaceAll(c, "\"", "")
	case 9:
		if strings.Contains(c, "\r\n") {
			return strings.ReplaceAll(c, "\r\n", "\n")
		}
		return strings.ReplaceAll(c, "\n", "\r\n")
	case 10: // a byte order mark
		return "\ufeff" + c
	case 11:
		return c[:at] + "\n" + c[at:]
	case 12:
		return c[:at] + word + c[at:]
	case 13:
		return c[:at]
	case 14:
		return c[:at] + "\xff" + c[at:]
	case 15:
		return ""
	case 16: // written anew
		return word + "\n" + word + "\n"
	case 17: // written anew around the cuts
		for n, l := range lines {
			if !strings.Contains(l, detect.CutText) {
				lines[n] = word + "\n"
			}
		}
	case 18: // a cut it has, had, or never had
		if len(cuts) > 0 {
			lines[i] = cuts[g.IntN(len(cuts))] + "\n" + lines[i]
		}
	case 19:
		return detect.CutPattern.ReplaceAllString(c, detect.CutText)
	}
	return join(lines)
}

// check looks for every text: on the real disk, in the trash, and for pieces
// of it where it may not be.
func (s *cutSequence) check(when string) {
	s.t.Helper()
	proj, real, trash := s.tree(s.proj), s.tree(s.real), s.tree(filepath.Join(s.cfg.State, "trash"))
	for _, h := range s.texts {
		for _, p := range h.pieces {
			for f, c := range proj {
				if i := strings.Index(c, p); i >= 0 {
					s.t.Fatalf("%s: %s shows text of %s: %.160q", when, f, h.file, c[max(0, i-60):])
				}
			}
			for f, c := range real {
				if f != h.file && strings.Contains(c, p) {
					s.t.Fatalf("%s: text of %s is in %s", when, h.file, f)
				}
			}
		}
		if strings.Contains(real[h.file], h.text) {
			h.left = false
			continue
		}
		copied := false
		for _, c := range trash {
			copied = copied || strings.Contains(c, h.text)
		}
		if !copied {
			s.t.Fatalf("%s: text of %s is gone (%.40q)", when, h.file, h.text)
		}
		told := slices.ContainsFunc(s.events(alarm.Notice), func(e alarm.Event) bool { return strings.Contains(e.Kind, "was deleted") })
		if !h.left && !told {
			s.t.Fatalf("%s: text of %s left without a notice", when, h.file)
		}
		h.left = true
	}
	for _, f := range sortedKeys(proj) {
		b, err := os.ReadFile(filepath.Join(s.proj, f))
		if err != nil {
			s.t.Fatal(err)
		}
		c := s.enc.text(b)
		if v := s.seen[f]; len(v) == 0 || v[len(v)-1] != c {
			s.seen[f] = append(v, c)
			s.cuts = append(s.cuts, detect.CutPattern.FindAllString(c, -1)...)
		}
	}
}

// tree returns the files below root, but for git's own, without the NULs of an
// encoding with several bytes per character: the texts looked for are ASCII.
func (s *cutSequence) tree(root string) map[string]string {
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		switch {
		case err != nil:
			return nil
		case d.IsDir() && d.Name() == ".git":
			return filepath.SkipDir
		case d.Type().IsRegular():
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(root, p)
			out[rel] = strings.ReplaceAll(string(b), "\x00", "")
		}
		return nil
	})
	return out
}
