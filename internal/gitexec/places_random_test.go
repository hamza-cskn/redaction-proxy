package gitexec

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// moves is a random run over a repository in which the word is hidden at some
// places and read at others. Each stands in a unit: a line "# t7", which names
// it, and the ones with the word below.
type moves struct {
	*projected
	r    *rand.Rand
	word string
	next int
	// hidden are the units with the marker, and open those that a file has that
	// never had one. frail is a hidden unit of which too little is left to know
	// it in any other file than this one, "*" one that is not known at all.
	hidden, open map[string]bool
	frail        map[string]string
	// twice are the lines that are hidden in some file. Of an old version of
	// another one git can print them hidden too (TestSameLineInAnOldVersion).
	twice map[string]bool
	log   []string
}

// The places: what the sandbox does with the marker, no rule finds it there, and
// what the project has the word for. "@" is something else every time.
var (
	hiddenAt = []string{
		"command: ./wait-for-db.sh shop %", "test: [\"CMD\", \"curl\", \"-u\", \"shop:%\", \"http://localhost\"]", "# login: shop / %",
		"pw: %", "- %", "  - \"%\"", "AUTH@: basic shop %", "./start.sh shop % --verbose", "%", "run.sh -p%", "echo % | ./login",
		"list of all of them here:\n- %\n", "connect(\"db\", \"shop\", \"%\")", "db: % (@)",
	}
	openAt = []string{
		"from project.contrib import %", "image: %:16", "USER %", "WORKDIR /%/app", "- %", "role@: %", "npm run %", "%.run()",
		"func %() {}", "http://localhost:8080/%/index.html", "phpmy%:latest",
	}
	unitTag = regexp.MustCompile(`# (t[0-9]+)\b`)
)

func (m *moves) say(format string, args ...any) { m.log = append(m.log, fmt.Sprintf(format, args...)) }

func (m *moves) pick(of []string) string { return of[m.r.IntN(len(of))] }

// unit is a new one, with v in the place at.
func (m *moves) unit(at, v string) (tag, text string) {
	m.next++
	tag = fmt.Sprintf("t%d", m.next)
	return tag, "# " + tag + "\n" + strings.TrimSuffix(strings.NewReplacer("%", v, "@", tag).Replace(at), "\n") + "\n"
}

// units cuts a file in what is before the first one, and the units.
func units(text string) []string {
	var out []string
	last := 0
	for _, at := range unitTag.FindAllStringIndex(text, -1) {
		out, last = append(out, text[last:at[0]]), at[0]
	}
	return append(out, text[last:])
}

// files are those that hold the marker, or not.
func (m *moves) files(holding bool) []string {
	var out []string
	filepath.WalkDir(m.real, func(f string, d os.DirEntry, err error) error {
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if rel, _ := filepath.Rel(m.real, f); !d.IsDir() && strings.HasPrefix(filepath.Base(f), "compose") == holding {
			out = append(out, rel)
		}
		return nil
	})
	return out
}

// tagged are the tags over a line: more than one if git put units into each other.
type tagged struct {
	tags []string
	done bool // the lines of the last one began
}

func (a *tagged) add(tag string) {
	if a.done {
		*a = tagged{}
	}
	a.tags = append(a.tags, tag)
}

// check looks at every unit in what the sandbox has and git prints.
func (m *moves) check(what, file, text string) {
	m.t.Helper()
	var was, is tagged // in the version before, and in this one
	holds := func() bool { return strings.HasPrefix(filepath.Base(file), "compose") }
	own := func(l string) string { // the file's
		switch what {
		case "diff", "log":
			return l[1:]
		case "blame":
			_, l, _ = strings.Cut(l, ") ")
		}
		return l
	}
	lines := strings.Split(text, "\n")
	of := func(l string) {
		if name, ok := strings.CutPrefix(l, "diff --git a/"); ok {
			file = name[:len(name)/2-1]
		}
	}
	for _, l := range lines {
		if of(l); holds() && l != m.unmarked(l) {
			m.twice[own(m.unmarked(l))] = true
		}
	}
	for _, l := range lines {
		if of(l); strings.HasPrefix(l, "@@") || strings.HasPrefix(l, "diff --") {
			was, is = tagged{}, tagged{}
		}
		in := []*tagged{&is}
		if patch := what == "diff" || what == "log"; patch && strings.HasPrefix(l, "-") {
			in[0] = &was
		} else if patch && strings.HasPrefix(l, " ") {
			in = append(in, &was)
		}
		at, real := unitTag.FindStringSubmatch(l), m.unmarked(l)
		var tags []string
		for _, a := range in {
			if at != nil {
				a.add(at[1])
			}
			if strings.Contains(real, m.word) {
				a.done = true
				tags = append(tags, a.tags...)
			}
		}
		if len(tags) == 0 {
			continue
		}
		shown := strings.Contains(l, m.word)
		for _, tag := range tags {
			if m.hidden[tag] && shown && (m.frail[tag] == "" || m.frail[tag] == file) {
				m.t.Errorf("%s, %s: %s is shown: %q\n%s", what, file, tag, l, strings.Join(m.log, "\n"))
			}
		}
		old := what != "the projection" && !holds() && m.twice[own(real)]
		if !shown && !old && !slices.ContainsFunc(tags, func(tag string) bool { return !m.open[tag] }) {
			m.t.Errorf("%s, %s: %v is hidden: %q\n%s", what, file, tags, l, strings.Join(m.log, "\n"))
		}
	}
}

// look is check for all that the sandbox sees.
func (m *moves) look() {
	m.t.Helper()
	for _, holding := range []bool{true, false} {
		for _, f := range m.files(holding) {
			m.check("the projection", f, m.read(m.proj, f))
		}
	}
	m.check("diff", "", m.s.git(m.t, m.proj, "diff", "HEAD", "-U2").Stdout)
	switch m.r.IntN(4) {
	case 0:
		m.check("log", "", m.s.git(m.t, m.proj, "log", "-p", "-U1", "--all", "-n", "20", "--no-merges").Stdout)
	case 1:
		if fs := m.files(m.r.IntN(2) == 0); len(fs) > 0 {
			f := m.pick(fs)
			m.check("show", f, m.s.git(m.t, m.proj, "show", "HEAD:"+f).Stdout)
			m.check("blame", f, m.s.git(m.t, m.proj, "blame", f).Stdout)
		}
	}
}

// sandbox changes a file as the sandbox has it.
func (m *moves) sandbox() {
	fs, others := m.files(true), m.files(false)
	if len(fs) == 0 || len(others) == 0 {
		return // git took the last one away
	}
	f := m.pick(fs)
	us := units(m.read(m.proj, f))
	mk := ""
	if en, ok := m.st.Find(m.word); ok {
		mk = en.Marker()
	}
	i := 1 + m.r.IntN(len(us))
	switch m.r.IntN(6) {
	case 0, 1, 2:
		at := m.pick(hiddenAt)
		tag, text := m.unit(at, mk)
		m.hidden[tag] = true
		us = slices.Insert(us, i, text)
		m.say("the sandbox puts %s in %s: %q", tag, f, at)
	case 3:
		at := m.pick(openAt)
		tag, text := m.unit(at, m.word) // the word itself, and nobody asks for it here
		us = slices.Insert(us, i, text)
		m.say("the sandbox writes %s in %s: %q", tag, f, at)
	case 4:
		if i < len(us) {
			m.say("the sandbox takes %q out of %s", us[i], f)
			us = slices.Delete(us, i, i+1)
		}
	case 5:
		if i < len(us) {
			j := 1 + m.r.IntN(len(us)-1)
			us[i], us[j] = us[j], us[i]
			m.say("the sandbox swaps units of %s", f)
		}
	}
	m.write(m.proj, f, strings.Join(us, ""))
	if m.r.IntN(5) == 0 {
		f := m.pick(others)
		at := m.pick(openAt)
		tag, text := m.unit(at, m.word)
		m.open[tag] = true
		m.write(m.proj, f, m.read(m.proj, f)+text)
		m.say("the sandbox writes %s in %s: %q", tag, f, at)
	}
}

// near is what stands next to the word on its line, letters and digits alone.
func near(line, word string) (before, behind string) {
	before, behind, _ = strings.Cut(line, word)
	drop := func(c rune) rune {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			return c
		}
		return -1
	}
	return strings.Map(drop, before), strings.Map(drop, behind)
}

// user changes a file as the user has it.
func (m *moves) user() {
	fs, others := m.files(true), m.files(false)
	if len(fs) == 0 || len(others) == 0 {
		return
	}
	f := m.pick(fs)
	text := m.read(m.real, f)
	us := units(text)
	switch n := m.r.IntN(6); n {
	case 0: // one side of a line
		i := m.r.IntN(len(us))
		tag := unitTag.FindStringSubmatch(us[i])
		if tag == nil || strings.Contains(us[i], "list of") {
			return
		}
		head, line, _ := strings.Cut(us[i], "\n")
		if !strings.Contains(line, m.word) {
			return
		}
		m.next++
		before, behind := near(line, m.word)
		left := before
		if m.r.IntN(2) == 0 {
			left = behind
			if strings.Contains(line, "-p"+m.word) {
				return
			}
			line = fmt.Sprintf("%dth of these: ", m.next) + line[strings.Index(line, m.word):]
		} else {
			at := strings.Index(line, m.word) + len(m.word)
			line = line[:at] + fmt.Sprintf(" and %d more of these\n", m.next)
		}
		if len(left) < 4 && m.hidden[tag[1]] {
			if was := m.frail[tag[1]]; was != "" && was != f {
				m.frail[tag[1]] = "*"
			} else {
				m.frail[tag[1]] = f
			}
		}
		m.say("the user changes %s in %s: %q", tag[1], f, line)
		us[i] = head + "\n" + line
		m.write(m.real, f, strings.Join(us, ""))
	case 1, 2, 3: // the file has another name, or there is a copy, or a part of it
		m.next++
		to := fmt.Sprintf("d%d/compose%d.yml", m.next%3, m.next)
		if n == 3 {
			// What nothing on its line tells is known by the lines around it.
			us = slices.DeleteFunc(us[m.r.IntN(len(us)):], func(u string) bool {
				_, line, _ := strings.Cut(u, "\n")
				before, behind := near(line, m.word)
				return len(before)+len(behind) < 8 || strings.Contains(u, "list of")
			})
			text = strings.Join(us, "")
		}
		m.write(m.real, to, text)
		if n == 1 {
			os.Remove(filepath.Join(m.real, f))
		}
		m.say("the user makes %s of %s (%d)", to, f, n)
	case 4:
		f := m.pick(others)
		at := m.pick(openAt)
		tag, text := m.unit(at, m.word)
		m.open[tag] = true
		m.write(m.real, f, m.read(m.real, f)+text)
		m.say("the user writes %s in %s: %q", tag, f, at)
	case 5:
		at := m.pick(openAt)
		tag, text := m.unit(at, m.word)
		m.write(m.real, f, m.read(m.real, f)+text)
		m.say("the user writes %s in %s: %q", tag, f, at)
	}
}

// gits is a command of the sandbox's git, or of the user's.
func (m *moves) gits() {
	branch := func() string { return m.pick([]string{"main", "side"}) }
	for _, args := range [][][]string{
		{{"add", "-A"}, {"commit", "-m", "x"}},
		{{"add", "-A"}, {"commit", "-m", "x"}, {"switch", branch()}},
		{{"add", "-A"}, {"commit", "-m", "x"}, {"merge", branch()}},
		{{"add", "-A"}, {"commit", "-m", "x"}, {"revert", "--no-edit", "HEAD"}},
		{{"add", "-A"}, {"stash"}},
		{{"stash", "pop"}},
		{{"checkout", "HEAD~1", "--", "."}},
		{{"restore", "."}},
		{{"add", "-A"}, {"commit", "-m", "x"}, {"cherry-pick", branch() + "~1"}},
	}[m.r.IntN(9):][:1] {
		for _, a := range args {
			host := m.r.IntN(4) == 0
			var r Reply
			if host {
				r.Stdout = m.hosts(a...)
			} else {
				r = m.s.git(m.t, m.proj, a...)
			}
			m.say("git %v (host: %t): %d", a, host, r.Code)
			if strings.Contains(r.Stdout+r.Stderr, "CONFLICT") || strings.Contains(m.host("status"), "nmerged") {
				m.s.git(m.t, m.proj, "status")
				m.look() // with both sides in the file
				for _, back := range []string{"merge", "cherry-pick", "revert"} {
					m.s.git(m.t, m.proj, back, "--abort")
				}
				m.s.git(m.t, m.proj, "reset", "--hard")
				m.say("undone")
			}
		}
	}
}

// Whatever becomes of the files, and whoever does it, a line on which the
// sandbox put the marker shows the word nowhere, and in a file that never had
// one every line with the word is as it is. Where only an old commit has the
// password, git's output tells the store of it. PLACES_SEEDS are more runs.
func TestRandomMoves(t *testing.T) {
	seeds := 6
	if n, err := strconv.Atoi(os.Getenv("PLACES_SEEDS")); err == nil {
		seeds = n
	}
	from, _ := strconv.Atoi(os.Getenv("PLACES_FROM"))
	for seed := from; seed < from+seeds; seed++ {
		t.Run(strconv.Itoa(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(uint64(seed), 7))
			m := &moves{r: r, word: []string{"admin", "sunshine", "postgres", "48213", "root"}[r.IntN(5)],
				hidden: map[string]bool{}, open: map[string]bool{}, frail: map[string]string{}, twice: map[string]bool{}}
			tree := map[string]string{"compose.yml": "MYSQL_PASSWORD: " + m.word + "\n", "compose2.yml": "a: 1\nMYSQL_PASSWORD: " + m.word + "\nb: 2\n"}
			for i, f := range []string{"urls.py", "deploy/ci.yml"} {
				for range 4 {
					tag, text := m.unit(openAt[m.r.IntN(len(openAt))], m.word)
					m.open[tag] = true
					tree[f] += text
				}
				tree[f] += strconv.Itoa(i) + "\n"
			}
			old := seed%3 == 2
			m.projected = newProjected(t, tree, func(p *projected) {
				if old {
					p.write(p.real, "compose.yml", "c: 3\n")
					p.write(p.real, "compose2.yml", "a: 1\nb: 2\n")
					p.host("commit", "-qam", "no password")
				}
				p.host("branch", "side")
			})
			if old {
				m.say("the password is in the first commit alone, and the sandbox gets one of the files back")
				m.s.git(t, m.proj, "log", "-p")
				m.s.git(t, m.proj, "checkout", "HEAD~1", "--", "compose.yml")
			}
			m.look()
			for range 50 {
				switch n := m.r.IntN(20); {
				case n < 8:
					m.sandbox()
				case n < 12:
					m.user()
				case n < 18:
					m.gits()
				default:
					m.say("the next run")
					m.projected = m.relaunch()
				}
				m.s.git(t, m.proj, "status")
				for _, f := range slices.Concat(m.files(true), m.files(false)) {
					if _, err := os.Stat(filepath.Join(m.proj, f)); err != nil {
						t.Fatalf("%v\n%s", err, strings.Join(m.log, "\n"))
					}
				}
				if m.look(); t.Failed() {
					t.Fatalf("%q", m.word)
				}
			}
		})
	}
}

// hosts is host for a command that can fail.
func (m *moves) hosts(args ...string) string {
	cmd := exec.Command("git", append([]string{"-c", "user.name=Host", "-c", "user.email=host@example.com"}, args...)...)
	cmd.Dir = m.real
	out, _ := cmd.CombinedOutput()
	return string(out)
}
