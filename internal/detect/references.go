package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// A file often has a password once and refers to it where a URL needs it:
//
//	POSTGRES_PASSWORD=…
//	DATABASE_URL=postgresql://app:${POSTGRES_PASSWORD}@db.example.com:5432/app
//
// That says which password goes to which server as the password itself would there. So
// WithReferences puts a word in the place of each such reference, where the rules find it
// that read a password with its server, and says which password the word stands for.
//
// In any doubt a reference stays as it is: a setting that has two values, one that only the
// environment has, one that another file sets.

// Reference is a password that a text refers to by the name of a setting.
type Reference struct {
	Word  string // stands in its place
	Value string
	// Names are the setting's, and those of the settings that this one refers to.
	Names []string
}

// anyReference is a reference as a shell, compose, .env files and Java's settings write it,
// with its default or what is said where there is none, and as Python's settings do.
const anyReference = `(\$\{([A-Za-z_][A-Za-z0-9_.]*)(?::?([-=?])([^{}\n]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)|%\(([A-Za-z_][A-Za-z0-9_.]*)\)s)`

var (
	// referenceAtRE are the references that stand where a password does: before the "@" of a
	// URL or of a driver's address, and behind a name that says password.
	referenceAtRE = []*regexp.Regexp{re(`:` + anyReference + `@`),
		re("(?i)" + passwordEnd + "[\"'`\\]]*[ \\t]*(?:=>|:=|[:=])[ \\t]*[\"'`]?" + anyReference)}

	referenceRE    = re(anyReference)
	oneReferenceRE = re(`^` + anyReference + `$`)
	passwordEndRE  = re(`(?i)` + passwordEnd + `$`)

	// settingLineRE is a setting on a line of its own, as an .env file, a shell, a Dockerfile
	// and YAML have it. setsRE is a line that sets something, or did before it was a comment.
	settingLineRE = re(`(?m)^[ \t]*(?:-[ \t]+)?(?:(?:export|ENV|ARG)[ \t]+)?([A-Za-z_][A-Za-z0-9_.]*)[ \t]*[=:][ \t]*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s#"']\S*))?[ \t]*(?:[ \t]#[^\n]*)?\r?$`)
	setsRE        = re(`^[ \t#;/*\-]*(?:(?:export|ENV|ARG)[ \t]+)?([A-Za-z_][A-Za-z0-9_.]*)[ \t]*[=:]`)

	// commentLineRE begins a line that is a comment.
	commentLineRE = re(`^[ \t]*(?:#|//|;|--|/?\*|<!--)`)

	// iniSectionRE begins a section of settings.
	iniSectionRE = re(`(?m)^[ \t]*\[([^\]\r\n]+)\][ \t]*\r?$`)
)

const passwordEnd = `(?:password|passwd|pass|pwd)`

// reference is one as it stands in a text.
type reference struct {
	span
	name, or string // or: its default
	python   bool   // %(name)s
}

func referenceOf(text string, m []int) reference {
	at := func(n int) string {
		if m[2*n] < 0 {
			return ""
		}
		return text[m[2*n]:m[2*n+1]]
	}
	r := reference{span: span{m[2], m[3]}, name: at(2) + at(5) + at(6), python: at(6) != ""}
	if at(3) != "?" { // behind that stands what a shell says
		r.or = at(4)
	}
	return r
}

// passwordReferences returns the references of text that stand where a password does, in
// their order.
func passwordReferences(text string) []reference {
	if !strings.Contains(text, "$") && !strings.Contains(text, "%(") {
		return nil
	}
	var out []reference
	for _, x := range referenceAtRE {
		for _, m := range x.FindAllStringSubmatchIndex(text, -1) {
			out = append(out, referenceOf(text, m))
		}
	}
	slices.SortStableFunc(out, func(a, b reference) int { return a.s - b.s })
	return slices.CompactFunc(out, func(a, b reference) bool { return a.s == b.s }) // PASSWORD:$A@
}

// Settings returns the values that text gives to each setting on a line of its own, as an
// .env file does. Where there are more than one, nobody can tell which of them counts.
func Settings(text string) map[string][]string {
	out := map[string][]string{}
	seen := map[[2]string]bool{} // one setting can have a value on each line
	for _, m := range settingLineRE.FindAllStringSubmatch(text, -1) {
		v := m[2] + m[3] + m[4]
		if r := oneReferenceRE.FindStringSubmatchIndex(v); r != nil {
			if r := referenceOf(v, r); r.name == m[1] && r.or == "" {
				continue // PASSWORD: ${PASSWORD} hands it on
			}
		}
		if is := [2]string{m[1], v}; v != "" && !seen[is] {
			seen[is] = true
			out[m[1]] = append(out[m[1]], v)
		}
	}
	return out
}

// setIn reports whether v is $NAME and text itself sets NAME. A password can begin with a "$"
// too, and elsewhere such a one is (templateForms).
func setIn(text, v string) bool {
	name, ok := strings.CutPrefix(v, "$")
	return ok && oneReferenceRE.MatchString(v) && len(Settings(text)[name]) > 0
}

// settings are what a text can refer to: set, or where that is nil its own. A text has room
// for many references to one setting: what that comes to is told once.
type settings struct {
	text     string
	set      map[string][]string
	sections []iniSection // of text
	forAll   []int        // those of them that are called DEFAULT
	told     map[toldKey]toldValue
	written  int // how much of the values stands in the text now
}

// iniSection is a section of a text, and what it sets, by the names in lower case.
type iniSection struct {
	span
	set map[string][]string // nil: not read yet
}

type toldKey struct {
	name    string
	python  bool
	section int
}

type toldValue struct {
	value string
	names []string
}

func newSettings(text string, set map[string][]string) *settings {
	if set == nil {
		set = Settings(text)
	}
	s := &settings{text: text, set: set, sections: []iniSection{{}}, told: map[toldKey]toldValue{}}
	for _, m := range iniSectionRE.FindAllStringSubmatchIndex(text, -1) {
		s.sections[len(s.sections)-1].e = m[0]
		if strings.EqualFold(text[m[2]:m[3]], "DEFAULT") {
			s.forAll = append(s.forAll, len(s.sections))
		}
		s.sections = append(s.sections, iniSection{span: span{s: m[0]}})
	}
	s.sections[len(s.sections)-1].e = len(text)
	return s
}

// value returns what the reference r comes to, "" if that can't be told, and the names of
// the settings that say it.
func (s *settings) value(r reference) (string, []string) {
	key := toldKey{r.name, r.python, sort.Search(len(s.sections), func(i int) bool { return s.sections[i].s > r.s }) - 1}
	if len(s.values(r, key.section)) == 0 {
		return r.or, []string{r.name}
	}
	t, ok := s.told[key]
	if !ok {
		t.value, t.names = s.follow(r, key.section)
		s.told[key] = t
	}
	return t.value, t.names
}

func (s *settings) follow(r reference, section int) (string, []string) {
	names := []string{r.name}
	for range 4 { // A_PASSWORD=${B}, B=…
		vs := s.values(r, section)
		if len(vs) == 0 {
			return r.or, names
		} else if len(vs) > 1 {
			return "", nil
		}
		m := oneReferenceRE.FindStringSubmatchIndex(vs[0])
		if m == nil {
			return vs[0], names
		}
		next := referenceOf(vs[0], m)
		if next.name == r.name { // PASSWORD=${PASSWORD:-…}
			return next.or, names
		} else if !passwordEndRE.MatchString(r.name) { // ReferenceLines doesn't say who wrote it
			return "", nil
		}
		r, names = next, append(names, next.name)
	}
	return "", nil
}

// values returns those that the setting of r has. Python looks for it in the section that
// refers to it, or else in the one for all.
func (s *settings) values(r reference, section int) []string {
	if !r.python {
		return s.set[r.name]
	}
	if vs := s.sections[section].values(s.text, r.name); len(vs) > 0 {
		return vs
	}
	for _, i := range slices.Backward(s.forAll) {
		if i != section {
			return s.sections[i].values(s.text, r.name)
		}
	}
	return nil
}

func (p *iniSection) values(text, name string) []string {
	if p.set == nil {
		p.set = map[string][]string{}
		for n, vs := range Settings(text[p.s:p.e]) {
			n = strings.ToLower(n)
			p.set[n] = append(p.set[n], vs...)
		}
	}
	return p.set[strings.ToLower(name)]
}

// writes reports whether v, the value of a setting, may stand in the place of one more
// reference. A long value in the place of each would make a text of gigabytes.
func (s *settings) writes(v string) bool {
	s.written += len(v)
	return s.written <= len(s.text)+maxSpelledOut
}

const maxSpelledOut = 1 << 16

// WithReferences returns text with a word in the place of each password that it refers to by
// name, and what the words stand for. A host that it refers to is written out. What a setting
// is, set says, for a compose file that gets them from the .env beside it; nil: text itself. A
// reference in a comment is none.
func WithReferences(text string, set map[string][]string) (string, []Reference) {
	places := passwordReferences(text)
	if len(places) == 0 {
		return text, nil
	}
	s := newSettings(text, set)
	word := "reference"
	for strings.Contains(text, word) {
		word += "x"
	}
	var refs []Reference
	var b strings.Builder
	last, line, seen, comment := 0, lineStarts{text: text}, -1, false
	for _, m := range referenceRE.FindAllStringSubmatchIndex(text, -1) {
		r := referenceOf(text, m)
		for len(places) > 0 && places[0].s < r.s {
			places = places[1:]
		}
		if at := line.start(r.s); at != seen {
			seen, comment = at, commentLineRE.MatchString(text[at:r.s])
		}
		if comment {
			continue
		}
		by := "$" + r.name // the user in a URL is over at a ":", which a default has
		if v, names := s.value(r); v == "" {
		} else if len(places) > 0 && places[0].s == r.s {
			by = word + strconv.Itoa(len(refs))
			refs = append(refs, Reference{Word: by, Value: v, Names: names})
		} else if part, _ := loginName(r.name); part == loginHost && s.writes(v) && loginHostOf(v) != "" {
			by = v
		}
		b.WriteString(text[last:r.s] + by)
		last = r.e
	}
	b.WriteString(text[last:])
	return b.String(), refs
}

// ReferredNames returns the names of the settings that text refers to where a password
// stands.
func ReferredNames(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range passwordReferences(text) {
		if !seen[r.name] {
			seen[r.name], out = true, append(out, r.name)
		}
	}
	return out
}

// ReferenceLines returns the lines of text that say which password a reference is, each behind
// the setting's name and a "=", in their order, a long one by its checksum: those that refer to
// it where a password stands, and those that set it. By them it is told whether a sandbox wrote
// one. It asks for less than WithReferences does: here are comments too, and settings that have
// no value yet. also are names that another file refers to.
func ReferenceLines(text string, also []string) []string {
	places := passwordReferences(text)
	names := map[string]bool{}
	for _, n := range also {
		names[strings.ToLower(n)] = true
	}
	for _, r := range places {
		names[strings.ToLower(r.name)] = true
	}
	if len(names) == 0 {
		return nil
	}
	var out []string
	start := 0
	for line := range strings.Lines(text) {
		said := "=" + strings.TrimSpace(line)
		if len(said) > maxUserinfo { // each of the references in it has a copy
			sum := sha256.Sum256([]byte(said))
			said = "=" + hex.EncodeToString(sum[:])
		}
		if m := setsRE.FindStringSubmatch(line); m != nil && names[strings.ToLower(m[1])] {
			out = append(out, m[1]+said)
		}
		for start += len(line); len(places) > 0 && places[0].s < start; places = places[1:] {
			out = append(out, places[0].name+said)
		}
	}
	return out
}
