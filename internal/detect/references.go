package detect

import (
	"regexp"
	"slices"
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
	for _, m := range settingLineRE.FindAllStringSubmatch(text, -1) {
		v := m[2] + m[3] + m[4]
		if r := oneReferenceRE.FindStringSubmatchIndex(v); r != nil {
			if r := referenceOf(v, r); r.name == m[1] && r.or == "" {
				continue // PASSWORD: ${PASSWORD} hands it on
			}
		}
		if v != "" && !slices.Contains(out[m[1]], v) {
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

// settings are what a text can refer to: set, or where that is nil its own.
type settings struct {
	text string
	set  map[string][]string
}

// value returns what the reference r comes to, "" if that can't be told, and the names of
// the settings that say it.
func (s *settings) value(r reference) (string, []string) {
	names := []string{r.name}
	for range 4 { // A_PASSWORD=${B}, B=…
		vs := s.set[r.name]
		if r.python {
			vs = s.section(r)
		}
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
		next.span = r.span
		r, names = next, append(names, next.name)
	}
	return "", nil
}

// section returns the values that the setting of r has where Python's settings look for it:
// in the section that r stands in, or else in the one for all.
func (s *settings) section(r reference) []string {
	var own, all string
	start, name := 0, ""
	cut := func(end int) {
		if start <= r.s && r.s < end {
			own = s.text[start:end]
		} else if strings.EqualFold(name, "DEFAULT") {
			all = s.text[start:end]
		}
	}
	for _, m := range iniSectionRE.FindAllStringSubmatchIndex(s.text, -1) {
		cut(m[0])
		start, name = m[0], s.text[m[2]:m[3]]
	}
	cut(len(s.text))
	for _, part := range []string{own, all} {
		var vs []string
		for n, v := range Settings(part) {
			if strings.EqualFold(n, r.name) {
				vs = append(vs, v...)
			}
		}
		if len(vs) > 0 {
			return vs
		}
	}
	return nil
}

// WithReferences returns text with a word in the place of each password that it refers to
// by name, and what the words stand for. A host that it refers to is written out. What a
// setting is, set says, for a compose file that gets them from the .env beside it; nil: text
// itself. A reference in a comment is none.
func WithReferences(text string, set map[string][]string) (string, []Reference) {
	places := passwordReferences(text)
	if len(places) == 0 {
		return text, nil
	}
	if set == nil {
		set = Settings(text)
	}
	s := &settings{text: text, set: set}
	word := "reference"
	for strings.Contains(text, word) {
		word += "x"
	}
	var refs []Reference
	var b strings.Builder
	last := 0
	for _, m := range referenceRE.FindAllStringSubmatchIndex(text, -1) {
		r := referenceOf(text, m)
		if commentLineRE.MatchString(text[strings.LastIndexByte(text[:r.s], '\n')+1 : r.s]) {
			continue
		}
		by := "$" + r.name // the user in a URL is over at a ":", which a default has
		if v, names := s.value(r); v == "" {
		} else if slices.ContainsFunc(places, func(p reference) bool { return p.s == r.s }) {
			by = word + strconv.Itoa(len(refs))
			refs = append(refs, Reference{Word: by, Value: v, Names: names})
		} else if part, _ := loginName(r.name); part == loginHost && loginHostOf(v) != "" {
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
	for _, r := range passwordReferences(text) {
		if !slices.Contains(out, r.name) {
			out = append(out, r.name)
		}
	}
	return out
}

// ReferenceLines returns the lines of text that say which password a reference is, each
// behind the setting's name and a "=", in their order: those that refer to it where a
// password stands, and those that set it. By them it is told whether a sandbox wrote one. It
// asks for less than WithReferences does: here are comments too, and settings that have no
// value yet. also are names that another file refers to.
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
		if m := setsRE.FindStringSubmatch(line); m != nil && names[strings.ToLower(m[1])] {
			out = append(out, m[1]+said)
		}
		for start += len(line); len(places) > 0 && places[0].s < start; places = places[1:] {
			out = append(out, places[0].name+said)
		}
	}
	return out
}
