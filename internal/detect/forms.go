package detect

import (
	"regexp"
	"strings"

	"redactproxy/internal/marker"
)

// Forms that give a secret its name in another way than NAME = "…" and
// NAME: "…" (assign.go). A value found here is replaced wherever it stands, so
// a false one is dear. All forms were tried on the files of 226 projects: of the
// 138 values that they found there and nothing else did, 7 are no secret, and
// three of those are public keys.

// formWindow is how many bytes around a name or a value its form is read in.
const formWindow = 240

var (
	// settingCallRE is a call that sets a setting or reads one: its first
	// string is the name, its second the value, or what holds without one.
	// The two strings of any other call are names of things nearly always.
	settingCallRE = re(`(?i)(?:` +
		`(?:set|put|stub|with|get)_?env\w*` + // os.Setenv, vi.stubEnv, WithEnvironment, getEnv
		`|\b(?:env|config)` + // env('X', …), config("X", default=…)
		`|(?:env\w*|conf|config|configuration|cfg|settings|props|properties|options|viper|app)(?:\(\))?(?:\.|->|::)(?:get|set|put|fetch|read|str)` +
		`|set_?default|set_?property|\bset_var|get_?or_?default|(?-i:getProperty)|\bdefine` +
		`)(?:<\w+>)?\(\s*$|\bsetattr\(\s*[\w.]+,\s*$`)

	// authorizationRE and cookieRE are the headers whose value is a token,
	// though their name doesn't say so, headerRE one of them or another one: no
	// other thing has such a name. authSchemeRE is how the value may begin.
	authorizationRE = re(`(?i)^(?:[\w\-]+-)?authorization$`)
	cookieRE        = re(`(?i)^(?:set-)?cookie$`)
	headerRE        = re(`(?i)^(?:x-[\w\-]+|(?:[\w\-]+-)?authorization|(?:set-)?cookie)$`)
	authSchemeRE    = re(`(?i)^(?:bearer|basic|token|apikey|api-key|key) +`)
	// choiceRE is in an element that offers its value: a button, a choice.
	choiceRE = re(`(?i)\stype\s*=\s*["']?(?:radio|checkbox|button|submit|reset)\b`)

	// What stands between the name and the quote before the value.
	argumentRE = re(`(?i)^\s*,\s*(?:default\w*\s*[=:]\s*)?`)
	arrowRE    = re(`^\s*(?:=>|:)\s*`)
	memberRE   = re(`^\s*\]\s*(?:\|\||\?\?)?=\s*`)           // ENV["X"] =
	insteadRE  = re(`^\s*[\])]\s*(?:\|\||\?\?|\?:|or\b)\s*`) // process.env["X"] ??
)

// namedPairs finds the secrets of text whose name is a string of its own, or a
// symbol of Ruby's: config[:api_token] = "…".
func namedPairs(text string, src *source) []Finding {
	var out []Finding
	run := 0
	lines := newLineReader(text, src)
	for i := 0; i < len(text); i++ {
		n := strings.IndexAny(text[i:], `"']`)
		if n < 0 {
			break
		}
		i += n
		ks := i // the name ends at i
		for ks > 0 && (isKeyByte(text[ks-1]) || text[ks-1] == ':') {
			ks--
		}
		s, e := ks-1, i+1 // with its quotes
		if text[i] == ']' {
			s, e = ks, i
			if text[ks] != ':' {
				continue
			}
		} else if s < 0 || text[s] != text[i] {
			continue
		}
		name, header := text[ks:i], headerRE.MatchString(text[ks:i])
		if !header && !secretKey(name) {
			continue
		}
		v, instead := pairedValue(text, s, e, header)
		if v < 0 {
			continue
		}
		if !header {
			ls, _ := lines.read(s, v, false, false)
			out = append(out, lines.judge(name, ls, formValue, Finding{Rule: "env-pair", prio: 70})...)
		}
		group, vs, ve := assigned(text, v, &run)
		if group != 2 && group != 3 || instead && comparedRE.MatchString(text[ve+1:min(len(text), ve+1+formWindow)]) {
			continue
		}
		if n, t, ok := headerValue(name, text[vs:ve]); header && ok {
			out = append(out, Finding{Start: vs + n, End: ve, Type: t, Rule: "env-pair", prio: 70})
		} else if t, ok := formValue(name, text[vs:ve]); !header && ok {
			out = append(out, Finding{Start: vs, End: ve, Type: t, Rule: "env-pair", prio: 70})
		}
	}
	return out
}

// headerValue reports whether the header called name has a secret in value, from
// where on, and its type.
func headerValue(name, value string) (from int, t marker.Type, ok bool) {
	switch {
	case cookieRE.MatchString(name): // most cookies in code are "foo=bar"
		for _, c := range strings.Split(value, ";") {
			_, v, _ := strings.Cut(c, "=")
			if v = strings.TrimSpace(v); Random(v) && !isPlaceholder(v) { // sid=#{token}
				return 0, marker.Token, true
			}
		}
		return 0, "", false
	case authorizationRE.MatchString(name):
		name = "token"
	}
	if m := authSchemeRE.FindStringIndex(value); m != nil {
		from = m[1]
	}
	t, ok = formValue(name, value[from:])
	return from, t, ok
}

// pairedValue returns where the value of the name text[s:e] stands, or -1. With
// instead it is what holds when there is no such setting.
func pairedValue(text string, s, e int, header bool) (v int, instead bool) {
	before, after := text[max(0, s-formWindow):s], text[e:min(len(text), e+formWindow)]
	behind := func(r *regexp.Regexp) int {
		if m := r.FindStringIndex(after); m != nil {
			return e + m[1]
		}
		return -1
	}
	switch byteAt(strings.TrimLeft(after, " \t\r\n"), 0) {
	case ',':
		if header || inSettingCall(before) || inMapCall(before) {
			return behind(argumentRE), false
		}
	case ':', '=': // as for any name, which Authorization is not (assignments)
		if header {
			return behind(arrowRE), false
		}
	case ']':
		if !strings.HasSuffix(strings.TrimRight(before, " \t\r\n"), "[") {
			break
		}
		if v := behind(memberRE); v >= 0 {
			return v, false
		}
		return behind(insteadRE), true
	case ')':
		if inSettingCall(before) {
			return behind(insteadRE), true
		}
	}
	return -1, false
}

// mapCallRE is a call that makes a map of names and their values: Java's
// Map.of("user", "app", "password", "…").
var mapCallRE = re(`\b(?:(?:Immutable)?Map\.(?:of|entry)|(?:new\s+)?(?:\w+\.)?(?:SimpleEntry|KeyValuePair)(?:<[^<>()]*>)?|\.put)\(\s*(?:"[^"\n]*"\s*,\s*[^,()]*,\s*)*$`)

// inMapCall reports whether a string behind before is a name in such a call.
func inMapCall(before string) bool {
	before = strings.TrimRight(before, " \t\r\n")
	return before != "" && (before[len(before)-1] == '(' || before[len(before)-1] == ',') && (strings.Contains(before, "Map.") || strings.Contains(before, ".put(") || strings.Contains(before, "Entry") || strings.Contains(before, "KeyValuePair")) &&
		mapCallRE.MatchString(before)
}

// inSettingCall reports whether a string behind before is the name in a call
// that sets or reads a setting.
func inSettingCall(before string) bool {
	before = strings.TrimRight(before, " \t\r\n")
	if !strings.HasSuffix(before, "(") && !(strings.HasSuffix(before, ",") && strings.Contains(before, "setattr(")) {
		return false // most names in quotes: this is asked for each of them
	}
	return settingCallRE.MatchString(before[max(0, len(before)-64):])
}

// stringType is the type of a string in the languages that write it behind
// the name: string | undefined, Optional[str], &'static str, String?.
const stringType = `(?:[\w.]+[\[<]\s*)?&?(?:'\w+\s+)?(?:\w+(?:\.|::))*(?:SecretStr|[sS]tr(?:ing)?|CharSequence|Final|any)\b[\]>]?[?!]?(?:\s*\|\s*(?:null|undefined|None))*`

// conversion is a call that makes another type of a string.
const conversion = `&?(?:\w+::)*\w+::(?:from|new)|\[\](?:byte|rune)|(?:\w+\.)*(?:Some|SecretStr|SecretString|String|str|bytes|bytearray|Buffer\.from|TEXT|_T|F|strdup|dedent)|Hash::make|bcrypt|new\s+\w*(?:Secret|String)\w*`

// literalForms are what stands before a string in a source file, from its name
// (group 1) on.
var literalForms = []struct {
	last   string         // the last sign before the string is one of these, or any
	behind *regexp.Regexp // stands behind the string
	not    *regexp.Regexp // or doesn't
	re     *regexp.Regexp
}{
	{last: "=", re: re(`(?:^|[^\w.$])([A-Za-z_]\w*)[?!]?\s*:\s*` + stringType + `\s*=\s*$`)},                                // password: string =
	{last: "=", re: re(`(?:^|\s)([A-Za-z_]\w*)[ \t]+string\s*=\s*$`)},                                                       // Go's var password string =
	{last: "=", re: re(`\bchar\s+([A-Za-z_]\w*)\s*\[[^\[\]]*\]\s*=\s*$`)},                                                   // char password[] =
	{last: ":=>", re: re(`([A-Za-z_]\w*)["']?[?!]?[ \t]*(?:=>|:=|=|:)[ \t]*\r?\n\s*$`)},                                     // password: on the line before
	{re: re(`(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+$`)},                                                         // #define WIFI_PASSWORD
	{last: `\(`, re: re(`([A-Za-z_]\w*)[ \t]*:?=[ \t]*[\\(][ \t]*\r?\n\s*$`)},                                               // password = \ on it
	{last: `\`, re: re(`(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+\\\r?\n\s*$`)},                                    // #define WIFI_PASSWORD \
	{last: "|?:r=", not: comparedRE, re: re(`([A-Za-z_]\w*)[?!]?(?:\s*\|\||\s*\?\?|\s\?:|\sor)=?\s*$`)},                     // options.password ??
	{last: "(", re: re(`([A-Za-z_]\w*)["']?\s*(?::\s*` + stringType + `\s*)?(?::=|=>|=|:)\s*(?:` + conversion + `)\(\s*$`)}, // password := []byte(
	{last: "(", behind: onlyRE, re: re(`(?:^|[^\w$])([sS]et(?:_[A-Za-z]|[A-Z])\w*)\(\s*$`)},                                 // db.setPassword(
	{last: "(", behind: onlyRE, re: re(`(?i)(?:\.|->|::)\s*((?:with_?)?(?:(?:api|access|client|bearer|private|master|secret|auth|db|admin|user|root|default)_?)*(?:password|passwd|passphrase|secret|token|key))\(\s*$`)}, // builder.password(
}

var (
	// comparedRE stands behind a string that is compared, not given.
	comparedRE = re(`^\s*(?:[=!<>]=|\.(?:equals|includes|contains|indexOf|startsWith|test|match)|(?:not\s+)?in\b)`)
	// onlyRE stands behind a call's only argument.
	onlyRE = re(`^\s*\)`)
)

// secretStems are in every word of secretKeyWords.
var secretStems = strings.Fields("pass pwd secret token key credential creds auth session device pat mnemonic seed phrase dsn conn")

// namedLiterals finds the secrets of a source file whose name stands before
// the string in one of literalForms.
func namedLiterals(text string, src *source) []Finding {
	var out []Finding
	lines := newLineReader(text, src)
	for i, l := range src.lits {
		if l.s < 0 || l.in.s == l.s || strings.IndexByte("\"'`", text[l.in.s-1]) < 0 {
			continue // it began above (within), a comment, or what stands behind an expression in a string
		}
		from := max(0, l.s-formWindow)
		if i > 1 {
			from = max(from, src.lits[i-2].e) // the string before may be the name
		}
		before := text[from:l.s]
		last := strings.TrimRight(before, " \t\r\n")
		if last == "" || !containsAny(strings.ToLower(last), secretStems) {
			continue
		}
		for _, f := range literalForms {
			if f.last != "" && strings.IndexByte(f.last, last[len(last)-1]) < 0 {
				continue
			}
			m := f.re.FindStringSubmatchIndex(before)
			if m == nil || !secretKey(before[m[2]:m[3]]) {
				continue
			}
			named, behind := from+m[2], text[l.e:min(len(text), l.e+formWindow)]
			if q := before[m[3]]; (q == '"' || q == '\'') && src.starts(named) {
				named = from + m[3] + 1 // 'password' => Hash::make(
			}
			if l.in.s-l.s > 2 && strings.Contains(before[m[3]:], "\n") { // def f() -> Token: """what it does"""
				continue
			}
			if !src.code(named, l.s) || f.behind != nil && !f.behind.MatchString(behind) || f.not != nil && f.not.MatchString(behind) {
				continue
			}
			if ls := lines.literals(i, named); len(ls) > 0 && !lines.oneLiner(l.s, ls) {
				out = append(out, lines.judge(before[m[2]:m[3]], ls, formValue, Finding{Rule: "assignment", prio: 60})...)
			} else if t, ok := formValue(before[m[2]:m[3]], text[l.in.s:l.in.e]); ok {
				out = append(out, Finding{Start: l.in.s, End: l.in.e, Type: t, Rule: "assignment", prio: 60})
			}
			break
		}
	}
	return out
}

// constantRE is a constant's name, or a mask.
var constantRE = re(`^[A-Z]+(?:[_=][A-Z]+)*$|^[\[<(*]+[A-Za-z_ \-]+[\]>)*]+$`)

// addressRE is an address with its port: a cluster's node "with password".
var addressRE = re(`^[0-9]{1,3}(?:\.[0-9]{1,3}){3}:[0-9]+$`)

// formValue reports whether value, which one of the forms here gives name, is
// a secret, and its type. Under the name of a key or a token a name or a
// sentence is none: OPENAI_API_KEY is "test-openai-key" in a test, and
// "user_provided" where the user gives it.
func formValue(name, value string) (marker.Type, bool) {
	v := unmasked(value)
	t, ok := typeOf(name, v)
	if !ok || longText(value) || !keyedValueOK(name, v, true, t) || addressRE.MatchString(v) || constantRE.MatchString(v) ||
		strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") { // a template: {csrf_hash}
		return "", false
	}
	if t != marker.Password && (plainWords(v, "-_.", 1, 4) || textLike(v) && !strings.ContainsAny(v, "0123456789")) {
		return "", false
	}
	return t, true
}
