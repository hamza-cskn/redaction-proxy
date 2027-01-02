// Package detect finds sensitive values in text and replaces them with
// markers (design §10).
package detect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Profile selects extra rules based on where the text came from (provenance, D-72).
type Profile int

const (
	ProfileDefault Profile = iota
	// ProfileSecretHeavy is for output of secret-heavy sources (printenv,
	// .env files, kubectl get secret): stricter rules apply.
	ProfileSecretHeavy
	// ProfileAuthorship is for git log/blame/show output: authorship
	// emails are exempt (D-05).
	ProfileAuthorship
)

func (p Profile) String() string {
	switch p {
	case ProfileSecretHeavy:
		return "secret-heavy"
	case ProfileAuthorship:
		return "authorship"
	}
	return "default"
}

// Finding is one sensitive span of the scanned text. Value is what gets
// registered in the store; it must never be logged.
type Finding struct {
	Start, End int
	Type       marker.Type
	Rule       string
	Value      string
	prio       int
	cut        bool         // cut (cutOf), not stored
	plain      bool         // a plain word: registered Unmatched (plainWord)
	weak       bool         // on weak evidence, plain unless paranoid: a plain word in a secret file under a name that is no secret's, a word of the text's (rule.weak)
	of         *store.Entry // the known value it is, nil for what a rule found
	placed     bool         // a guess of paranoid mode's that is a word or a number: registered Unmatched (restLines)
	has        bool         // a known value is in what it decodes to
	spared     bool         // none in a file, by what stands around it (exemptions)
	open       bool         // nor in another text, as nobody knows it, unless the sandbox chose what stands around it
	line       *valueLine   // the line that it is of a value over several (lines.go)
	whole      string       // of the first of them, and of a URL's password: the value as a program reads it, if it is known everywhere
	inURL      int          // whole is what a program reads here, if it takes off the escapes of a URL's password so many times (InURL)
	wholePlain bool         // and it is a plain word, known only where it is
	// Guess: only what stands around it, or its shape, says that it is a
	// secret (guessed).
	Guess bool
}

// InPlace reports whether f hides its value there and says nothing of it
// anywhere else (store.Origin.Unmatched).
func (f *Finding) InPlace() bool { return f.plain || f.of != nil && f.of.Unmatched }

// Config holds detection settings.
type Config struct {
	// DeclaredDomains are the user's domains: every name under them is a
	// secret (§2.1).
	DeclaredDomains []string
	// ProjectNames are what the project calls itself (OwnNames).
	ProjectNames []string
	// Paranoid is the policy's paranoid mode: a plain word found as a password is a known value
	// like any other (plainWord), and what a rule leaves visible by a guess is hidden (wary).
	Paranoid bool
	// Also is asked too what is a secret in a text, behind all readers: what it
	// says is taken as it is. Tests give one that fails.
	Also func(text string) []Finding
	// SecretCode are the files of the workspace, by their paths from its root, that are
	// code and hold settings that git ignores, and that the user let the sandbox have.
	// Their code is read as code, and their values as those of a secret file (letcode.go).
	SecretCode []string
	// Unredacted says which files show their values as they are; nil: none. It
	// counts for nothing in paranoid mode.
	Unredacted *Unredacted
}

// Engine runs every detector. It is safe for concurrent use.
type Engine struct {
	store    *store.Store
	sums     *summer // of the pieces of large values
	rules    []rule
	paranoid bool
	also     func(string) []Finding
	own      OwnNames // the project's
	// unredacted says which files show as it is what only a rule finds; nil: none.
	unredacted *Unredacted
	// secretCode are the settings files that are code (Config.SecretCode).
	secretCode map[string]bool
	dry        bool // every finding is cut and none registered (dryRun)

	*matchers
	ruled map[ruledKey]ruled // what the rules found in the texts of one redaction (settled); nil: not kept
	blind bool               // only for Hidden, with RulesOnly
	later *uint64            // only for a Later: values learned after it are found, and nothing else

	// Only for what a host answers (ForAnswers), or if all is matched
	// (MatchingAll): the engine this one is made of, and the host.
	base *Engine
	host string
	all  bool

	spare func(text string) [][2]int // only for Sparing, of base: these parts are no values
}

// matchers look for the known values. They are built when a text is read after the store has
// changed.
type matchers struct {
	mu    sync.Mutex
	known *knownSet
	moved *movedValues
	sent  []store.Sent // what the host had got when known was built (ForAnswers)
}

// New returns an engine that matches known values from st.
func New(st *store.Store, cfg Config) *Engine {
	rules := builtinRules()
	rules = append(rules, formatRules()...)
	rules = append(rules, placedRules()...)
	rules = append(rules, gitleaksRules()...)
	rules = append(rules, hostnameRules(cfg.DeclaredDomains)...)
	e := &Engine{store: st, sums: newSummer(st.SumKey()), rules: rules, paranoid: cfg.Paranoid, also: cfg.Also, matchers: &matchers{}}
	if !cfg.Paranoid {
		e.own = NewOwnNames(cfg.ProjectNames)
		e.unredacted = cfg.Unredacted
		e.secretCode = map[string]bool{}
		for _, f := range cfg.SecretCode {
			e.secretCode[f] = true
		}
	}
	e.takeOver()
	return e
}

// Paranoid reports whether the mode is paranoid.
func (e *Engine) Paranoid() bool { return e.paranoid }

// Scan returns the sensitive spans of text, merged so they don't overlap,
// in order. Registered markers are never findings (D-80).
func (e *Engine) Scan(text string, p Profile) []Finding {
	return e.scanWith(text, p, store.Origin{}, nil)
}

// ScanFile is Scan for lines that somebody adds to the file name: each part of text that is
// added, in order, is read with what stands around it (RedactShown). It finds too what the
// file's language (namedLiterals), its name (soleLine), or the place in one of files (MovedIn)
// makes a secret.
func (e *Engine) ScanFile(name, text string, added [][2]int, p Profile, files ...string) []Finding {
	if len(added) == 0 {
		return nil
	}
	var src *source
	if p == ProfileDefault {
		src = readSource(name, text)
	}
	var out []Finding
	if e.secretCode[name] && p == ProfileDefault && !e.paranoid {
		if src == nil {
			p = ProfileSecretHeavy
		} else {
			for _, f := range e.codeValues(name, text, src) {
				if meets(added, f.Start, f.End) {
					out = append(out, f)
				}
			}
		}
	}
	sole := soleLine(name, text, added)
	asIs := e.unredacted.of(name, p, false)
	for _, w := range windows(text, added, p, src) {
		fs := e.scanWith(w.text, p, store.Origin{InSettings: settingsFileRE.MatchString(name), InLogins: loginsFile(name), AsIs: asIs}, nil, append(w.within(sole), w.known...)...)
		if w.src != nil && len(namedInAny(w.text, w.src)) > 0 {
			fs = append(fs, e.scanWith(w.text, p, store.Origin{InFile: true, AsIs: asIs}, w.src)...)
		}
		for _, v := range e.movedIn(w.text, everything, true, files...) {
			if v.Seen != store.InClear {
				fs = append(fs, Finding{Start: v.Start, End: v.End, Type: v.Type, Rule: "moved-value", Value: v.Value, plain: true})
			}
		}
		for _, f := range fs {
			if f.Start, f.End = f.Start+w.s, f.End+w.s; meets(added, f.Start, f.End) {
				out = append(out, f)
			}
		}
	}
	return out
}

// scanWith is Scan for text of o, what the file of src holds, or with nil no
// source file's, with extra findings besides the detectors' own.
func (e *Engine) scanWith(text string, p Profile, o store.Origin, src *source, extra ...Finding) []Finding {
	if text == "" {
		return nil
	}
	masked, exempt := e.maskRegistered(text)
	if o.InSettings {
		extra = append(extra, inAnyLanguage(masked, barePasswords)...)
		extra = append(extra, inAnyLanguage(masked, func(text string) []Finding { return signedValues(text, true) })...)
	}
	if e.paranoid && valuesOf(p, o) && !o.InJSON {
		extra = append(extra, spareVersions(masked, restLines(masked, p == ProfileSecretHeavy))...)
	}
	if o.InLogins {
		extra = append(extra, loginLines(masked)...)
		if e.paranoid {
			extra = append(extra, loginNames(masked)...)
		}
	}
	fs := append(e.scan(masked, p, 0, src), extra...)
	var parts [][2]int
	if o.AsIs == store.AsIsParts {
		parts = rustTests(masked)
	}
	fs = slices.DeleteFunc(fs, func(f Finding) bool {
		return f.spared && o.InFile || f.open && !o.Chosen || o.InFile && loginAndHost(masked, f) || e.ownName(f.Type, masked[f.Start:f.End]) ||
			e.leaves(masked, f, o, parts)
	})
	fs = merge(text, clipExempt(text, fs, exempt))
	for i := range fs {
		fs[i].plain = fs[i].placed || fs[i].weak && !e.paranoid || e.plain(fs[i].Rule, fs[i].Type, fs[i].Value, p, o) ||
			!e.paranoid && p != ProfileSecretHeavy && maybeVersion(text, fs[i]) || fs[i].Type == marker.Password && e.own.Has(fs[i].Value)
		if l := fs[i].line; l != nil && l.whole != "" && !e.plain(fs[i].Rule, fs[i].Type, l.whole, p, o) {
			fs[i].whole = l.whole
		}
		// The password of a URL without its escapes is what a program writes elsewhere.
		if v := store.AsRead(fs[i].Rule, fs[i].Value); v != fs[i].Value && !fs[i].plain && !e.plain(fs[i].Rule, fs[i].Type, v, p, o) {
			fs[i].whole = v
		}
		e.readInURL(text, &fs[i], p, o)
	}
	return fs
}

// readInURL notes what a program reads in f's place of text, if that is a URL's password
// with escapes. A value of the store's is found there too, by no rule for URLs.
func (e *Engine) readInURL(text string, f *Finding, p Profile, o store.Origin) {
	if f.cut || !strings.Contains(f.Value, "%") {
		return
	}
	times := InURL(text, f.Start, f.End)
	if times == 0 {
		return
	}
	if v, ok := unescaped(f.Value, times); ok && !e.store.Exempted(v) {
		f.whole, f.inURL, f.wholePlain = v, times, f.InPlace() || e.plain(urlRule, f.Type, v, p, o)
	}
}

// plain reports whether value, found by rule as a secret of type t in text of profile p and
// origin o, is hidden where it was found and matched nowhere else (Unmatched). That is, outside
// a secret file, a plain word (plainWord), a name (named), text (spokenText) and a version
// (versionOnly). In paranoid mode it is only a name without a digit under a token's key in a
// JSON file, which holds data as often as settings: {"token": "large-request"}.
func (e *Engine) plain(rule string, t marker.Type, value string, p Profile, o store.Origin) bool {
	if e.paranoid {
		return o.InJSON && p != ProfileSecretHeavy && t == marker.Token && !strings.ContainsAny(value, "0123456789") && named(rule, t, value)
	}
	return p != ProfileSecretHeavy && (plainWord(rule, t, value) || named(rule, t, value) || versionOnly(rule, value) ||
		secretType(t) && keyRules[rule] && spokenText(value) && (o.InTexts || !o.InFile && e.inPlace(value)))
}

// inPlace reports whether value is known as one that is hidden only where it was
// found.
func (e *Engine) inPlace(value string) bool {
	en, ok := e.store.Find(value)
	return ok && en.Unmatched
}

// named reports whether value, found by rule as a secret of type t, is one by its key's name
// alone and reads as text (textLike): code has any name there (token: 'TransientService'), and
// as a known value it would be a marker wherever that stands. What that costs: a secret that a
// person chose (keyboard cat, Summer2024!), in a file that is no secret file, is in clear
// outside that place. A password is judged by plainWord alone.
func named(rule string, t marker.Type, value string) bool {
	return t != marker.Password && (keyRules[rule] || serviceRules()[rule]) && textLike(value) && !seedNamed("seed", value)
}

// Result is the outcome of redacting one text.
type Result struct {
	Text     string
	Findings []Finding // their Value fields must never be logged
	Personal int       // number of personal-data values (data dumps, D-72)
	// Spans are the places where Text isn't the text that was redacted, in
	// order. RedactEncoded doesn't set them.
	Spans []Span
	// Seen is the store's version Redact ends with: every value known then was looked for in
	// the text. One learned after it, maybe from the text itself, is Later's.
	Seen uint64
	// Names is what a guess took in the code of a file, by its type
	// (RedactFile): names of the code's, for store.Names.
	Names map[string]marker.Type
}

// Span is a part of a redacted text and what stood there, as it stood
// there: in a JSON string with its escapes. Real must never be logged.
type Span struct {
	Start, End int
	Real       string
}

// Real returns the text that was redacted, put together from the spans.
func (r Result) Real() string {
	if len(r.Spans) == 0 {
		return r.Text
	}
	var b strings.Builder
	last := 0
	for _, s := range r.Spans {
		b.WriteString(r.Text[last:s.Start])
		b.WriteString(s.Real)
		last = s.End
	}
	b.WriteString(r.Text[last:])
	return b.String()
}

// Redact replaces every finding in text with its marker and registers the values in the store.
// When that teaches the store new values, the text is redacted again, for their other places in
// it (D-79).
func (e *Engine) Redact(text string, p Profile, o store.Origin) (Result, error) {
	return e.redact(text, p, o, nil)
}

// RedactFile is Redact for the content of the file name. In a source file what a name or a
// shape alone makes a secret is one only outside of the code (source). And only in a file a
// known value is none where what stands around it says so (exemptions). What the sandbox put
// there by its marker and no rule finds is hidden too, by the file's name (Origin.Ref) and the
// place (moved.go).
func (e *Engine) RedactFile(name, text string, p Profile, o store.Origin) (res Result, err error) {
	defer caught(&err)
	o = e.ofFile(name, p, o)
	if key, value, _ := namedByFile(name, text); key != "" {
		return e.redactNamedFile(key, value, text, p, o)
	}
	var src *source
	if p == ProfileDefault {
		src = readSource(name, text)
	}
	// Settings that are code, which the user let the sandbox have: the values are a secret
	// file's. One that can't be read as code is a secret file as a whole.
	var values []Finding
	if e.secretCode[name] && p == ProfileDefault && !e.paranoid {
		if src == nil {
			p = ProfileSecretHeavy
		} else {
			values = e.codeValues(name, text, src)
		}
	}
	res, err = e.settled(func(e *Engine) (Result, error) {
		if res, ok, err := e.redactJSONText(text, p, o, nil); ok {
			return res, err
		}
		return e.apply(text, e.scanWith(text, p, o, src, values...), o)
	})
	if src != nil && !e.paranoid {
		res.Names = src.names
	}
	if err == nil {
		res = e.hideMoved(text, res, e.byPlace(text, everything, false, o.Ref), o)
	}
	return res, err
}

// ofFile is o for the content of the file name, read with profile p. A caller that
// knows more of the file than its name can have said already that it is shown as it is.
func (e *Engine) ofFile(name string, p Profile, o store.Origin) store.Origin {
	o.InFile, o.InTexts, o.InSettings, o.InLogins = true, languageFile(name), settingsFileRE.MatchString(name), loginsFile(name)
	o.InJSON, o.InCode = strings.HasSuffix(strings.ToLower(name), ".json"), languageOf(name) != nil
	o.AsIs = max(o.AsIs, e.unredacted.of(name, p, o.Ignored))
	return o
}

// dryRun is e for a text that isn't there yet: every finding is cut, and none
// is registered.
func (e *Engine) dryRun() *Engine {
	d := e.like()
	d.known, d.moved, d.dry = e.knownValues(), e.movedValues(), true
	return d
}

// like returns an engine with the store and the rules of e.
func (e *Engine) like() *Engine {
	return &Engine{store: e.store, sums: e.sums, rules: e.rules, paranoid: e.paranoid, also: e.also, own: e.own, unredacted: e.unredacted, secretCode: e.secretCode, matchers: &matchers{}}
}

// settled returns what once does when the store learns nothing from it, or the third time.
// It is called with e, which keeps what the rules find: they find the same again, and take
// most of the time.
func (e *Engine) settled(once func(e *Engine) (Result, error)) (Result, error) {
	if e.ruled == nil {
		n := *e
		n.ruled = map[ruledKey]ruled{}
		e = &n
	}
	for i := 0; ; i++ {
		v := e.store.Version()
		res, err := once(e)
		res.Seen = v
		if err != nil || e.store.Version() == v || i == 2 {
			return res, err
		}
	}
}

func (e *Engine) redact(text string, p Profile, o store.Origin, src *source) (_ Result, err error) {
	defer caught(&err)
	return e.settled(func(e *Engine) (Result, error) { return e.redactOnce(text, p, o, src) })
}

func (e *Engine) redactOnce(text string, p Profile, o store.Origin, src *source) (Result, error) {
	if res, ok, err := e.redactJSONText(text, p, o, nil); ok {
		return res, err
	}
	return e.apply(text, e.scanWith(text, p, o, src), o)
}

// Hidden returns the parts of text, the content of the file name, that RedactFile would hide.
// ref is the file's Origin.Ref. It registers nothing.
func (e *Engine) Hidden(name, text string, p Profile, ref string) ([][2]int, error) {
	dry := e.dryRun()
	dry.blind = ref == RulesOnly
	return hidden(dry.RedactFile(name, text, p, store.Origin{Source: store.SourceFile, Ref: ref}))
}

// HiddenInOutput is Hidden for a text that is no file's: what git prints.
func (e *Engine) HiddenInOutput(text string, p Profile) ([][2]int, error) {
	return hidden(e.dryRun().Redact(text, p, store.Origin{Source: store.SourceSandbox}))
}

func hidden(res Result, err error) ([][2]int, error) {
	if err != nil {
		return nil, err
	}
	return res.hidden(), nil
}

// hidden returns the parts of the text that was redacted that r hides, as
// [start, end) in it.
func (r Result) hidden() (out [][2]int) {
	longer := 0 // the text before the redaction, up to here
	for _, s := range r.Spans {
		if IsCut(r.Text[s.Start:s.End]) { // not a string only written in another way
			out = append(out, [2]int{s.Start + longer, s.Start + longer + len(s.Real)})
		}
		longer += len(s.Real) - (s.End - s.Start)
	}
	return out
}

var jsonNumberRE = regexp.MustCompile(`-?[0-9][-+.0-9Ee]*`)

// jsonStrings returns where the strings of text are, a JSON document, with their
// quotes.
func jsonStrings(text string) [][2]int {
	var out [][2]int
	for s := strings.IndexByte(text, '"'); s >= 0 && s < len(text); {
		e := s + 1
		for ; e < len(text) && text[e] != '"'; e++ {
			if text[e] == '\\' {
				e++
			}
		}
		e = min(e+1, len(text))
		out = append(out, [2]int{s, e})
		n := strings.IndexByte(text[e:], '"')
		if n < 0 {
			break
		}
		s = e + n
	}
	return out
}

// redactJSONText redacts a JSON document string by string, including JSON nested inside strings
// (tool arguments): a value can't spill into a neighbouring string, Unicode escapes can't hide
// one, and bytes outside changed strings are kept. A value has its key as context, and the
// lines of a list of strings those around them (acrossStrings). A number that is a known value
// becomes a string, but not in a file, which the sandbox would write back so (exemptions). With
// shown, only the strings in those parts of text are redacted (RedactShown).
func (e *Engine) redactJSONText(text string, p Profile, o store.Origin, shown [][2]int) (Result, bool, error) {
	if !JSONDocument(text) {
		return Result{}, false, nil
	}
	if document, ok := strings.CutPrefix(text, byteOrderMark); ok {
		shown = slices.Clone(shown)
		for i := range shown {
			for end := range shown[i] { // the first line begins with the mark
				shown[i][end] = max(0, shown[i][end]-len(byteOrderMark))
			}
		}
		res, _, err := e.redactJSONText(document, p, o, shown)
		res.Text = byteOrderMark + res.Text
		for i := range res.Spans {
			res.Spans[i].Start += len(byteOrderMark)
			res.Spans[i].End += len(byteOrderMark)
		}
		return res, true, err
	}
	var b strings.Builder
	var res Result
	last := 0
	key := ""
	// The strings that a pair gives a secret's name, by where they start.
	paired := map[int]namedValue{}
	for _, v := range pairsOf(text, true) {
		paired[v.at] = v
	}
	pairedInEnglish := map[int]namedValue{}
	if r := inEnglish(text); r != nil {
		for _, v := range pairsOf(r.text, true) {
			pairedInEnglish[r.other(1, v.at, false)] = v
		}
	}
	// Members whose type follows from their object, not from the string alone.
	byObject := map[int]Finding{}
	for _, f := range jwkMembers(text) {
		byObject[f.Start] = f
	}
	declared := declaredSecrets(text)
	prev := ""                // the string before
	same := map[string]bool{} // what the strings say that are shown (again)
	for _, p := range shown {
		for _, m := range jsonStrings(text[p[0]:p[1]]) {
			same[text[p[0]+m[0]:p[0]+m[1]]] = true
		}
	}
	var place jsonPlace
	read := 0
	numbers := func(to int) { // the known values in text[read:to], between two strings
		if o.InFile || len(e.knownValues().find(text[read:to])) == 0 {
			return
		}
		for _, m := range jsonNumberRE.FindAllStringIndex(text[read:to], -1) {
			lit := text[read+m[0] : read+m[1]]
			t, hits := e.MaskKnown(lit)
			if len(hits) == 0 {
				continue
			}
			if t = `"` + t + `"`; e.dry {
				t = e.cutOf(lit)
			}
			b.WriteString(text[last : read+m[0]])
			res.Spans = append(res.Spans, Span{Start: b.Len(), End: b.Len() + len(t), Real: lit})
			res.Findings = append(res.Findings, Finding{Start: read + m[0], End: read + m[1], Type: hits[0].Type, Rule: "known-value", Value: lit})
			b.WriteString(t)
			last = read + m[1]
		}
	}
	lits := jsonStrings(text)
	across := e.acrossStrings(text, lits, p, o, shown)
	for _, m := range lits {
		numbers(m[0])
		place.step(text[read:m[0]], key)
		read = m[1]
		var s string
		if json.Unmarshal([]byte(text[m[0]:m[1]]), &s) != nil {
			continue
		}
		if shown != nil && !meets(shown, m[0], m[1]) && !(same[text[m[0]:m[1]]] && containsAny(strings.ToLower(EnglishName(key)), secretStems)) {
			if prev = s; nextNonSpace(text, m[1]) == ':' {
				key = s
			}
			continue
		}
		var r Result
		var err error
		f, inObject := byObject[m[0]+1]
		switch {
		case inObject && f.End == m[1]-1 && !e.holdsRegisteredMarker(s):
			r, err = e.whole(s, f.Type, f.Rule, o)
		case declared[m[1]]: // a secret by its object's word: as under a secret's key
			r, err = e.redactField("password", s, p, o, "sensitive-json")
		case nextNonSpace(text, m[1]) == ':': // an object key
			if key = s; isParola(s) && otherWord(text, span{m[0] + 1, m[1] - 1}) {
				key = ""
			}
			r, err = e.Redact(s, p, o)
		case prevNonSpace(text, m[0]) == ':': // the value of key
			if (place.version(key, s) || place.locked(key, s)) && e.stays(s, o) {
				continue
			}
			if e.paranoid && place.required(key, s) && e.stays(s, o) {
				continue
			}
			if !e.paranoid && published(key, s) && e.stays(s, o) {
				continue // on a page, for everybody
			}
			k := key
			if v := paired[m[0]]; v.name != "" && v.says(s) {
				k = v.name
			} else if v := pairedInEnglish[m[0]]; v.name != "" && v.says(EnglishName(s)) {
				k = v.name
			}
			if p == ProfileSecretHeavy && !keyedSecret(k, s) && jsonB64(s) && !e.holdsRegisteredMarker(s) {
				// A secret's data, as kubectl get secret -o json prints
				// it. A secret-named key gives the value its own type.
				r, err = e.whole(s, marker.Token, "secret-heavy-json", o)
				break
			}
			if authorizationRE.MatchString(k) || cookieRE.MatchString(k) {
				// No secret's name, but one's place: read as it is in any
				// other text.
				before := `"` + k + `": "`
				if cookieRE.MatchString(k) {
					before = "Cookie: "
				}
				r, err = e.redactBetween(before, s, `"`, p, o)
				break
			}
			r, err = e.RedactField(k, s, p, o)
		case prevNonSpace(text, m[0]) == ',' && secretOption(prev) != "": // "--password", "hunter22"
			if _, ok := optionTakes(secretOption(prev), s, true); ok {
				r, err = e.RedactField(secretOption(prev), s, p, o)
				break
			}
			fallthrough
		default: // an array element or the whole document
			if place.listed(s) && e.stays(s, o) {
				continue
			}
			r, err = e.Redact(s, p, o)
		}
		prev = s
		if err == nil {
			r, err = e.redactLine(s, r, across[m[0]], p, o)
		}
		if err != nil {
			return Result{}, true, err
		}
		res.Findings = append(res.Findings, r.Findings...)
		res.Personal += r.Personal
		if r.Text == s {
			continue
		}
		enc, err := jsontree.Encode(r.Text)
		if err != nil {
			return Result{}, true, err
		}
		b.WriteString(text[last:m[0]])
		spans := jsonSpans(text[m[0]:m[1]], string(enc), r.Spans, b.Len())
		for _, s := range spans { // a cut names its text as it stands here, escapes and all
			if c := enc[s.Start-b.Len() : s.End-b.Len()]; IsCut(string(c)) {
				copy(c, e.cutOf(s.Real))
				if strings.Contains(s.Real, `\/`) { // its other escapes are no part of a piece
					e.learnLarge(s.Real, marker.Token, "escaped-json", o)
				}
			}
		}
		res.Spans = append(res.Spans, spans...)
		b.Write(enc)
		last = m[1]
	}
	numbers(len(text))
	b.WriteString(text[last:])
	res.Text = b.String()
	return res, true, nil
}

// byteOrderMark is what programs on Windows begin a text with.
const byteOrderMark = "\ufeff"

// JSONDocument reports whether text is redacted as a JSON document: the
// values found in it are what its strings say, without their escapes.
func JSONDocument(text string) bool {
	text = strings.TrimPrefix(text, byteOrderMark)
	t := strings.TrimLeft(text, " \t\r\n")
	return t != "" && strings.IndexByte(`{["`, t[0]) >= 0 && json.Valid([]byte(text))
}

// InJSON returns value as it has to stand at offset at of text, lines of a JSON document: with
// the escapes of the string it is in, and before that of each document that string holds in
// turn (a tool's arguments).
func InJSON(text string, at int, value string) string {
	escaped, err := jsontree.Encode(value)
	if err != nil || len(escaped) == len(value)+2 {
		return value
	}
	quote := func(i, end int) int { // the next one of a string's quotes from i on
		for ; i < end && text[i] != '"'; i++ {
			if text[i] == '\\' {
				i++
			}
		}
		return i
	}
	open, in := -1, false
	for i := quote(0, at); i < at; i = quote(i+1, at) {
		open, in = i, !in
	}
	if !in {
		return value
	}
	if end := quote(at, len(text)); end < len(text) {
		var s, before string
		if json.Unmarshal([]byte(text[open:end+1]), &s) == nil && JSONDocument(s) && json.Unmarshal([]byte(text[open:at]+`"`), &before) == nil {
			escaped, _ = jsontree.Encode(InJSON(s, len(before), value))
		}
	}
	return string(escaped[1 : len(escaped)-1])
}

// jsonSpans returns the spans of a redacted JSON string: lit is the string as it stood in the
// document, enc the one written at offset at of the result, and spans those of the text it
// holds. What Encode writes in another way than lit did (\u00e9, \/) is a span too.
func jsonSpans(lit, enc string, spans []Span, at int) []Span {
	in, out := make([]int, 0, 2*len(spans)), make([]int, 0, 2*len(spans))
	longer := 0 // the text before the redaction, up to here
	for _, s := range spans {
		in = append(in, s.Start+longer, s.Start+longer+len(s.Real))
		out = append(out, s.Start, s.End)
		longer += len(s.Real) - (s.End - s.Start)
	}
	in, out = append(rawOffsets(lit, in), len(lit)), append(rawOffsets(enc, out), len(enc))
	var all []Span
	i, o := 0, 0
	for k := range in {
		if lit[i:in[k]] != enc[o:out[k]] {
			all = append(all, Span{Start: at + o, End: at + out[k], Real: lit[i:in[k]]})
		}
		i, o = in[k], out[k]
	}
	return all
}

// rawOffsets returns where in lit, a JSON string, the offsets at into the
// text it holds are. They are in order.
func rawOffsets(lit string, at []int) []int {
	hex := func(i int) rune { // the \uXXXX at i, or -1
		if i+6 > len(lit) || lit[i:i+2] != `\u` {
			return -1
		}
		n, err := strconv.ParseUint(lit[i+2:i+6], 16, 16)
		if err != nil {
			return -1
		}
		return rune(n)
	}
	out := make([]int, 0, len(at))
	i, n := 1, 0 // in lit, behind its quote, and in its text
	for _, a := range at {
		for n < a && i < len(lit)-1 {
			switch r, size := utf8.DecodeRuneInString(lit[i:]); {
			case r != '\\':
				i, n = i+size, n+utf8.RuneLen(r)
			case hex(i) < 0:
				i, n = i+2, n+1
			case utf16.DecodeRune(hex(i), hex(i+6)) != utf8.RuneError:
				i, n = i+12, n+4
			case utf16.IsSurrogate(hex(i)):
				i, n = i+6, n+utf8.RuneLen(utf8.RuneError)
			default:
				i, n = i+6, n+utf8.RuneLen(hex(i))
			}
		}
		out = append(out, i)
	}
	return out
}

// keyedSecret reports whether value, stored under key, is a secret by
// its key alone (RedactField).
func keyedSecret(key, value string) bool {
	key, value = inKeysEnglish(key, value)
	t, ok := typeOf(key, value)
	return ok && keyedValueOK(key, value, true, t)
}

var camelWords = regexp.MustCompile(`^(?:[A-Z]?[a-z]+)+$|^[A-Z]+$`)

// jsonB64 reports whether v, a JSON string under the secret-heavy profile, is base64 data
// (secretHeavyB64) that decodes as its padding says, and no letters that read as words, or a
// name with a digit (googleDriveOAuth2Api).
func jsonB64(v string) bool {
	if !secretHeavyB64(v) || camelWords.MatchString(v) || textLike(v) {
		return false
	}
	enc := base64.RawStdEncoding
	if strings.Contains(v, "=") || len(v)%4 == 0 {
		enc = base64.StdEncoding
	}
	_, err := enc.DecodeString(v)
	return err == nil
}

func nextNonSpace(text string, i int) byte {
	for ; i < len(text); i++ {
		if c := text[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c
		}
	}
	return 0
}

func prevNonSpace(text string, i int) byte {
	for i--; i >= 0; i-- {
		if c := text[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c
		}
	}
	return 0
}

// RedactField redacts a structured value with the key it is stored under as context (D-59):
// under a secret-like key a plausible value is a secret as a whole, even without a shape.
func (e *Engine) RedactField(key, value string, p Profile, o store.Origin) (Result, error) {
	return e.redactField(key, value, p, o, "key-context")
}

// redactField is RedactField for a value that rule takes as a whole.
func (e *Engine) redactField(key, value string, p Profile, o store.Origin, rule string) (_ Result, err error) {
	defer caught(&err)
	key, judged := inKeysEnglish(key, value)
	t, ok := typeOf(key, value)
	if ok && e.holdsRegisteredMarker(value) {
		// The markers stay; what is left besides them is the value.
		_, exempt := e.maskRegistered(value)
		var rest strings.Builder
		for _, sp := range clipSpan(value, 0, len(value), exempt) {
			rest.WriteString(value[sp[0]:sp[1]])
		}
		if !keyedValueOK(key, rest.String(), true, t) {
			return e.Redact(value, p, o)
		}
		f := Finding{Start: 0, End: len(value), Type: t, Rule: rule, prio: 60}
		return e.settled(func(e *Engine) (Result, error) { return e.apply(value, e.scanWith(value, p, o, nil, f), o) })
	}
	if !ok || !keyedValueOK(key, judged, true, t) {
		if e.paranoid && !e.holdsRegisteredMarker(value) {
			if t, ok := waryField(key, value, p); ok {
				return e.whole(value, t, "wary-setting", o)
			}
			if fs := restField(key, value, p); valuesOf(p, o) && len(fs) > 0 {
				if fs[0].Start == 0 && fs[0].End == len(value) {
					o.Unmatched = o.Unmatched || fs[0].placed
					return e.whole(value, fs[0].Type, fs[0].Rule, o)
				}
				return e.apply(value, e.scanWith(value, p, o, nil, fs...), o)
			}
		}
		return e.Redact(value, p, o)
	}
	// A recognizable value keeps its own, more specific type.
	if fs := e.Scan(value, p); len(fs) == 1 && fs[0].Start == 0 && fs[0].End == len(value) {
		return e.Redact(value, p, o)
	}
	o.Unmatched = o.Unmatched || e.plain(rule, t, value, p, o)
	return e.whole(value, t, rule, o)
}

// RedactAs redacts value as one secret of type t, found by rule: for
// values whose position says what they are, such as a cookie's value.
func (e *Engine) RedactAs(value string, t marker.Type, rule string, o store.Origin) (Result, error) {
	if !t.Valid() {
		return Result{}, fmt.Errorf("detect: invalid type %q", t)
	}
	return e.whole(value, t, rule, o)
}

// whole redacts value as one secret of type t.
func (e *Engine) whole(value string, t marker.Type, rule string, o store.Origin) (Result, error) {
	if e.store.Exempted(value) {
		return Result{Text: value}, nil
	}
	if ns := e.noValues(value); len(ns) == 1 && ns[0] == [2]int{0, len(value)} {
		return Result{Text: value}, nil
	}
	if e.leaves(value, Finding{End: len(value), Rule: rule}, o, nil) {
		// What the store knows in it, or a rule that isn't left finds, stays hidden.
		return e.apply(value, e.scanWith(value, ProfileDefault, o, nil), o)
	}
	if e.dry || cut(value) {
		e.learnLarge(value, t, rule, o)
		text := e.cutOf(value)
		return Result{Text: text, Findings: []Finding{{End: len(value), Type: t, Rule: rule, Value: value}},
			Spans: []Span{{End: len(text), Real: value}}}, nil
	}
	oo := o
	oo.Rule = rule
	mk, err := e.store.Register(value, t, oo)
	if err != nil {
		return Result{}, err
	}
	f := Finding{Start: 0, End: len(value), Type: markerType(mk), Rule: rule, Value: value}
	text := e.shown(mk, value, o)
	return Result{Text: text, Findings: []Finding{f}, Spans: []Span{{End: len(text), Real: value}}}, nil
}

// shown returns what the sandbox gets in place of value, whose marker is mk: its stand-in when
// it has one (what programs parse: an address, a JWT, a key), else the marker.
func (e *Engine) shown(mk, value string, o store.Origin) string {
	m := marker.Pattern.FindStringSubmatch(mk)
	if m == nil {
		return mk
	}
	a, ok := standin.For(e.store, m[2], marker.Type(m[1]), value, func(payload string) (string, bool) {
		res, err := e.Redact(payload, ProfileDefault, o)
		return res.Text, err == nil
	})
	if ok {
		return a
	}
	if a, ok = e.KeyStandin(m[2]); ok {
		return a
	}
	return mk
}

func (e *Engine) holdsRegisteredMarker(s string) bool {
	return e.plainRegisteredMarker(s) || len(e.registeredB64(s)) > 0
}

func (e *Engine) plainRegisteredMarker(s string) bool {
	if strings.Contains(s, cutText) {
		return true
	}
	for _, m := range standin.FindAll(e.store, s) {
		if e.store.Registered(m.ID) {
			return true
		}
	}
	return false
}

// RedactAfter redacts text of a stream, with prefix, which was sent on already, as context: a
// key name in it still marks a value that arrives in text.
func (e *Engine) RedactAfter(prefix, text string, p Profile, o store.Origin) (Result, error) {
	return e.redactBetween(prefix, text, "", p, o)
}

// redactBetween is RedactAfter with the text that follows as context too: a short known value
// is none when the next byte continues its token.
func (e *Engine) redactBetween(prefix, text, after string, p Profile, o store.Origin) (_ Result, err error) {
	defer caught(&err)
	full, off := prefix+text+after, len(prefix)
	return e.settled(func(e *Engine) (Result, error) {
		var kept []Finding
		for _, f := range e.scanWith(full, p, o, nil) {
			if f.End <= off || f.Start >= off+len(text) {
				continue // entirely in text that was already sent, or is yet to come
			}
			f.Start = max(f.Start, off) - off
			f.End = min(f.End, off+len(text)) - off
			f.Value = text[f.Start:f.End]
			kept = append(kept, f)
		}
		return e.apply(text, kept, o)
	})
}

// A value too large for the store, or one that can't be judged within the bounds of a scan, is
// cut: replaced by a text that begins with cutText (cutOf), which no marker resolves. Every
// value in the store is matched in every later scan; a large one is known by sums of its pieces
// instead (large.go).
const (
	maxStoredLen = 8 << 10
	cutText      = "__redacted_cut__"
	// CutText goes on egress where a marker goes, and is refused where
	// one is: it is a marker with no value to put back.
	CutText = cutText
	// cutIDLen is short of what looks random (randomValue): a piece of a
	// cut is no value.
	cutIDLen = 12
)

// CutPattern matches a cut: cutText and the ID of what was cut. The ID tells the cuts of a file
// apart, so no text is ever put where another stood.
var CutPattern = regexp.MustCompile(cutText + `[0-9a-f]{` + strconv.Itoa(cutIDLen) + `}__`)

// IsCut reports whether s is a cut and nothing else.
func IsCut(s string) bool { return CutPattern.FindString(s) == s && s != "" }

// cutRE matches cut text too that names nothing: one typed, or shortened.
var cutRE = regexp.MustCompile(cutText + `(?:[0-9a-f]{` + strconv.Itoa(cutIDLen) + `}__)?`)

// cuts returns where cut text is in text. With a value in the place of its ID
// it is none: the sandbox put that there.
func (e *Engine) cuts(text string) [][2]int {
	var out [][2]int
	for _, m := range cutRE.FindAllStringIndex(text, -1) {
		if _, value := e.store.Find(strings.Trim(text[m[0]+len(cutText):m[1]], "_")); !value {
			out = append(out, [2]int{m[0], m[1]})
		}
	}
	return out
}

// cutOf returns what stands in place of value, which is cut.
func (e *Engine) cutOf(value string) string { return cutText + e.store.ID(value)[:cutIDLen] + "__" }

// cut reports whether value is cut rather than stored: too large, or holding cut text or the
// marker prefix, whole or in part, which no marker may stand for.
func cut(value string) bool {
	const prefix = "__redacted_"
	return len(value) > maxStoredLen || strings.Contains(value, "redacted_cut") || strings.Contains(value, prefix) ||
		value != "" && (strings.Contains(cutText, value) || strings.Contains(prefix, value))
}

// apply replaces findings (sorted, non-overlapping spans of text) with
// their markers, or cuts them.
func (e *Engine) apply(text string, fs []Finding, o store.Origin) (Result, error) {
	kept := fs[:0:0]
	for _, f := range fs {
		// What the workspace's code has as a name, the sandbox reads there. In git's output,
		// and in any other text that is no file, it stays as well: a file the sandbox writes
		// from it has to be the same. Not in paranoid mode, if a rule finds it there.
		name := f.Guess && !e.paranoid && o.Source != store.SourceFile && e.store.Named(f.Value)
		if !name && !e.store.Exempted(f.Value) {
			kept = append(kept, f)
		}
	}
	fs = kept
	if len(fs) == 0 {
		return Result{Text: text}, nil
	}
	by, mks, texts := make([]string, len(fs)), make([]string, len(fs)), make([]string, len(fs))
	personal := 0
	for i := range fs {
		f := &fs[i]
		if e.dry || f.cut || cut(f.Value) {
			e.learnLarge(f.Value, f.Type, f.Rule, o)
			mks[i] = e.cutOf(f.Value)
			by[i] = mks[i]
			continue
		}
		oo := o
		oo.Rule = f.Rule
		oo.Unmatched = oo.Unmatched || f.InPlace()
		oo.Guess = f.Guess
		oo.Kept = f.of != nil && f.of.Kept
		mk, err := e.store.Register(f.Value, f.Type, oo)
		if err != nil {
			return Result{}, err
		}
		if markerType(mk).Personal() {
			personal++
		}
		by[i], mks[i] = e.shown(mk, f.Value, o), mk
		if f.whole != "" && !cut(f.whole) {
			oo.Unmatched, oo.Kept = o.Unmatched || f.wholePlain, false
			if strings.HasPrefix(oo.Rule, "known-value") { // of the text: this one is a value by itself
				oo.Rule = urlRule
			}
			read, err := e.store.Register(f.whole, f.Type, oo)
			if err != nil {
				return Result{}, err
			}
			if v, _ := unescaped(f.Value, f.inURL); v == f.whole { // not of a part of it, in a stream
				e.store.ReadAs(markerID(mk), markerID(read))
				if s := e.shown(read, f.whole, o); inEscapes(s) == s { // a stand-in can have signs, and end the URL's user
					texts[i], by[i], mks[i] = mk, s, read
				}
			}
		}
		e.noteInURL(text, f, mk, o)
	}
	out, spans := replaced(text, fs, by)
	for e.lost(out, spans, by, mks) || o.InFile && notRead(out, spans, fs, by, mks, texts) {
		out, spans = replaced(text, fs, by)
	}
	return Result{Text: out, Findings: fs, Personal: personal, Spans: spans}, nil
}

// noteInURL tells the store of f, whose marker is mk, if it is a form in which a URL can have a
// password: one of a file's that has no escapes where others would, or one of the store's with
// the escapes of a URL anywhere.
func (e *Engine) noteInURL(text string, f *Finding, mk string, o store.Origin) {
	if f.inURL == 0 && o.InFile && secretType(f.Type) && inEscapes(f.Value) != f.Value && InURL(text, f.Start, f.End) == 1 {
		if v, err := url.PathUnescape(f.Value); err != nil || v == f.Value {
			e.store.ReadAs(markerID(mk), markerID(mk))
		}
	}
	if f.of != nil && f.of.Reads == "" && f.of.Value != f.Value {
		if v, _ := unescaped(f.Value, 1); v == f.of.Value {
			e.store.ReadAs(markerID(mk), f.of.ID)
		}
	}
}

// notRead gives the marker of its text, of texts, to a password that has the marker of what a
// program reads, where InURL doesn't find the URL in the text for the sandbox any more: who
// puts the value back there would leave the escapes out. It reports whether there is one.
func notRead(text string, spans []Span, fs []Finding, by, mks, texts []string) (any bool) {
	for i, s := range spans {
		if texts[i] != "" && mks[i] != texts[i] && InURL(text, s.Start, s.End) != fs[i].inURL {
			by[i], mks[i], any = texts[i], texts[i], true
		}
	}
	return any
}

// replaced returns text with by[i] in the place of fs[i], and where they are.
func replaced(text string, fs []Finding, by []string) (string, []Span) {
	var b strings.Builder
	b.Grow(len(text))
	spans := make([]Span, 0, len(fs))
	last := 0
	for i := range fs {
		f := &fs[i]
		b.WriteString(text[last:f.Start])
		spans = append(spans, Span{Start: b.Len(), End: b.Len() + len(by[i]), Real: text[f.Start:f.End]})
		b.WriteString(by[i])
		last = f.End
	}
	b.WriteString(text[last:])
	return b.String(), spans
}

// lost gives the marker, which is found anywhere, to the value of a stand-in in text that is
// not found again where it is (standin.FindAll) and couldn't be taken back: an address's is
// none with a digit beside it (1198.19.0.5), nor behind what may be a group of an IPv6 address.
// It reports whether there is one.
func (e *Engine) lost(text string, spans []Span, by, mks []string) bool {
	if slices.Equal(by, mks) {
		return false
	}
	found, lost := standin.FindAll(e.store, text), false
	for i, sp := range spans {
		for len(found) > 0 && found[0].Start < sp.Start {
			found = found[1:]
		}
		if by[i] != mks[i] && (len(found) == 0 || found[0].Start != sp.Start || found[0].End != sp.End) {
			by[i], lost = mks[i], true
		}
	}
	return lost
}

// noValues returns the parts of text that are none by themselves: what was cut (redacted
// again it would be stored), and what the engine spares.
func (e *Engine) noValues(text string) [][2]int {
	spans := e.cuts(text)
	if e.spare != nil {
		spans = append(spans, e.spare(text)...)
	}
	return spans
}

// maskRegistered replaces registered markers, their stand-ins, base64 runs that hold a marker,
// and what is no value (noValues), with NUL bytes so no detector sees them, and returns their
// spans. Marker-shaped strings that aren't registered are scanned like any other text (D-80).
func (e *Engine) maskRegistered(text string) (string, [][2]int) {
	var spans [][2]int
	for _, m := range standin.FindAll(e.store, text) {
		if e.store.Registered(m.ID) {
			spans = append(spans, [2]int{m.Start, m.End})
		}
	}
	spans = append(spans, standin.CutKeys(e.store, text)...) // what is left of one is no secret either
	spans = append(spans, e.registeredB64(text)...)
	spans = append(spans, e.noValues(text)...)
	var b []byte
	for _, sp := range spans {
		if b == nil {
			b = []byte(text)
		}
		for i := sp[0]; i < sp[1]; i++ {
			b[i] = 0
		}
	}
	if b == nil {
		return text, nil
	}
	return string(b), spans
}

func (e *Engine) scan(text string, p Profile, depth int, src *source) []Finding {
	if e.later != nil {
		return e.scanLater(text, p, depth)
	}
	return inTheirLines(text, append(e.scanText(text, p, depth, src), e.scanInEnglish(text, p, depth, src)...))
}

// ruledKey is a text and how it is read. A redaction reads one source, and with it that
// file and its names in English.
type ruledKey struct {
	text     string
	profile  Profile
	inSource bool
}

// ruled is what the rules find in a text, whatever the store knows.
type ruled struct{ found, wary []Finding }

func (e *Engine) byRules(text string, p Profile, src *source) ruled {
	key := ruledKey{text, p, src != nil}
	if r, ok := e.ruled[key]; ok {
		return r
	}
	out := keyBlocks(text)
	urls := urlPasswords(text)
	out = append(append(out, urls...), otherForms(text, urls)...)
	out = append(out, dsnPasswords(text)...)
	out = append(out, jwkMembers(text)...)
	out = append(out, derBlocks(text)...)
	out = append(out, pairedIn(text, src)...)
	out = append(out, namedPairs(text, src)...)
	out = append(out, optionSecrets(text)...)
	out = append(out, seedPhrases(text)...)
	out = append(out, discordTokens(text)...)
	lower := strings.ToLower(text)
	for i := range e.rules {
		out = e.rules[i].apply(text, lower, p, src, out)
	}
	if more := e.behindBreaks(text, p); more != nil {
		out = append(withoutLetters(text, out, more), more...)
	}
	if containsAny(lower, secretStems) {
		out = append(append(out, namedLines(text, src)...), signedValues(text, false)...)
	}
	r := ruled{found: out}
	if e.paranoid {
		r.wary = waryRules(text, p)
	}
	if e.ruled != nil {
		e.ruled[key] = r
	}
	return r
}

func (e *Engine) scanText(text string, p Profile, depth int, src *source) []Finding {
	var out []Finding
	known := e.knownValues()
	large := known.largeFindings(text)
	out = append(out, known.find(text)...)
	rs := e.byRules(text, p, src)
	out = append(out, rs.found...)
	var wary []Finding
	if e.paranoid {
		wary = e.wary(text, src, rs.wary, out)
	}
	if src != nil {
		out = slices.DeleteFunc(src.fit(text, append(out, namedLiterals(text, src)...)), func(f Finding) bool {
			return f.Rule == "assignment" && noPassword[strings.ToLower(text[f.Start:f.End])]
		})
	}
	for i := range out {
		out[i].Guess = out[i].Guess || p != ProfileSecretHeavy && guessed(out[i].Rule)
	}
	if p == ProfileSecretHeavy {
		out = append(out, secretHeavy(text)...)
	}
	out = inTheirLines(text, out)
	if depth < maxDecodeDepth {
		fs, blocks := e.decoded(text, p, depth, out)
		out = append(out, fs...)
		// What is found in a line of a folded block makes the whole block one value: never
		// markers per line with lines in clear between. Not in a list, where each line stands
		// for itself.
		one := slices.DeleteFunc(slices.Clone(blocks), func(bl foldBlock) bool { return bl.rows })
		for i := range out {
			for _, bl := range one {
				if out[i].Start < bl.e && bl.s < out[i].End {
					out[i].Start, out[i].End = min(out[i].Start, bl.s), max(out[i].End, bl.e)
				}
			}
		}
		large = inBlocks(text, large, blocks)
	}
	out = sshTargets(text, out)
	if p == ProfileAuthorship {
		kept := out[:0]
		for _, f := range out {
			if f.Type != marker.Email {
				kept = append(kept, f)
			}
		}
		out = kept
	}
	out = slices.DeleteFunc(out, func(f Finding) bool {
		return noSecret(text, f) || f.of == nil && (!e.paranoid && defaultBasic(text, f) || setIn(text, text[f.Start:f.End]))
	})
	around, own := surroundingsOf(text), []Finding(nil)
	for i := range out {
		if around.judge(&out[i]); !out[i].spared {
			own = append(own, out[i])
		}
	}
	out = typed(append(append(out, beside(text, large, own)...), wary...))
	if e.also != nil {
		out = append(out, e.also(text)...)
	}
	return out
}

// typed gives what a rule found without saying what it is the type of a key: the store takes
// nothing without a type, and a text with one such finding could not be shown at all.
func typed(fs []Finding) []Finding {
	for i := range fs {
		if !fs[i].Type.Valid() {
			fs[i].Type = marker.APIKey
		}
	}
	return fs
}

// noSecret reports whether what f found is no secret by its nature (store.NonSecret), or a half
// of such an address. The IPv4 address at the end of one is a secret by itself, and none by
// what stands around it (exemptions). A package with its version (packageAtRE) only looks like
// an e-mail address.
func noSecret(text string, f Finding) bool {
	v := text[f.Start:f.End]
	return store.NonSecret(wholeAddress(text, f)) && (store.NonSecret(v) || strings.Contains(v, ":")) ||
		f.Type == marker.Email && packageAtRE.MatchString(v)
}

// wholeAddress returns what f found, or the address it is a half of: an IPv6 address that ends
// in an IPv4 one (::ffff:127.0.0.1) is found in two halves.
func wholeAddress(text string, f Finding) string {
	const longest = 45 // ::ffff:127.0.0.1, all of it written out
	s, e := f.Start, f.End
	if f.Type == marker.IP {
		for s > 0 && f.Start-s <= longest && (text[s-1] == ':' || isAlnum(text[s-1])) {
			s--
		}
		for e < len(text) && e-f.End <= longest && (text[e] == '.' || isDigit(text[e])) {
			e++
		}
		if a, err := netip.ParseAddr(text[s:e]); err != nil || !a.Is6() {
			s, e = f.Start, f.End
		}
	}
	return text[s:e]
}

// sshTargetRE ends at the target of an ssh command: the word ssh, then
// options, each maybe with a value, and nothing else on the line.
var sshTargetRE = regexp.MustCompile("[\\s;&|(`]ssh(?:[ \t]+-[^\\s@]*(?:[ \t]+[^\\s\\-@][^\\s@]*)?)*[ \t]+$")

// sshTargets drops an email finding that is the target of an ssh command (ssh ops@bastion.corp)
// when its host is a finding of its own: the host is hidden as one, which the sandbox can
// connect to, and the user stays.
func sshTargets(text string, fs []Finding) []Finding {
	var hosts map[[2]int]bool
	kept := fs[:0:0]
	for _, f := range fs {
		if f.Rule == "email" && sshTarget(text, f.Start) {
			if hosts == nil {
				hosts = map[[2]int]bool{}
				for _, h := range fs {
					if h.Type == marker.Hostname {
						hosts[[2]int{h.Start, h.End}] = true
					}
				}
			}
			if hosts[[2]int{f.Start + strings.LastIndexByte(text[f.Start:f.End], '@') + 1, f.End}] {
				continue
			}
		}
		kept = append(kept, f)
	}
	return kept
}

// sshTarget reports whether the word at s is the target of an ssh command
// on its line; the command is looked for in the 256 bytes before it.
func sshTarget(text string, s int) bool {
	from := max(s-256, 0)
	before := text[from:s]
	if i := strings.LastIndexByte(before, '\n'); i >= 0 {
		before = before[i:]
	} else if from == 0 {
		before = "\n" + before
	}
	return sshTargetRE.MatchString(before)
}

// clipExempt cuts the exempt spans (registered markers) out of findings: what is left of one
// outside them, without the separators at its ends, is still redacted, with its type. A part is
// registered like any value and then matched everywhere, so of a secret's part only the words
// that look like a secret alone are taken: random ones, and of a password's part strong ones
// (strongPassword). "production" or a command next to a marker would be found in ordinary
// traffic.
func clipExempt(text string, fs []Finding, spans [][2]int) []Finding {
	if len(spans) == 0 {
		return fs
	}
	var out []Finding
	for _, f := range fs {
		parts := clipSpan(text, f.Start, f.End, spans)
		cut := len(parts) != 1 || parts[0] != [2]int{f.Start, f.End}
		for _, sp := range parts {
			if !cut || !secretType(f.Type) {
				g := f
				g.Start, g.End = sp[0], sp[1]
				out = append(out, g)
				continue
			}
			for i := sp[0]; i < sp[1]; {
				for i < sp[1] && isSpace(text[i]) {
					i++
				}
				j := i
				for j < sp[1] && !isSpace(text[j]) {
					j++
				}
				if w := text[i:j]; j > i && (randomValue(w) || f.Type == marker.Password && strongPassword(w)) {
					g := f
					g.Start, g.End = i, j
					out = append(out, g)
				}
				i = j
			}
		}
	}
	return out
}

// strongPassword reports whether w reads as a chosen password on its own: eight characters or
// more with lower and upper case letters and digits, and no "/" (a path or URL).
func strongPassword(w string) bool {
	return len(w) >= 8 && !strings.Contains(w, "/") && strings.ContainsAny(w, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(w, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(w, "0123456789")
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// clipSpan returns the parts of text[start:end] outside spans. When spans cut it, each part is
// trimmed of whitespace and separators, and an empty one is dropped.
func clipSpan(text string, start, end int, spans [][2]int) [][2]int {
	parts := [][2]int{{start, end}}
	cut := false
	for _, s := range spans {
		var next [][2]int
		for _, p := range parts {
			if s[1] <= p[0] || p[1] <= s[0] {
				next = append(next, p)
				continue
			}
			cut = true
			if p[0] < s[0] {
				next = append(next, [2]int{p[0], s[0]})
			}
			if s[1] < p[1] {
				next = append(next, [2]int{s[1], p[1]})
			}
		}
		parts = next
	}
	if !cut {
		return parts
	}
	const sep = " \t\r\n:;,=&|\"'"
	kept := parts[:0]
	for _, p := range parts {
		for p[0] < p[1] && strings.IndexByte(sep, text[p[0]]) >= 0 {
			p[0]++
		}
		for p[1] > p[0] && strings.IndexByte(sep, text[p[1]-1]) >= 0 {
			p[1]--
		}
		if p[0] < p[1] {
			kept = append(kept, p)
		}
	}
	return kept
}

// merge joins overlapping findings into one span, so a partial overlap can never leave part of
// a value unredacted. It has the type of its highest-priority part, and no white space at its
// ends: YAML needs the one behind a colon.
func merge(text string, fs []Finding) []Finding {
	if len(fs) == 0 {
		return nil
	}
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Start != fs[j].Start {
			return fs[i].Start < fs[j].Start
		}
		return fs[i].End > fs[j].End
	})
	out := []Finding{fs[0]}
	for _, f := range fs[1:] {
		last := &out[len(out)-1]
		if f.Start < last.End {
			if f.Type == marker.Hostname && last.Type == marker.Email && f.End <= last.End {
				continue // a known host in an address, which stays one: jo@db1.internal
			}
			if f.End > last.End {
				last.End = f.End
			}
			if f.prio > last.prio || f.prio == last.prio && f.line != nil && last.line == nil { // of a longer value, it says less by itself
				last.Type, last.Rule, last.prio, last.weak = f.Type, f.Rule, f.prio, f.weak
			}
			last.cut, last.Guess, last.placed = last.cut || f.cut, last.Guess && f.Guess, last.placed && f.placed
			if last.line == nil {
				last.line = f.line
			}
			continue
		}
		out = append(out, f)
	}
	for i := range out {
		out[i].Start, out[i].End = trimSpace(text, out[i].Start, out[i].End)
		out[i].Value = text[out[i].Start:out[i].End]
	}
	return out
}

// markerID returns the ID of the marker mk.
func markerID(mk string) string {
	if m := marker.Pattern.FindStringSubmatch(mk); m != nil {
		return m[2]
	}
	return ""
}

func markerType(mk string) marker.Type {
	m := marker.Pattern.FindStringSubmatch(mk)
	if m == nil {
		return ""
	}
	return marker.Type(m[1])
}
