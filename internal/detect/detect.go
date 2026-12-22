// Package detect finds sensitive values in text and replaces them with
// markers (design §10).
package detect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"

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
	cut        bool // replaced by cutText, not stored
	plain      bool // a plain word: registered Unmatched (plainWord)
	weak       bool // a plain word of a secret file under a name that is no secret's: plain unless paranoid
}

// Config holds detection settings.
type Config struct {
	// DeclaredDomains are the user's domains: every name under them is a
	// secret (§2.1).
	DeclaredDomains []string
	// Paranoid is the policy's paranoid mode: a plain word found as a
	// password is a known value like any other (plainWord).
	Paranoid bool
}

// Engine runs every detector. It is safe for concurrent use.
type Engine struct {
	store    *store.Store
	rules    []rule
	paranoid bool

	mu    sync.Mutex
	known *knownSet
}

// New returns an engine that matches known values from st.
func New(st *store.Store, cfg Config) *Engine {
	rules := builtinRules()
	rules = append(rules, formatRules()...)
	rules = append(rules, gitleaksRules()...)
	rules = append(rules, hostnameRules(cfg.DeclaredDomains)...)
	return &Engine{store: st, rules: rules, paranoid: cfg.Paranoid}
}

// Scan returns the sensitive spans of text, merged so they don't overlap,
// in order. Registered markers are never findings (D-80).
func (e *Engine) Scan(text string, p Profile) []Finding {
	return e.scanWith(text, p)
}

// scanWith is Scan with extra findings besides the detectors' own.
func (e *Engine) scanWith(text string, p Profile, extra ...Finding) []Finding {
	if text == "" {
		return nil
	}
	masked, exempt := e.maskRegistered(text)
	fs := append(e.scan(masked, p, 0), extra...)
	fs = merge(text, clipExempt(text, fs, exempt))
	for i := range fs {
		fs[i].plain = fs[i].weak && !e.paranoid || e.plain(fs[i].Rule, fs[i].Type, fs[i].Value, p)
	}
	return fs
}

// plain reports whether value, found by rule as a secret of type t in
// text of profile p, is registered Unmatched: hidden where it was found
// and matched nowhere else. That is a plain word (plainWord), and a name
// (named), outside a secret file, unless the mode is paranoid.
func (e *Engine) plain(rule string, t marker.Type, value string, p Profile) bool {
	return !e.paranoid && p != ProfileSecretHeavy && (plainWord(rule, t, value) || named(rule, t, value))
}

// named reports whether value, found by rule as a secret of type t, is a
// key, token or secret by its key's name alone that reads as text
// (textLike). Such a value is random, and after a key's name in code
// stands any name: token: 'TransientService', "auth": "admin.auth.components",
// scope: meta.diff.header.to-file. Entropy lets them through: a name has
// as many different characters as a key. As a known value the name would
// be a marker wherever the code has it. A secret that a person chose
// reads as text too (keyboard cat, Summer2024!), so the value is hidden
// where it was found all the same. What that costs: such a secret, in a
// file that is no secret file, is in clear outside that place. A password
// is judged by plainWord alone.
func named(rule string, t marker.Type, value string) bool {
	return t != marker.Password && keyRules[rule] && textLike(value)
}

// Result is the outcome of redacting one text.
type Result struct {
	Text     string
	Findings []Finding // their Value fields must never be logged
	Personal int       // number of personal-data values (data dumps, D-72)
}

// Redact replaces every finding in text with its marker and registers the
// values in the store. When that teaches the store new values, the text is
// redacted again, so every occurrence of a new value is caught (taint
// sweep, D-79).
func (e *Engine) Redact(text string, p Profile, o store.Origin) (Result, error) {
	for i := 0; ; i++ {
		v := e.store.Version()
		res, err := e.redactOnce(text, p, o)
		if err != nil || e.store.Version() == v || i == 2 {
			return res, err
		}
	}
}

func (e *Engine) redactOnce(text string, p Profile, o store.Origin) (Result, error) {
	if res, ok, err := e.redactJSONText(text, p, o); ok {
		return res, err
	}
	return e.apply(text, e.Scan(text, p), o)
}

var jsonStringRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// redactJSONText redacts a JSON document string by string, including JSON
// nested inside strings (tool arguments). A value can't spill into a
// neighbouring string, Unicode escapes can't hide one, and bytes outside
// changed strings are kept (ported from the legacy json-text.mjs). A value
// is redacted with its key as context, so {"password": "…"} is still found.
func (e *Engine) redactJSONText(text string, p Profile, o store.Origin) (Result, bool, error) {
	t := strings.TrimLeft(text, " \t\r\n")
	if t == "" || strings.IndexByte(`{["`, t[0]) < 0 || !json.Valid([]byte(text)) {
		return Result{}, false, nil
	}
	var b strings.Builder
	var res Result
	last := 0
	key := ""
	// A name/value pair ({"name": "DB_PASSWORD", "value": "…"}, a
	// Kubernetes container's environment): the name member's value is the
	// key context of the value member right after it.
	pairName, valueName := "", ""
	// Members whose type follows from their object, not from the string alone.
	byObject := map[int]Finding{}
	for _, f := range jwkMembers(text) {
		byObject[f.Start] = f
	}
	declared := declaredSecrets(text)
	for _, m := range jsonStringRE.FindAllStringIndex(text, -1) {
		var s string
		if json.Unmarshal([]byte(text[m[0]:m[1]]), &s) != nil {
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
			key = s
			valueName = ""
			if s == "value" {
				valueName = pairName
			}
			pairName = ""
			r, err = e.Redact(s, p, o)
		case prevNonSpace(text, m[0]) == ':': // the value of key
			k := key
			if key == "value" && valueName != "" {
				k = valueName
			}
			if key == "name" {
				pairName = s
			}
			if p == ProfileSecretHeavy && !keyedSecret(k, s) && jsonB64(s) && !e.holdsRegisteredMarker(s) {
				// A secret's data, as kubectl get secret -o json prints
				// it. A secret-named key gives the value its own type.
				r, err = e.whole(s, marker.Token, "secret-heavy-json", o)
				break
			}
			r, err = e.RedactField(k, s, p, o)
		default: // an array element or the whole document
			r, err = e.Redact(s, p, o)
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
		b.Write(enc)
		last = m[1]
	}
	b.WriteString(text[last:])
	res.Text = b.String()
	return res, true, nil
}

// keyedSecret reports whether value, stored under key, is a secret by
// its key alone (RedactField).
func keyedSecret(key, value string) bool {
	t, ok := keyType(key)
	return ok && keyedValueOK(key, value, true, t)
}

var camelWords = regexp.MustCompile(`^(?:[A-Z]?[a-z]+)+$|^[A-Z]+$`)

// jsonB64 reports whether v, a JSON string under the secret-heavy profile,
// is base64 data (secretHeavyB64) that is plausibly base64 at all: it
// decodes as its padding says, and it isn't letters that read as words
// (DeploymentConfig).
func jsonB64(v string) bool {
	if !secretHeavyB64(v) || camelWords.MatchString(v) {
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

// RedactField redacts a structured value, using the key it is stored under
// as context (D-59): under a secret-like key (password, api_key, …) a
// plausible value is a secret as a whole, even without a recognizable shape.
func (e *Engine) RedactField(key, value string, p Profile, o store.Origin) (Result, error) {
	return e.redactField(key, value, p, o, "key-context")
}

// redactField is RedactField for a value that rule takes as a whole.
func (e *Engine) redactField(key, value string, p Profile, o store.Origin, rule string) (Result, error) {
	t, ok := keyType(key)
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
		for i := 0; ; i++ {
			v := e.store.Version()
			res, err := e.apply(value, e.scanWith(value, p, f), o)
			if err != nil || e.store.Version() == v || i == 2 {
				return res, err
			}
		}
	}
	if !ok || !keyedValueOK(key, value, true, t) {
		return e.Redact(value, p, o)
	}
	// A recognizable value keeps its own, more specific type.
	if fs := e.Scan(value, p); len(fs) == 1 && fs[0].Start == 0 && fs[0].End == len(value) {
		return e.Redact(value, p, o)
	}
	o.Unmatched = o.Unmatched || e.plain(rule, t, value, p)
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
	if value == cutText {
		return Result{Text: value}, nil
	}
	if cut(value) {
		return Result{Text: cutText, Findings: []Finding{{End: len(value), Type: t, Rule: rule, Value: value}}}, nil
	}
	oo := o
	oo.Rule = rule
	mk, err := e.store.Register(value, t, oo)
	if err != nil {
		return Result{}, err
	}
	f := Finding{Start: 0, End: len(value), Type: markerType(mk), Rule: rule, Value: value}
	return Result{Text: e.shown(mk, value, o), Findings: []Finding{f}}, nil
}

// shown returns what the sandbox gets in place of value, whose marker is
// mk: its stand-in when its type has one (an address, a host name, a JWT:
// what programs parse), else the marker.
func (e *Engine) shown(mk, value string, o store.Origin) string {
	m := marker.Pattern.FindStringSubmatch(mk)
	if m == nil {
		return mk
	}
	a, ok := standin.For(e.store, m[2], marker.Type(m[1]), value, func(payload string) (string, bool) {
		res, err := e.Redact(payload, ProfileDefault, o)
		return res.Text, err == nil
	})
	if !ok {
		return mk
	}
	return a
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

// RedactAfter redacts text, using prefix only as context for detection. It
// is for streams: prefix is text already sent on, so a key name in it still
// marks a value that arrives in text.
func (e *Engine) RedactAfter(prefix, text string, p Profile, o store.Origin) (Result, error) {
	return e.redactBetween(prefix, text, "", p, o)
}

// redactBetween is RedactAfter with the text that follows as context too:
// what a stream holds back. A value at the end of text is judged with what
// comes after it, as it would be in the whole text: a short known value
// is none when the next byte continues its token.
func (e *Engine) redactBetween(prefix, text, after string, p Profile, o store.Origin) (Result, error) {
	full, off := prefix+text+after, len(prefix)
	for i := 0; ; i++ {
		v := e.store.Version()
		var kept []Finding
		for _, f := range e.Scan(full, p) {
			if f.End <= off || f.Start >= off+len(text) {
				continue // entirely in text that was already sent, or is yet to come
			}
			f.Start = max(f.Start, off) - off
			f.End = min(f.End, off+len(text)) - off
			f.Value = text[f.Start:f.End]
			kept = append(kept, f)
		}
		res, err := e.apply(text, kept, o)
		if err != nil || e.store.Version() == v || i == 2 {
			return res, err
		}
	}
}

// A value too large for the store, or one that can't be judged within the
// bounds of a scan, is cut: replaced by cutText, which no marker resolves.
// Every value the store holds is matched in every later scan, so a large
// one makes each slow.
const (
	maxStoredLen = 8 << 10
	cutText      = "__redacted_cut__"
	// CutText goes on egress where a marker goes, and is refused where
	// one is: it is a marker with no value to put back.
	CutText = cutText
)

// cut reports whether value is cut rather than stored: too large, or
// holding cut text or the marker prefix, whole or in part, which no marker
// may stand for.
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
		if !e.store.Exempted(f.Value) {
			kept = append(kept, f)
		}
	}
	fs = kept
	if len(fs) == 0 {
		return Result{Text: text}, nil
	}
	var b strings.Builder
	b.Grow(len(text))
	last, personal := 0, 0
	for i := range fs {
		f := &fs[i]
		if f.cut || cut(f.Value) {
			b.WriteString(text[last:f.Start])
			b.WriteString(cutText)
			last = f.End
			continue
		}
		oo := o
		oo.Rule = f.Rule
		oo.Unmatched = oo.Unmatched || f.plain
		mk, err := e.store.Register(f.Value, f.Type, oo)
		if err != nil {
			return Result{}, err
		}
		if markerType(mk).Personal() {
			personal++
		}
		b.WriteString(text[last:f.Start])
		b.WriteString(e.shown(mk, f.Value, o))
		last = f.End
	}
	b.WriteString(text[last:])
	return Result{Text: b.String(), Findings: fs, Personal: personal}, nil
}

// maskRegistered replaces registered markers, their stand-ins, base64
// runs that hold a marker, and cut text, with NUL bytes so no detector sees them, and
// returns their spans.
// Marker-shaped strings that aren't registered are scanned like any other
// text (D-80).
func (e *Engine) maskRegistered(text string) (string, [][2]int) {
	var spans [][2]int
	for _, m := range standin.FindAll(e.store, text) {
		if e.store.Registered(m.ID) {
			spans = append(spans, [2]int{m.Start, m.End})
		}
	}
	spans = append(spans, e.registeredB64(text)...)
	// What was cut is no value either: redacted again it would be stored.
	for i := 0; ; {
		j := strings.Index(text[i:], cutText)
		if j < 0 {
			break
		}
		spans = append(spans, [2]int{i + j, i + j + len(cutText)})
		i += j + len(cutText)
	}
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

func (e *Engine) scan(text string, p Profile, depth int) []Finding {
	var out []Finding
	out = append(out, e.knownValues().find(text)...)
	out = append(out, keyBlocks(text)...)
	out = append(out, urlPasswords(text)...)
	out = append(out, dsnPasswords(text)...)
	out = append(out, jwkMembers(text)...)
	out = append(out, envPairs(text)...)
	lower := strings.ToLower(text)
	for i := range e.rules {
		out = e.rules[i].apply(text, lower, p, out)
	}
	if p == ProfileSecretHeavy {
		out = append(out, secretHeavy(text)...)
	}
	if depth < maxDecodeDepth {
		fs, blocks := e.decoded(text, p, depth)
		out = append(out, fs...)
		// What is found in a line of a folded block makes the whole block
		// one value: never markers per line with lines in clear between.
		for i := range out {
			for _, bl := range blocks {
				if out[i].Start < bl.e && bl.s < out[i].End {
					out[i].Start, out[i].End = min(out[i].Start, bl.s), max(out[i].End, bl.e)
				}
			}
		}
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
	kept := out[:0]
	for _, f := range out {
		if !store.NonSecret(wholeAddress(text, f)) {
			kept = append(kept, f)
		}
	}
	return kept
}

// wholeAddress returns what f found, or the address it is a half of: an
// IPv6 address that ends in an IPv4 one (::ffff:127.0.0.1) is found in two
// halves, and is a secret or none as a whole.
func wholeAddress(text string, f Finding) string {
	s, e := f.Start, f.End
	if f.Type == marker.IP {
		for s > 0 && (text[s-1] == ':' || isAlnum(text[s-1])) {
			s--
		}
		for e < len(text) && (text[e] == '.' || isDigit(text[e])) {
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

// sshTargets drops an email finding that is the target of an ssh command
// (ssh ops@bastion.corp) when its host is a finding of its own, an
// internal or declared name: the host is hidden as a host, which the
// sandbox can connect to, and the user stays. Under any other host the
// finding stays an email address.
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

// clipExempt cuts the exempt spans (registered markers) out of findings:
// a finding keeps the parts of it outside them, without the separators at
// their ends, so a value next to a marker is still redacted, with the type
// it was found with. A part is registered like any value and then matched
// everywhere, so of a secret's part only the words that look like a secret
// alone are taken: random ones (randomValue), and of a password's part
// strong ones (strongPassword). "production", "Bearer", "changeme1",
// "# rotate monthly" or a command next to a marker would make egress
// matching find them in ordinary traffic. Main dropped every finding that
// touched a marker.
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

// strongPassword reports whether w reads as a chosen password on its own:
// eight characters or more with lower and upper case letters and digits,
// and no "/" (a path or URL). Plain words, hunter2xyz or changeme1 don't.
func strongPassword(w string) bool {
	return len(w) >= 8 && !strings.Contains(w, "/") && strings.ContainsAny(w, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(w, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(w, "0123456789")
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// clipSpan returns the parts of text[start:end] outside spans. When spans
// cut it, each part is trimmed of whitespace and separators, and a part
// left empty is dropped.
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

// merge joins overlapping findings into one span, so a partial overlap can
// never leave part of a value unredacted. The merged span takes the type of
// its highest-priority part. White space at its ends is no part of it: YAML
// needs the one behind a colon.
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
			if f.End > last.End {
				last.End = f.End
			}
			if f.prio > last.prio {
				last.Type, last.Rule, last.prio, last.weak = f.Type, f.Rule, f.prio, f.weak
			}
			last.cut = last.cut || f.cut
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

func markerType(mk string) marker.Type {
	m := marker.Pattern.FindStringSubmatch(mk)
	if m == nil {
		return ""
	}
	return marker.Type(m[1])
}
