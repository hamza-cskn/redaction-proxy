package detect

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
)

// Paranoid mode. In every other mode the rules leave visible what in real projects
// was a setting, a version, a name or a label far more often than a secret. That is a
// guess, and in paranoid mode the user wants none: what those guesses leave visible is
// hidden there (wary), and what comes out of it is a name with a marker for a value
// where a program wanted a table's name. The readers of the other modes run as always,
// so nothing is hidden less.
//
// Two things stay visible in this mode as well. What is no value: a variable (${X},
// %s, {password}), an expression, and outside of secret files and files of settings
// (restLines) a word that a list of the first rules has (words.go).
// And in the code of a source file what is a name there (isName).

// waryRules finds what wary does by the text alone (byRules).
func waryRules(text string, p Profile) (out []Finding) {
	if p == ProfileSecretHeavy {
		out = waryLines(text)
	}
	out = append(out, waryValues(text)...)
	for i := range waryForms {
		r := &waryForms[i]
		for _, m := range r.re.FindAllStringSubmatchIndex(text, -1) {
			if s, e := m[2*r.group], m[2*r.group+1]; s >= 0 && (r.check == nil || r.check(text, s, e)) {
				out = append(out, Finding{Start: s, End: e, Type: r.typ, Rule: "wary-" + r.name, prio: r.prio})
			}
		}
	}
	return append(out, waryNumbers(text)...)
}

// wary finds in text what the readers for every mode leave visible by a guess: ruled, and
// what goes by the store or by all that these found, before it was fitted to src.
func (e *Engine) wary(text string, src *source, ruled, all []Finding) []Finding {
	out := append(slices.Clone(ruled), wordsBetween(text, all)...)
	out = append(out, waryKeyLines(text)...)
	out = append(out, waryPhrases(text)...)
	out = append(out, e.alphabets(text)...)
	for _, m := range algorithmRE.FindAllStringIndex(text, -1) { // a password that is an algorithm's name (howMatched)
		if v := text[m[0]:m[1]]; algorithms[strings.ToLower(v)] && whole(text, m[0], m[1]) {
			if en, ok := e.store.Find(v); ok && !en.Unmatched && !en.Stale && secretType(en.Type) {
				out = append(out, Finding{Start: m[0], End: m[1], Type: en.Type, Rule: "wary-word", prio: 40})
			}
		}
	}
	if src != nil {
		for _, f := range all { // what fit takes for code
			if f.line == nil && (inCode(f.Rule) || numberNames[f.Rule] != nil) && src.code(f.Start, f.End) {
				f.End = src.valueEnd(text, f.Start, f.End)
				out = append(out, f)
			}
		}
		out = slices.DeleteFunc(out, func(f Finding) bool {
			return src.isName(text, f) || f.Rule == "wary-word" && src.code(f.Start, f.End) || src.namesIt(text, f)
		})
	}
	return spareVersions(text, slices.DeleteFunc(out, func(f Finding) bool { return f.Start >= f.End || noSecret(text, f) }))
}

var (
	oneNameRE    = re(`^[A-Za-z_][A-Za-z0-9_]*$`)
	bareNumberRE = re(`^[0-9][0-9_]{2,}[0-9]$`)
	// packageRE is a line up to the name of a package: package com.acme.internal
	packageRE = re(`^\s*(?:package|namespace|using|import|from|module|require|use|include|extends|@)[\w\s.]*$`)
	// tagNameRE is a tag that says where a value comes from: password: !vault |
	tagNameRE   = re(`^!(?:vault|secret|env|env_var|Ref|Sub|GetAtt|ImportValue|Join|file|var|reference)$`)
	algorithmRE = re(`[A-Za-z][A-Za-z0-9_\-]{3,}`)
	ipv4RE      = re(`(?:\d{1,3}\.){3}\d{1,3}`)
)

// isName reports whether f, in the code of a source file, is a name there and no value:
// a word, or what the file has at another place too, a variable and what sets it. What
// is left is Sunshine9, a number, and a host or an address that begins with no such
// name. An expression is code.
func (c *source) isName(text string, f Finding) bool {
	if !c.code(f.Start, f.End) {
		return false
	}
	v := text[f.Start:f.End]
	switch {
	case f.Type == marker.IP || numberNames[f.Rule] != nil || bareNumberRE.MatchString(v):
		return false
	case f.Type == marker.Hostname || f.Type == marker.Email:
		first := v[:max(strings.IndexFunc(v, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' }), 0)]
		return first == "" || keywords[first] || strings.ToLower(v) != v || packageRE.MatchString(lineBefore(text, f.Start, lineWindow)) || standsAgain(text, first, f.Start)
	}
	return !oneNameRE.MatchString(v) || !strings.ContainsAny(v, "0123456789") || standsAgain(text, v, f.Start)
}

var snakeRE = re(`^[A-Za-z]+(?:_[A-Za-z]+)+$`)

// namesIt reports whether f, a string that a guess takes for a token or a key, is a name
// of some words that the code of this file has as well: if (token == "file_stat_matches")
// { return Sloppy::file_stat_matches; }. As a password it could be one all the same.
func (c *source) namesIt(text string, f Finding) bool {
	v := text[f.Start:f.End]
	if f.Rule != "wary-assignment" || f.Type == marker.Password || !snakeRE.MatchString(v) || !CodeWord(v) {
		return false
	}
	for i := 0; ; i += len(v) {
		n := strings.Index(text[i:], v)
		if n < 0 {
			return false
		}
		if i += n; whole(text, i, i+len(v)) && c.code(i, i+len(v)) {
			return true
		}
	}
}

// standsAgain reports whether text has the name v at another place than at.
func standsAgain(text, v string, at int) bool {
	for i := 0; ; i++ {
		n := strings.Index(text[i:], v)
		if n < 0 {
			return false
		}
		if i += n; i != at && whole(text, i, i+len(v)) {
			return true
		}
	}
}

// waryPlaceholder reports whether v is no value, without the guesses of isPlaceholder:
// that it says that something was removed, a choice, a pattern.
func waryPlaceholder(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	return lv == "" || allSame(lv) || stopwords[lv] || strings.IndexByte("$%<", lv[0]) >= 0 && !signFirst(v) || strings.HasPrefix(lv, "{{") || strings.HasPrefix(lv, "#{") ||
		exampleIDs[lv] || standin.EmailForm(lv) || slices.ContainsFunc(emulatorKeys, func(k string) bool { return strings.HasPrefix(lv, k) })
}

// waryNames are words that end a secret's name in other languages, and mean something
// else as well (otherNames has the clear ones).
const waryNames = `anahtar[ıi]?|gizli|clé|cle|clave|chave|chiave|klucz|klíč|klic|schlüssel|schluessel|geheim|sleutel|sandi|ключ|κωδικός`

var waryNameRE = regexp.MustCompile(`(?i)(?:^|[_.\-])(?:` + waryNames + `)$`)

// waryType is typeOf, for those too.
func waryType(key, v string) (marker.Type, bool) {
	if t, ok := typeOf(key, v); ok {
		return t, true
	}
	return marker.APIKey, waryNameRE.MatchString(key)
}

// waryLines finds the values in a secret file: all under a name that has to do with
// secrets, but where its last word says that it is a setting (settingKey), and under
// any other name what looks random.
func waryLines(text string) (out []Finding) {
	for _, m := range envLineRE.FindAllStringSubmatchIndex(text, -1) {
		key := text[m[2]:m[3]]
		s, e := settingSpan(text, m[4], m[5])
		if long, end := openValue(text, m[4], m[5]); long != nil {
			if _, ok := warySetting(text, key, m[2], text[m[4]+1:end]); ok {
				out = append(out, long...)
			}
			continue
		}
		fs, _ := warySetting(text, key, m[2], text[s:e])
		for _, f := range fs {
			f.Start, f.End = f.Start+s, f.End+s
			out = append(out, f)
		}
	}
	return out
}

// openValue returns the lines of a value whose quote is closed on another line of text.
// The other modes don't read one longer than maxLines.
func openValue(text string, s, e int) (out []Finding, end int) {
	if s >= e || strings.IndexByte("\"'", text[s]) < 0 || strings.IndexByte(text[s+1:e], text[s]) >= 0 {
		return nil, 0
	}
	n := strings.IndexByte(text[e:], text[s])
	if n < maxLines { // namedLines reads it
		return nil, 0
	}
	for at := s + 1; at < e+n; {
		line := min(endOfLine(text, at), e+n)
		if from, to := trimSpace(text, at, line); to-from >= 4 {
			out = append(out, Finding{Start: from, End: to, Type: marker.Token, Rule: "wary-setting", prio: 30})
		}
		at = line
	}
	return out, e + n
}

// warySetting returns what is secret in v, the value of key at ks of text, and whether
// all of it is.
func warySetting(text, key string, ks int, v string) (fs []Finding, all bool) {
	name, bare := EnglishName(key), unmasked(v)
	if len(bare) < 4 || waryPlaceholder(bare) || benignEnv[strings.ToUpper(key)] || key == "apiVersion" && kubeAPIVersionRE.MatchString(v) ||
		key == "type" && kubeSecretTypes[v] || published(key, bare) {
		return waryLogin(v), false
	}
	t, ok := waryType(name, bare)
	if ok && t == marker.Password && (namedInKey(name, bare) || userNamed(text, ks, ks+len(key), bare)) {
		return nil, false
	}
	if toks := splitIdent(name); len(toks) > 0 && lettersWords[toks[len(toks)-1]] && inOrder(bare) {
		return nil, false // PASSWORD_CHARACTERS
	}
	if !ok && (loopbackRE.MatchString(bare) || durationRE.MatchString(bare) || sameSiteRE.MatchString(name+"="+bare)) {
		return nil, false
	}
	secretish := secretish.MatchString(name)
	if !ok {
		if fs = waryLogin(v); urlValueRE.MatchString(v) && (len(fs) > 0 || !secretish) || len(fs) > 0 {
			return fs, false
		}
	}
	if !ok && !(secretish && !settingKey(name)) && !(Random(bare) && !saysWhere(bare)) {
		return nil, false
	}
	if !ok {
		t = marker.Token
	}
	return []Finding{{End: len(v), Type: t, Rule: "wary-setting", prio: 30, placed: !ok && !keyLike(bare)}}, true
}

// keyLike reports whether v, whose name doesn't say that it is a secret, looks like one.
// What doesn't (Strict, 6.hours) is hidden where it stands, and only there.
func keyLike(v string) bool {
	return !urlValueRE.MatchString(v) && !isPathLike(v) && !saysWhere(v) && (Random(v) || shaped(v, true) || len(v) >= 8 && bareNumberRE.MatchString(v))
}

var (
	// loopbackRE is the address of a server on the same machine, and nothing else.
	loopbackRE = re(`^https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\])(?::[0-9]{1,5})?/?$`)
	// durationRE is a time, as programs write one: 30 days, 6.hours, 15min.
	durationRE = re(`(?i)^[0-9]{1,6}[ .]?(?:ms|s|secs?|seconds?|m|mins?|minutes?|h|hours?|d|days?|w|weeks?|months?|y|years?)$`)
	// sameSiteRE is a cookie's attribute with one of the words that it can have.
	sameSiteRE = re(`(?i)same_?site=(?:strict|lax)$`)
	// fileURLRE is the address of a file, with options: file:./data.db?connection_limit=1.
	fileURLRE   = re(`^(?:file|sqlite3?):[A-Za-z0-9_./\-]+(?:\?[A-Za-z_]+=[A-Za-z0-9_]+(?:&[A-Za-z_]+=[A-Za-z0-9_]+)*)?$`)
	somewhereRE = re(`^(?:[A-Za-z0-9_.\-]+/)+[A-Za-z0-9_.\-]+$`)
	listedRE    = re(`^\[(?:\s*"[^"]*"\s*,?)+\]$`)
)

// saysWhere reports whether v, which a secret's name doesn't stand before, is made of
// plain words that say where something is, or which: a file or its address, a time zone,
// an e-mail address, which has a rule of its own, a constant's name, a list of addresses.
func saysWhere(v string) bool {
	if listedRE.MatchString(v) {
		return !slices.ContainsFunc(strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("[]\", \t", r) }), func(u string) bool {
			return !urlValueRE.MatchString(u) || len(waryLogin(u)) > 0 || !inWords(u)
		})
	}
	return standin.IsEmail(v) || (fileURLRE.MatchString(v) || somewhereRE.MatchString(v) || constantNameRE.MatchString(v)) && inWords(v)
}

// inWords reports whether v is words, and numbers of a few digits, with signs between them.
func inWords(v string) bool {
	return !slices.ContainsFunc(strings.FieldsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }), func(w string) bool {
		if strings.Trim(w, "0123456789") == "" {
			return len(w) > 5
		}
		return !wordOnly(w) || len(w) > maxShort && !readsAsText(w)
	})
}

// waryField reports whether value, which a document has under key, is a secret as a
// whole in paranoid mode, and its type.
func waryField(key, value string, p Profile) (marker.Type, bool) {
	if t, ok := waryType(key, value); ok && waryValue(key, value, true, t) {
		return t, true
	} else if p == ProfileSecretHeavy {
		if fs, all := warySetting(key, key, 0, value); all {
			return fs[0].Type, true
		}
	}
	return "", false
}

// ParanoidSecrets is SettingSecrets for paranoid mode.
func ParanoidSecrets(key, v string) (out []string) {
	fs, _ := warySetting(key, key, 0, v)
	for _, f := range fs {
		if !f.placed {
			out = append(out, v[f.Start:f.End])
		}
	}
	for _, f := range restOf(key, v, false, false, true) {
		if s := v[f.Start:f.End]; !f.placed && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	_, named := waryType(EnglishName(key), v)
	for _, s := range SettingSecrets(key, v) {
		if !slices.Contains(out, s) && (named || s != v || keyLike(s)) {
			out = append(out, s)
		}
	}
	return out
}

// pairSecretRE is a password or a key in a connection string.
var pairSecretRE = re(`(?i)(?:^|[;\s])(?:[a-z ]*password|pwd|pass|[a-z]*(?:key|secret|token|signature))\s*=\s*("[^"]*"|'[^']*'|[^;\s]+)`)

// waryLogin returns the password in v, a URL or a connection string, whatever it is.
func waryLogin(v string) (out []Finding) {
	if m := urlValueRE.FindStringIndex(v); m != nil {
		auth := v[m[1]:]
		at, _ := hostPart(auth)
		if c := strings.IndexByte(auth[:max(at, 0)], ':'); c >= 0 && c+1 < at && !standsFor(auth[c+1:at]) {
			out = append(out, Finding{Start: m[1] + c + 1, End: m[1] + at, Type: marker.Password, Rule: "wary-login", prio: 30})
		}
		return out
	}
	if !strings.Contains(v, "=") || !strings.ContainsAny(v, "; ") {
		return nil
	}
	for _, m := range pairSecretRE.FindAllStringSubmatchIndex(v, -1) {
		if s, e := trimQuotes(v, m[2], m[3]); s < e && !standsFor(v[s:e]) {
			out = append(out, Finding{Start: s, End: e, Type: marker.Password, Rule: "wary-login", prio: 30})
		}
	}
	return out
}

// standsFor reports whether v stands for a value: ${PW}, $PW, %s, {password}, <pw>, ***.
func standsFor(v string) bool {
	return waryPlaceholder(v) || strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") && waryNamed(v[1:len(v)-1])
}

// waryNamed reports whether v names a password rather than being one: {db_password}, {pw}.
func waryNamed(v string) bool {
	_, ok := keyType(v)
	return ok || stopwords[strings.ToLower(v)] || strings.EqualFold(v, "pw")
}

const (
	// waryKey ends in a secret's word; waryIs stands between it and a value, with a
	// type (PASSWORD: str =) or Markdown's stars.
	waryKey = `([\p{L}\p{N}_.\-]*(?:` + `password|passwd|passphrase|pwd|pass|secret|token|api_?key|access_?key|private_?key|secret_?key|(?:auth|signing|encryption|master|license|app)_?key|credentials?|auth|` + waryNames +
		`)(?:[_\-]?(?:confirm|confirmation|repeat|repeated|again|verify|2))?)`
	waryIs = `["'\x60\])*_]*[ \t]*(?::[ \t]*[A-Za-z][\w.\[\]]*[ \t]*=|:=|=>|={1,3}|!={1,2}|[:：])[ \t]*[*_]{0,2}[ \t]*`
	// waryOr stands before what is taken where there is no value.
	waryOr = `(?:\bor\b|\|\||\?\?|\?:)`
	// waryEnd is what ends a value without quotes.
	waryEnd = "\\s\"'\x60,;<>(){}\\[\\]"
	// waryQuoted is a value in quotes, groups 2 and 3.
	waryQuoted = `(?:"([^"\r\n]+)"|'([^'\r\n]+)')`
)

var (
	// waryPairRE is name = value, with a value in quotes or the first letter of one without.
	waryPairRE = regexp.MustCompile(`(?i)` + waryKey + waryIs + `(?:` + waryQuoted + `|([^` + waryEnd + `]))`)
	// waryElseRE is what stands for a name's value where there is none: … or "value",
	// ?? 'value', maybe behind another one: X or y or "value".
	waryElseRE = regexp.MustCompile(`(?i)` + waryKey + `\b["'\x60\])}]*(?:[ \t]*,[ \t]*(?:none|null|nil|undefined|false|""|'')[ \t]*\))?[ \t]*(?:` + waryOr + `[ \t]*[\w.$\[\]'"()\->:]{1,80}[ \t]*){0,3}` + waryOr + `[ \t]*` + waryQuoted)
	// waryArgRE is a value behind its name in a call, or in a pair of its own:
	// getenv("NAME", 'value'), put("password", "value"), ("password", "value").
	waryArgRE = regexp.MustCompile(`(?i)\([ \t]*["']` + waryKey + `["'][ \t]*,[ \t]*` + waryQuoted)
	// waryListRE is what stands behind a name in a list, often another name: a value is
	// one there by its shape alone (shaped).
	waryListRE = regexp.MustCompile(`(?i)["']` + waryKey + `["'][ \t]*,[ \t]*` + waryQuoted)
	// waryLabelRE is a value beside its label: {label: 'Password', value: 'x'}, <input name="password" value="x">,
	// <data name="Password"><value>x</value>.
	waryLabelRE = regexp.MustCompile(`(?i)\b(?:label|name|title|key|id)["']?\s*[:=]\s*["']([^"'\r\n]*(?:password|passwd|passphrase|pwd|secret|token|api[_ ]?key))["'][^{}]{0,300}?\bvalue(?:["']?\s*[:=]\s*` +
		waryQuoted + `|>([^<>\s]+)<)`)
)

// waryRunRE is a value without quotes.
var waryRunRE = re(`^[^` + waryEnd + `]+`)

// waryValues finds the values under a secret's name in any text. One without quotes can
// be as long as the text and full of names, each with a value to the same end: it is read
// once, a long one is judged by its beginning, and what is in one that was taken is not.
func waryValues(text string) (out []Finding) {
	end, taken := 0, false // of the last value without quotes
	for _, r := range []*regexp.Regexp{waryPairRE, waryElseRE, waryArgRE, waryListRE, waryLabelRE} {
		for at, next := 0, 0; at < len(text); at = next {
			m := r.FindStringSubmatchIndex(text[at:])
			if m == nil {
				break
			}
			next = at + max(m[3], m[2]+1) // the value can be a name with one of its own
			key, g := text[at+m[2]:at+m[3]], 4
			for g+2 < len(m) && m[g] < 0 {
				g += 2
			}
			s, e, quoted := at+m[g], at+m[g+1], g < 8
			judged := e
			if r == waryPairRE && !quoted {
				if s >= end {
					end, taken = s+len(waryRunRE.FindString(text[s:])), false
				}
				if e = end; taken && e-s > maxValueLine {
					continue
				}
				judged = min(e, s+maxValueLine)
			}
			if v := unmasked(text[s:judged]); m[2] == 0 || at+m[2] < 3 || text[at+m[2]-3:at+m[2]] != "://" {
				if r == waryLabelRE && strings.Contains(text[at+m[3]:s], "</value>") || !quoted && calledWith(text[e:], key) || routeTo(text[:at+m[2]], v) {
					// another one's value, a function's name, what answers at an address
				} else if t, ok := waryType(EnglishName(key), v); ok && waryValue(key, v, quoted, t) && !(t == marker.Password && userNamed(text, at+m[2], at+m[3], v)) &&
					!((r == waryArgRE || r == waryListRE) && t != marker.Password && migration(v)) && !(r == waryListRE && !shaped(v, true) && !(Random(v) && !inWords(v))) {
					out = append(out, Finding{Start: s, End: e, Type: t, Rule: "wary-assignment", prio: 30, Guess: true})
					taken = true
				}
			}
		}
	}
	return out
}

// calledWith reports whether rest, behind a word that stands without quotes, calls it with
// what key names: hashed_password = COALESCE(:hashed_password, hashed_password).
func calledWith(rest, key string) bool {
	args, _, ok := strings.Cut(rest[:min(len(rest), maxValueLine)], ")")
	i := strings.Index(args, key)
	return ok && strings.HasPrefix(rest, "(") && i > 0 && whole(args, i, i+len(key))
}

// routeTo reports whether the name behind before is a part of an address that varies, and
// v, in words, is what answers there: "/users/:id/:secret" => "web_requests#show".
func routeTo(before, v string) bool {
	return strings.HasSuffix(before, "/:") && inWords(v) && !strings.ContainsAny(v, "0123456789")
}

var migrationRE = re(`^[0-9]{4}(?:_+[a-z0-9]+)+$`)

// migration reports whether v is the name of a migration, which others name with its
// app in front: ("auth", "0009_alter_user_last_name_max_length"). It is a number and
// words, and a file is called so.
func migration(v string) bool {
	return migrationRE.MatchString(v) && !slices.ContainsFunc(strings.Split(v, "_"), Random)
}

// assemblyKeyRE is the name of what .NET tells an assembly's maker by, in its full name
// (System.Drawing, Version=4.0.0.0, PublicKeyToken=…): the end of a public key's hash.
var assemblyKeyRE = re(`(?i)^public_?key_?token$`)

// waryValue reports whether v, under key, can be a secret.
func waryValue(key, v string, quoted bool, t marker.Type) bool {
	lv := strings.ToLower(v)
	if strings.NewReplacer("-", "", "_", "").Replace(lv) == strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(key)) && quoted && lv != strings.ToLower(key) {
		return true // TIGER_TOKEN = "tiger-token"
	}
	if len(v) < 4 || waryPlaceholder(v) || assemblyKeyRE.MatchString(key) || t == marker.Password && namedInKey(key, v) || strings.EqualFold(key, "pwd") && isPathLike(v) || saysSecret(lv) {
		return false
	}
	if !quoted && (strings.ContainsAny(v, "()[]{}<>$%") || dottedIdent.MatchString(v) || camelIdentifier(v) || tagNameRE.MatchString(v)) {
		return false
	}
	return t == marker.Password || !isPathLike(v) && len(v) >= 8 && entropy(v) >= 3 && !namespacedRE.MatchString(v)
}

// waryForms are what a rule of the other modes knows by its form, without the guess by
// which it leaves one out.
var waryForms = []struct {
	name  string
	typ   marker.Type
	prio  int
	group int
	re    *regexp.Regexp
	check func(text string, s, e int) bool
}{
	// A name with a bracket behind it (vault.corp(x)), and how a PASETO begins (v4.local).
	{name: "host", typ: marker.Hostname, prio: 40, re: re(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+(?:internal|local|lan|corp|home\.arpa)\b`),
		check: func(text string, s, e int) bool {
			return (byteAt(text, e) == '(' || pasetoRE.MatchString(text[s:e])) && (s == 0 || strings.IndexByte(".$@-", text[s-1]) < 0) &&
				!(byteAt(text, e) == '.' && isAlnum(byteAt(text, e+1)))
		}},
	// A webhook's end, however short.
	{name: "webhook", typ: marker.Token, prio: 80, group: 1, re: re(`https://(?:hooks\.slack\.com/(?:services|workflows|triggers)/(?:[A-Za-z0-9_\-]+/)*|` +
		`[A-Za-z0-9\-]+\.webhook\.office\.com/webhookb2/[0-9A-Za-z\-]+@[0-9A-Za-z\-]+/IncomingWebhook/|(?:[a-z]+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/)([A-Za-z0-9_\-]{4,})`),
		check: func(text string, s, e int) bool { return !waryPlaceholder(text[s:e]) && notBeforeMarker(text, s, e) }},
	// What a shell says where a variable of a URL is not set: ${PW:?sunshine9}.
	{name: "message", typ: marker.Password, prio: 80, group: 1, re: re(`://[^\s/@:]*:\$\{[A-Za-z_][A-Za-z0-9_]*:?[?+]([^{}\s@]+)\}@`)},
	// An address that Azure signed, all of it.
	{name: "signed", typ: marker.Token, prio: 80, re: re(`https?://[^\s/?#@"'<>]+/[^\s?#"'<>]*\?(?:[^\s#"'<>]*&)?sig=[A-Za-z0-9%+/_\-=]{32,}(?:&[^\s#"'<>]*)?`)},
}

// waryNumbers finds the IPv4 addresses that only a guess takes for a version, or for the
// numbers of a drawing.
func waryNumbers(text string) (out []Finding) {
	for _, m := range ipv4RE.FindAllStringIndex(text, -1) {
		s, e := m[0], m[1]
		if a, err := netip.ParseAddr(text[s:e]); err != nil || !a.Is4() || s > 0 && (isDigit(text[s-1]) || text[s-1] == '.' && s > 1 && isDigit(text[s-2])) ||
			e < len(text) && (isDigit(text[e]) || text[e] == '.' && isDigit(byteAt(text, e+1))) || isVersion(text, s, e) {
			continue
		}
		out = append(out, Finding{Start: s, End: e, Type: marker.IP, Rule: "wary-ipv4", prio: 40})
	}
	return out
}

// wordsBetween finds the words that stand on a line of their own beside a line that is a
// secret as a whole, and no words itself: a list of a language's words is none.
func wordsBetween(text string, all []Finding) (out []Finding) {
	for _, f := range all {
		if inCode(f.Rule) || f.End-f.Start < 16 {
			continue
		}
		blankInLine := func(r rune) bool { return r != '\n' && unicode.IsSpace(r) }
		from := len(strings.TrimRightFunc(text[:f.Start], blankInLine))
		to := len(text) - len(strings.TrimLeftFunc(text[f.End:], blankInLine))
		if from > 0 && text[from-1] != '\n' || to < len(text) && text[to] != '\n' || inWords(text[f.Start:f.End]) {
			continue
		}
		var beside []span
		if to < len(text) {
			beside = append(beside, span{to + 1, endOfLine(text, to+1)})
		}
		if from > 0 {
			beside = append(beside, span{startOfLine(text, from-1), from - 1})
		}
		for _, l := range beside {
			s, e := trimSpace(text, l.s, l.e)
			if v := text[s:e]; len(v) >= 4 && wordForm(v) && !drawn(v) && !waryPlaceholder(v) {
				out = append(out, Finding{Start: s, End: e, Type: marker.Token, Rule: "wary-word", prio: 30, Guess: true})
			}
		}
	}
	return out
}

// listedNameRE is a word or a name in one case, as a list of them has on each line.
var listedNameRE = re(`^(?:[A-Z]+[A-Z0-9]*(?:[_\-][A-Z0-9]+)*|[a-z]+[a-z0-9]*(?:[_\-][a-z0-9]+)*)$`)

// wordList reports whether block, lines of nothing but letters, digits and a few signs, is
// a list of names and no value folded over its lines: four or more, each a name in one
// case, two of three made of nothing but words, and not all of one length. A word in it
// that is known as a value is hidden alone then, and the list (a language's keywords, one
// a line) is no value.
func wordList(block string) bool {
	lines, words, widths := strings.Fields(block), 0, map[int]bool{}
	for i, l := range lines {
		if i < len(lines)-1 {
			widths[len(l)] = true // a folded value's last line can be shorter
		}
		if !listedNameRE.MatchString(l) {
			return false
		}
		if !slices.ContainsFunc(strings.FieldsFunc(strings.ToLower(l), func(r rune) bool { return r == '_' || r == '-' }), func(w string) bool {
			return !wordOnly(w) || len(w) > maxShort && !readsAsText(w)
		}) {
			words++
		}
	}
	return len(lines) >= 4 && len(widths) > 1 && 3*words >= 2*len(lines)
}

// waryKeyLines finds the lines of a private key in a text that has an armor line of one,
// however far away.
func waryKeyLines(text string) (out []Finding) {
	if !slices.ContainsFunc(armorLines(text), func(a armorLine) bool { return a.typ == marker.PrivateKey }) {
		return nil
	}
	for _, m := range keyRunRE.FindAllStringIndex(text, -1) {
		if m[1]-m[0] >= keyWidths[0] && opaquePieces(text[m[0]:m[1]]) {
			out = append(out, Finding{Start: m[0], End: m[1], Type: marker.PrivateKey, Rule: "wary-key-line", prio: 40})
		}
	}
	return out
}

// phraseRE is as many words as a wallet's phrase has at least, with a blank between two.
var phraseRE = re(`\b[a-z]{3,8}(?: [a-z]{3,8}){11,}\b`)

// waryPhrases finds the phrases whose checksum is wrong: words of the list alone, in no
// order.
func waryPhrases(text string) (out []Finding) {
	for _, m := range phraseRE.FindAllStringIndex(text, -1) {
		ws := strings.Fields(text[m[0]:m[1]])
		if len(ws) > maxSeed || len(ws)%3 != 0 || publicSeed(ws) || slices.IsSorted(ws) ||
			slices.ContainsFunc(ws, func(w string) bool { _, ok := seedNumbers()[w]; return !ok }) {
			continue
		}
		out = append(out, seedFinding(m[0], m[1]))
	}
	return out
}

// alphabets finds the known values that are a piece of the alphabet inside a longer word.
func (e *Engine) alphabets(text string) (out []Finding) {
	for i := 0; i < len(text); {
		j := i + 1
		for j < len(text) && isAlnum(text[j]) && text[j] == text[j-1]+1 {
			j++
		}
		if j-i >= minKnownLen {
			if en, ok := e.store.Find(text[i:j]); ok && matched(en) && secretType(en.Type) {
				out = append(out, Finding{Start: i, End: j, Type: en.Type, Rule: "wary-alphabet", prio: 40})
			}
		}
		i = j
	}
	return out
}
