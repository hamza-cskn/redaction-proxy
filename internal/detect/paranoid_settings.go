package detect

import (
	"slices"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// In a secret file and in a file of settings paranoid mode takes back the first rules'
// guesses too (2026-12-25): that a value is a template by its first sign, a word that
// stands for a secret, too short, its user's name, or a setting by a name that says
// nothing. What is a word or a number is hidden where it stands and known nowhere else
// (Finding.placed): "function" as a password leaves the code alone.

// valuesOf reports whether what a text of profile p and origin o has behind a name is a
// value, and no code.
func valuesOf(p Profile, o store.Origin) bool {
	return !o.InTexts && (o.InSettings || o.InJSON || p == ProfileSecretHeavy && o.Source == store.SourceFile && !o.InCode)
}

var (
	// restLineRE is a line that sets something, or did before somebody made it a comment
	// (group 1): the name (2), what sets it (3) and the rest (4).
	restLineRE = re(`(?m)^[ \t]*((?:#|;|//)[#;/ \t]*)?(?:-[ \t]+)?["']?(?:(?:export|set|ENV|ARG)[ \t]+)?["']?([\p{L}_][\p{L}\p{N}_.\-]*)["']?(?:[ \t]*(=)[ \t]*|[ \t]*(:)[ \t]+)([^\r\n]*)`)
	// restCommentRE is a comment, group 1.
	restCommentRE = re(`(?m)(?:^[ \t]*(?:#|;|//)|[ \t]#[ \t])([^\r\n]*)`)
	// fallbackRE is a variable with what stands for it if it isn't set.
	fallbackRE = re(`^\$\{([A-Za-z_][A-Za-z0-9_]*):?[-=]([^{}]*)\}$`)
	// fromElsewhereRE is what a program puts a value in place of: $NAME, $name, %NAME%, %s.
	fromElsewhereRE = re(`^(?:\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*|[a-z]+(?:[A-Z][a-z]+)+|[0-9])|%[A-Za-z_][A-Za-z0-9_.]*%|%[\-+0-9.]*[sdvqifx]|:[a-z_]+|\{[A-Za-z_][\w. ]*\})$`)
	// toFillRE is a text in brackets that says what belongs there: <your password>.
	toFillRE = re(`^<[\p{L} _.\-]*>$`)
	// madeRE is a value with something of a template's in it.
	madeRE = re(`[$#%]\{|\$\(|\{\{|<%|^ENC[\[(]|%\([A-Za-z0-9_]+\)[sd]|^%[a-z:]+\(.*\)%$|^[a-z][\w.]*(?:\(.*\)|\[["'].*["']\])$|\.\.\.$|…$|\[\^?\w-\w|\\[dDwWsS]`)
	// asksRE is in the name of a switch: REQUIRE_PASSWORD=true.
	asksRE = re(`(?i)(?:^|[_.\-])(?:use|uses|require|requires|enable|enabled|disable|disabled|has|have|is|show|hide|allow|skip|no|with|without|need|needs|force|send|save|store|persist|empty)(?:[_.\-]|$)`)
	// passwordTokens end the name of a password that keyType doesn't know.
	passwordTokens = words("pw pws psw pswd pwrd creds cred")
)

// noValue reports whether v says that there is no value, or where one comes from. bare
// says that it stands without quotes behind a colon, where YAML has signs of its own.
func noValue(v string, bare bool) bool {
	switch {
	case v == "" || strings.Trim(v, "*.-_•xX") == "" || strings.EqualFold(v, "null") || strings.IndexByte("[{", v[0]) >= 0 || v == "~":
		return true
	case bare && strings.IndexByte("&*!|>@`", v[0]) >= 0:
		return true
	}
	return fromElsewhereRE.MatchString(v) || toFillRE.MatchString(v) || madeRE.MatchString(v)
}

// restLines finds in text what the first rules leave visible.
func restLines(text string, heavy bool) (out []Finding) {
	add := func(at int, fs []Finding) {
		for _, f := range fs {
			f.Start, f.End = f.Start+at, f.End+at
			out = append(out, f)
		}
	}
	for _, m := range restLineRE.FindAllStringSubmatchIndex(text, -1) {
		s, e := settingSpan(text, m[10], m[11])
		if m[8] >= 0 && m[4] > m[0] && strings.IndexByte(`"'`, text[m[4]-1]) >= 0 && text[m[5]] == ':' && quotedText(text[m[4]:m[11]], text[m[4]-1]) {
			continue
		}
		if s < e && s == m[10] && m[4] > m[0] && strings.IndexByte(`"'`, text[m[4]-1]) >= 0 && text[e-1] == text[m[4]-1] {
			e-- // - "DB_PASSWORD=x"
		}
		if i := strings.Index(text[s:e], " #"); i >= 0 && s == m[10] && m[8] >= 0 {
			e = s + i // a comment in YAML
		}
		if s, e = trimSpace(text, s, e); s < e && text[s] == '#' && isHSpace(text[s-1]) && strings.Contains(text[s:e], " ") {
			continue // nothing but a comment
		}
		if m[2] >= 0 && strings.ContainsAny(text[s:e], " \t") {
			continue // a sentence
		}
		add(s, restOf(text[m[4]:m[5]], text[s:e], s == m[10] && m[8] >= 0, m[2] >= 0, heavy))
	}
	for _, m := range restCommentRE.FindAllStringSubmatchIndex(text, -1) {
		c := text[m[2]:m[3]]
		says := slices.ContainsFunc(splitIdent(EnglishName(c)), func(t string) bool { return secretWordRE.MatchString(t) || passwordTokens[t] })
		if heavy || says {
			add(m[2], shapedWords(c, heavy && says))
		}
	}
	return out
}

// quotedText reports whether line, behind the quote q, is a text of some words in quotes
// and no setting: "auth: marks the tests of it", in a list. Behind a password's name it
// can be one.
func quotedText(line string, q byte) bool {
	in, behind, ok := strings.Cut(line, string(q))
	name, v, _ := strings.Cut(in, ":")
	t, _ := waryType(EnglishName(name), v)
	return ok && t != marker.Password && strings.Trim(behind, " \t,") == "" && len(strings.Fields(v)) > 2 && !strings.ContainsAny(v, "0123456789")
}

// restOf returns what is secret in v, the value of key. typed says that it stands
// without quotes where a language has numbers and booleans of its own, noted that it is
// in a comment.
func restOf(key, v string, typed, noted, heavy bool) []Finding {
	if m := fallbackRE.FindStringSubmatchIndex(v); m != nil {
		fs := restOf(v[m[2]:m[3]], v[m[4]:m[5]], false, noted, heavy)
		for i := range fs {
			fs[i].Start, fs[i].End = fs[i].Start+m[4], fs[i].End+m[4]
		}
		return fs
	}
	if strings.IndexByte(v, 0) >= 0 || noValue(v, typed) || benignEnv[strings.ToUpper(key)] || published(key, v) ||
		key == "apiVersion" && kubeAPIVersionRE.MatchString(v) || key == "type" && kubeSecretTypes[v] {
		return nil
	}
	if urlValueRE.MatchString(v) {
		return restURL(v)
	}
	name := EnglishName(key)
	toks := splitIdent(name)
	if len(toks) == 0 || lettersWords[toks[len(toks)-1]] && inOrder(v) {
		return nil
	}
	t, ok := waryType(name, v)
	if !ok && passwordTokens[toks[len(toks)-1]] && (heavy || !strings.ContainsAny(v, " \t")) { // PW is Palau too

		t, ok = marker.Password, true
	}
	if !ok {
		return shapedValue(name, v, heavy)
	}
	if (switches[strings.ToLower(v)] || v == "0" || v == "1") && (typed && len(v) > 1 || t != marker.Password || asksRE.MatchString(name)) || noted && stopwords[strings.ToLower(v)] {
		return nil
	}
	if t != marker.Password && (chosen(name, v) || isPathLike(v) || fileForm(v) || rangeRE.MatchString(v) || strings.HasSuffix(v, ":") || name == "id-token" && loneWordRE.MatchString(v)) {
		return nil
	}
	return []Finding{{End: len(v), Type: t, Rule: "wary-setting", prio: 30, placed: !shaped(v, true) || saysSecret(strings.ToLower(v))}}
}

// restURL returns the secrets in the URL v whose place says so: the password of a login, a
// parameter with a secret's name, and what stands behind a webhook's word.
func restURL(v string) []Finding {
	out := waryLogin(v)
	for i := range out {
		out[i].placed = !shaped(v[out[i].Start:out[i].End], true)
	}
	for _, sp := range urlParts(v) {
		part := v[sp[0]:sp[1]]
		if noValue(part, false) {
			continue
		}
		before := v[:sp[0]]
		if i := strings.LastIndexAny(before, "?&;"); i >= 0 && strings.HasSuffix(before, "=") {
			if secretName(before[i+1:len(before)-1]) || passwordTokens[strings.ToLower(before[i+1:len(before)-1])] {
				out = append(out, Finding{Start: sp[0], End: sp[1], Type: marker.Token, Rule: "wary-url", prio: 30, placed: !shaped(part, true)})
			}
		} else if hookRE.MatchString(before) && shaped(part, true) {
			out = append(out, Finding{Start: sp[0], End: sp[1], Type: marker.Token, Rule: "wary-url", prio: 30})
		}
	}
	return out
}

var hookRE = re(`(?i)/(?:web)?hooks?/(?:[^?#]*/)?$`)

// shapedValue returns what can be a password in v, the value of a name that says nothing
// of one, or that ends in a setting's word behind a secret's: PASSWORD_MODE.
func shapedValue(name, v string, heavy bool) []Finding {
	n := readName(name)
	if switches[strings.ToLower(v)] || n.form(v) || isNumber(v) {
		return nil
	}
	if n.kind != nameSilent && !strings.ContainsAny(v, " \t/=") && shaped(v, true) {
		return []Finding{{End: len(v), Type: marker.Token, Rule: "wary-shape", prio: 30, placed: !strongPassword(v)}}
	}
	silent := !n.what && !n.host && !n.place
	if heavy && silent && fourWordsRE.MatchString(v) {
		return []Finding{{End: len(v), Type: marker.Token, Rule: "wary-shape", prio: 30, placed: true}}
	}
	if heavy {
		return shapedWords(v, silent)
	}
	if strongPassword(v) && strings.ContainsAny(v, shapeSigns) && shaped(v, false) && oneRunRE.MatchString(v) {
		return []Finding{{End: len(v), Type: marker.Token, Rule: "wary-shape", prio: 30}}
	}
	return nil
}

// fourWordsRE is four words or more, in lower case, as people make a password of them.
var fourWordsRE = re(`^[a-z]{3,}(?:-[a-z]{3,}){3,}$|^[a-z]{3,}(?:_[a-z]{3,}){3,}$|^[a-z]{3,}(?:\.[a-z]{3,}){3,}$`)

// shapedWords finds the words in v that have a password's shape: with a sign in it, and
// with runs one like Hunter2 too.
func shapedWords(v string, runs bool) (out []Finding) {
	for at := 0; at < len(v); {
		n := strings.IndexAny(v[at:]+" ", " \t,;\"'`()")
		if s, e := at, at+n; n > 0 {
			e = s + len(strings.TrimRight(v[s:e], ".:"))
			if w := v[s:e]; shaped(w, false) && (runs || strings.ContainsAny(w, shapeSigns)) {
				out = append(out, Finding{Start: s, End: e, Type: marker.Token, Rule: "wary-shape", prio: 30, placed: !strongPassword(w) || !strings.ContainsAny(w, shapeSigns)})
			}
		}
		at += n + 1
	}
	return out
}

// shapeSigns are signs that a password has and a name, an address or an option seldom.
const shapeSigns = "!@#$%^&*?~"

var (
	loneWordRE = re(`^(?:read|write|none)$`)
	// oneRunRE is letters and digits, and maybe such signs between or behind them.
	oneRunRE = re(`^[A-Za-z0-9!@#$%^&*?~]+$`)
	// knownFormRE is a colour, a version or a size, a package or an image with its
	// version, an address, a variable in a text, an entity of HTML, a schedule, and the
	// names that end in a number: OAuth2, PKCS12.
	knownFormRE = re(`^[~^><=!*vV]*[0-9]+(?:\.[0-9*xX]+)+|@[v^~]?[0-9]|@sha[0-9]+:|@[\w\-]+\.[\w.\-]+$|@localhost$|^[0-9]+[A-Za-z]{1,3}$|^[A-Za-z]+[0-9]{0,2}[+*]+$|` +
		`\$(?:[0-9$]|[A-Z_]{2,}|[a-z_]+(?:[^A-Za-z0-9]|$))|&#|^[0-9*/,\-?LW#]+$|%[0-9A-F]{2}|` +
		`^(?i:oauth|pkcs#?|saml|base|ipv|sha|utf|http|tls|python|java|node|php|ruby|ubuntu|debian|windows|win|postgres|mysql|neo|bootstrap|vue|angular|gpt|gpt4|claude|llama|qwen)[0-9]+[a-z]?$`)
)

// shaped reports whether v has the shape of a password that somebody chose: letters and
// digits with a sign among them that no name has (Hunter2!x), or in one piece a capital,
// a small letter and a digit (Hunter2). With named, where the name has to do with
// secrets, small letters and digits do (sunshine9).
func shaped(v string, named bool) bool {
	letters := strings.ContainsAny(strings.ToLower(v), "abcdefghijklmnopqrstuvwxyz")
	if len(v) < 6 || strings.IndexByte("@#-&", v[0]) >= 0 || !letters || !strings.ContainsAny(v, "0123456789") || madeRE.MatchString(v) || urlValueRE.MatchString(v) || strings.ContainsAny(v, `[]()|\`) || algorithms[strings.ToLower(v)] || knownFormRE.MatchString(v) {
		return false
	}
	if named {
		return oneRunRE.MatchString(v) || strings.ContainsAny(v, shapeSigns)
	}
	if strings.ContainsAny(v, shapeSigns) {
		return !strings.ContainsAny(v, "/{}<>=")
	}
	return oneRunRE.MatchString(v) && strings.ToLower(v) != v && strings.ToUpper(v) != v
}

// restField is restOf for a member of a document. A JSON file that is no secret file is
// as often data as settings, with labels and sentences in it: only one word under a
// secret's name counts there, for a key or a token one of four characters or more, and
// for a token one with a digit in it: "token": "LIMIT".
func restField(key, v string, p Profile) []Finding {
	fs := restOf(key, v, false, false, p == ProfileSecretHeavy)
	if p == ProfileSecretHeavy {
		return fs
	}
	return slices.DeleteFunc(fs, func(f Finding) bool {
		return f.Rule == "wary-shape" || f.Rule == "wary-setting" && (strings.ContainsAny(v, " \t\n") || f.Type != marker.Password && len(v) < 4 ||
			f.Type == marker.Token && !strings.ContainsAny(v, "0123456789/"))
	})
}
