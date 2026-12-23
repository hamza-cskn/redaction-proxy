package detect

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/marker"
)

// A password that a program made has signs in it, and it often stands without quotes:
// password: Zq7#kP2m$v9. The rule for a name and its value (assignments) is for any text.
// There a value ends at some of these signs (password=abc&user=x), and others make code
// of it (password = read(file)), so what it cuts or lets by for a sign is read here once
// more, to the end of the word.

// signsThatEnd are the signs at which a value without quotes ends (bareEnd).
const signsThatEnd = `"'#;,&`

// signedValues finds the values without quotes that have such a sign in them. In a file
// of settings a line is a name and its value, and no code: there any sign belongs to the
// value. Elsewhere all of the word is the value if there is nothing in it that reads as
// one (random), and else what stands before a quote or a bracket.
func signedValues(text string, settings bool) []Finding {
	var out []Finding
	// first is where the value begins with a sign, or -1.
	judge := func(ks, ke, s, first int) {
		if byteAt(text, s) == ':' && text[s-1] == ':' || hashRE.MatchString(text[s:min(len(text), s+16)]) {
			return // std::string::from(x), and what the rule for hashes finds
		}
		own, q := ownLine(text, ks, ke)
		name, e, whole := text[ks:ke], 0, settings && own
		if whole {
			e = settingEnd(text, s, q)
		} else if codeStringRE.MatchString(text[s:min(len(text), s+4)]) {
			return // a string of code: r"""Zq7
		} else if e = valueEnd(text, ks, s, own); !random(text[s:e]) {
			e = s + len(strings.TrimRight(text[s:s+nextIn(text[s:e], "\"'`\\<>()[]{}")], ".,;:!?"))
		} else {
			whole = true
		}
		v := unmasked(text[s:e])
		if first >= 0 && !signFirst(unmasked(text[first:e])) || first < 0 && !signIn(v, colonBefore(text, s)) {
			return
		}
		t, ok := typeOf(name, v)
		if !ok || !keyedValueOK(name, v, true, t) || t == marker.Password && userNamed(text, ks, ke, v) {
			return
		}
		if !whole && !generated(v) {
			// The start of it is a value by itself: the rest is of the same.
			run := 0
			m := []int{ks, 0, ks, ke, -1, -1, -1, -1, s, bareEnd(text, s, &run)}
			if _, _, _, ok := matchAssignment(text, m); !ok {
				return
			}
		}
		out = append(out, Finding{Start: s, End: e, Type: t, Rule: "assignment", prio: 60})
	}
	for _, m := range assignments(text, 0, len(text)) {
		switch e := m[7]; {
		case m[8] >= 0:
			judge(m[2], m[3], m[8], -1)
		case e > 0 && strings.HasPrefix(text[e:], "''"): // YAML's and SQL's quote in a string: 'Zq7''kP2m'
			for strings.HasPrefix(text[e:], "''") {
				n := strings.IndexAny(text[e+2:min(len(text), m[6]+maxNamed)], "'\r\n")
				if n < 0 {
					break
				}
				e += 2 + n
			}
			if byteAt(text, e) != '\'' {
				continue
			}
			line := text[m[2]:m[3]] + `: "` + strings.NewReplacer("''", "'", `"`, "'").Replace(text[m[6]:e]) + `"`
			for _, m2 := range assignments(line, 0, len(line)) {
				if _, _, t, ok := matchAssignment(line, m2); ok && m2[2] == 0 {
					out = append(out, Finding{Start: m[6], End: e, Type: t, Rule: "assignment", prio: 60})
				}
			}
		}
	}
	// None of those begins with a sign that ends one, password=#Zq7kP2mWv9x, or stands
	// behind a quote that has no other on its line: it can be closed on a later one, and
	// so it stays.
	for i := 0; i < len(text); i++ {
		n := strings.IndexAny(text[i:], "=:")
		if n < 0 {
			break
		}
		i += n
		s := skipHSpace(text, i+1)
		c := byteAt(text, s)
		if c == 0 || strings.IndexByte(signsThatEnd, c) < 0 {
			continue
		}
		ks, ke, ok := keyAt(text, 0, i)
		if !ok {
			continue
		}
		if c == '"' || c == '\'' {
			rest := text[s+1 : min(len(text), s+1+maxValueLine)]
			if strings.IndexByte(rest[:nextIn(rest, "\r\n")], c) >= 0 {
				continue
			}
			judge(ks, ke, s+1, s)
			continue
		}
		judge(ks, ke, s, s)
	}
	return out
}

// signIn reports whether v is a value with a sign in it at which another rule stops, and
// neither writing nor a reference to one.
func signIn(v string, yaml bool) bool {
	return signFirst(v) || strings.ContainsAny(v, signsThatEnd+signsOfCode) && !writing(v) && !refersTo(v, yaml)
}

// signFirst reports whether v is a generated password that begins with a sign, and not
// a reference, a name behind the sign and maybe its other half: $DB_PASSWORD,
// %DB_PASSWORD%, <your password>, [a, b]. A hash, $argon2id$…, has a rule of its own.
func signFirst(v string) bool {
	in := strings.TrimLeft(v, signsThatEnd+":$%<[{(>")
	if in == v || in == "" || !random(in) || refersRE.MatchString(v) || hashRE.MatchString(v) {
		return false
	}
	i := strings.IndexByte("$%<[{(", v[0])
	return i < 0 || strings.IndexByte(in, "}%>]})"[i]) < 0
}

// ownLine reports whether the name text[s:e] is that of its line: nothing stands in
// front of it but the sign of a list or of a comment, a quote, or the command that sets
// it. q is the quote that the value ends at, if the name is behind it: - "PASSWORD=x".
func ownLine(text string, s, e int) (own bool, q byte) {
	from := max(0, s-maxValueLine)
	line := text[from:s]
	if n := strings.LastIndexAny(line, "\r\n"); n >= 0 {
		line = line[n+1:]
	} else if from > 0 {
		return false, 0
	}
	if n := len(line); n > 0 && (line[n-1] == '"' || line[n-1] == '\'') && byteAt(text, e) != line[n-1] {
		q = line[n-1]
	}
	line = strings.Trim(line, " \t-#;+\"'")
	return line == "" || line == "export" || line == "set" || line == "ENV" || line == "ARG", q
}

// colonBefore reports whether the sign between the name and its value at s is a colon.
func colonBefore(text string, s int) bool {
	for s > 0 && isHSpace(text[s-1]) {
		s--
	}
	return s > 0 && text[s-1] == ':'
}

// blankFrom returns where the word that starts at s of text ends: at a blank, or right
// there if it is none that a password can be.
func blankFrom(text string, s int) int {
	e := s
	for e < len(text) && !isSpace(text[e]) {
		if e++; e-s > maxNamed {
			return s
		}
	}
	return e
}

// settingEnd returns where the value that starts at s of text ends on a setting's own
// line: at a blank, or at the quote q in front of its name.
func settingEnd(text string, s int, q byte) int {
	v := text[s:blankFrom(text, s)]
	if q != 0 {
		v, _, _ = strings.Cut(v, string(q))
	}
	return s + len(unclosed(strings.TrimRight(v, ",;")))
}

// unclosed returns v without the quote at its end that closes a string of a line above, one
// that has no pair in v, and without what is closed behind it: "/>, "). Nor is a backslash
// there of the value: it goes on in the next line.
func unclosed(v string) string {
	if m := closedRE.FindStringIndex(v); m != nil && strings.IndexByte(v[:m[0]], v[m[0]]) < 0 {
		return v[:m[0]]
	}
	return strings.TrimSuffix(v, "\\")
}

var (
	closedRE     = re(`["']["'/>)\]},;?]*$`)
	codeStringRE = re(`^(?:[rRbBuUfF]{1,2}|[LN@])["']`)
)

// valueEnd returns where the value that starts at s of text ends in any other text: where
// what is open in front of it is closed (bareValue), at the next setting or command, or at
// the punctuation of a language that sets no blank behind it: 密码：Zq7，端口：8080. In the
// query of a URL it is at the name of a place in the page, ?token=x#top. A sign that
// ends a sentence is of the value where no sentence is: PASSWORD=Zq7#kP2m!
func valueEnd(text string, name, s int, own bool) int {
	e, sentence := blankFrom(text, s), ".,;:!?"
	if n := strings.IndexByte(text[s:e], '#'); n >= 0 && fragmentRE.MatchString(text[s+n:e]) && inQuery(text, name) {
		return s + n
	}
	if own && !colonBefore(text, s) {
		sentence = ",;"
	}
	for i := s; i < e; i++ {
		if c := text[i]; strings.IndexByte("#;,&|)]\\", c) >= 0 && nextRE.MatchString(text[i:min(len(text), i+66)]) {
			e, sentence = i, ""
		} else if c >= utf8.RuneSelf && endsWord(text[i:]) {
			e = i
		}
	}
	if from, to := bareValue(text, s, e, ""); from == s {
		e = to
	}
	return s + len(unclosed(strings.TrimRight(text[s:e], sentence)))
}

var fragmentRE = re(`^#[a-z][a-z0-9_/\-]*(?:\W|$)`)

// inQuery reports whether the name at s of text is one in the query of a URL.
func inQuery(text string, s int) bool {
	if s == 0 || strings.IndexByte("?&;", text[s-1]) < 0 {
		return false
	}
	word := text[max(0, s-maxValueLine):s]
	return strings.IndexByte(word[strings.LastIndexAny(word, " \t\r\n\"'")+1:], '?') >= 0
}

// nextIn returns the index of the first of chars in s, or where s ends.
func nextIn(s, chars string) int {
	if i := strings.IndexAny(s, chars); i >= 0 {
		return i
	}
	return len(s)
}

// endsWord reports whether s starts with a quote or a sign that ends a sentence or a
// part of one, of those that ASCII doesn't have: “ ”, « », ，, 。, ；.
func endsWord(s string) bool {
	r, _ := utf8.DecodeRuneInString(s)
	return r == '«' || r == '»' || r >= 0x2000 && (unicode.IsPunct(r) || unicode.IsSpace(r))
}

// nextRE is the sign between two settings and the name of the second, password=abc&user=x,
// Password=abc;Encryption Password=x, or between two commands of a shell: P=abc;export P,
// or a page's sign for a quote or a tag, the end of a link in Markdown, and a line's end in
// a string of code: "KEY=abc\nLOG=debug".
var nextRE = re(`^(?:&(?:quot|apos|lt|gt|#3[49]);|\)?\]\(|\\[nrt](?:[\\"'$/]|[A-Za-z_][\w.\-]*[=:]|$)|(?:&amp;|[^)\]\\])[ \t]*["']?[\p{L}_][\p{L}0-9_.\-]*(?: \p{L}[\p{L}0-9_.\-]*){0,3}["']?[ \t]*[:=]|&&|\|\||;[a-z./_\-]{3,}(?:[\s;]|$))`)

// refersTo reports whether v, a setting's value, says where the value is or how it is
// made: app-${DB_NAME}, app-$DB_NAME, %(name)s, <%= ENV["X"] %>, lookup('env', …). Or it is
// one that nobody can read, ENC[AES256_GCM,…] (sops), a version with those it goes with,
// next-auth: 4.22.1(next@13.3.2)(react@18.2.0) (pnpm), what a value looks like,
// token = r'([a-zA-Z0-9]{44})', the start of lines that are one, trimspace(<<EOT, what is
// left of one, sk-[REDACTED], the names and values of several, {"id":"x"}, or an address.
// In YAML (its name ends in a colon) it can begin with the sign of a map, a list, an
// anchor or a tag.
func refersTo(v string, yaml bool) bool {
	return v == "" || strings.IndexByte("[{", v[0]) >= 0 || yaml && strings.IndexByte("&*!|>@`", v[0]) >= 0 || refersRE.MatchString(v)
}

var refersRE = re(`^ENC[\[(]|^[0-9]+\.[\w.+\-]*\(.*\)$|[$#%]\{[^{}]*\}|\$\([^()]*\)|\{\{|<%|%\([A-Za-z0-9_]+\)[sd]|^<[^<>]*>$|^@[\w.\-]+@$|` +
	`^(?:[a-z_][a-z0-9_.:\-]*|[A-Za-z_][A-Za-z_.:\-]*)\((?:.*\)|["'].*|[\w.]*,)$|` +
	`\$(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z][a-z0-9]*(?:_[a-z0-9]+)+)|\[\^?\w-\w|\\[dDwWsS][+*{]|\(\?[:!=<iP]|<<[~\-]?["'\\]?[A-Z]{3,}|` +
	`(?i:[\[<{(*](?:redacted|masked|hidden|filtered|removed|omitted|stripped|secret)\b)|` +
	`^[(\[{]+(?:["']|[\w.\-]+[:=])|^[A-Za-z][A-Za-z0-9+.\-]*://`)

// hashRE is the start of a password's hash, which a rule of its own finds.
var hashRE = re(`^\$(?:2[abxy]?|1|5|6|7|g?y|apr1|argon2(?:id|i|d)|pbkdf2(?:-\w+)?|b?crypt|scrypt)\$`)

// writing reports whether the signs in v are those of writing: L'identifiant, (none),
// don't, or a sentence in a language that sets no blanks: 印刷,コピー,編集.
func writing(v string) bool {
	in := strings.Trim(v, signsThatEnd+signsOfCode+".:!?")
	return apostropheRE.MatchString(in) || !generated(in) && (!strings.ContainsAny(in, signsThatEnd+signsOfCode) ||
		strings.IndexFunc(in, func(r rune) bool { return r >= 0x0e00 && unicode.IsLetter(r) }) >= 0)
}

var apostropheRE = re(`^\p{L}\p{Ll}*'\p{L}\p{Ll}*$`)

// generated reports whether v has what a generator of passwords puts into one: capital
// and small letters, and digits or what is no word, eight characters or more.
func generated(v string) bool {
	return len(v) >= 8 && strings.IndexFunc(v, func(r rune) bool { return r >= 'a' && r <= 'z' }) >= 0 &&
		strings.IndexFunc(v, func(r rune) bool { return r >= 'A' && r <= 'Z' }) >= 0 &&
		(strings.ContainsAny(v, "0123456789") || !textLike(v))
}

// random reports whether v is generated and has no words in it, whatever stands between
// them: env:DB_Pass1 has.
func random(v string) bool {
	return generated(v) && !textLike(strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf && !isAlnum(byte(r)) {
			return -1
		}
		return r
	}, v))
}
