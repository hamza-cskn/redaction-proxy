package detect

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// A key's name takes what stands behind it for a secret. In a file with what a
// program says in some language that is text: the word for a password in Thai,
// a sentence about one. Hidden where it stands it does no harm. As a known value
// it does: every file with the word changes, its name too, and a binary file with
// it is withheld. So what reads as text there is hidden in place only
// (Engine.plain), like a word of letters (plainWord), unless the mode is paranoid.
//
// Anywhere else two words under a password's key are a password, as is abcd1234:
// people choose such ones, and what is found once is hidden everywhere (D-79).

// languageFileRE is the path of a file with what a program says: by a directory
// for it (lang/, config/locales/), by the language and country in its name
// (messages_pt_BR.properties, docs/nl_NL/), or by its format (gettext's .po).
// Not by a language alone: ca.json is as well an authority's as it is Catalan.
var languageFileRE = re(`(?i:(?:^|/)(?:langs?|locales?|i18n|l10n|locali[sz]ation|translations|values-[a-z]{2,3}(?:-r[a-z]{2})?)/)` +
	`|(?:^|[/._\-])[a-z]{2}[_\-](?:[A-Z]{2}|Han[st])[/.]` +
	`|(?i:\.(?:po|pot|arb|xlf|xliff|resx|strings|ftl)$)`)

// languageFile reports whether the file name holds what a program says in some
// language, going by its path.
func languageFile(name string) bool { return languageFileRE.MatchString(name) }

// phraseSigns stand at the ends of a word in a sentence, wordJoints between two
// that are written as one: mot-clé, l'API, und/oder.
const (
	phraseSigns = ".,;:!?\"'()[]-"
	wordJoints  = "-'’ʼ‑/·"
)

// slotRE is what a sentence of a program has in it for a value.
var slotRE = re(`^(?:\{\{?[A-Za-z0-9_.\-]*\}?\}|\{\{|\}\}|:[a-z_]+|%(?:[0-9]\$)?[sd@]|%[{(][A-Za-z0-9_]+[)}]s?)$`)

// spokenText reports whether v is text in some language: one word or more.
// Numbers and slots may stand between them, and the signs of a sentence behind
// them. A word with a digit or another sign in it is none, so with a password
// behind some words the whole is no text.
func spokenText(v string) bool {
	words := 0
	for _, f := range strings.Fields(v) {
		w := strings.TrimFunc(f, func(r rune) bool {
			return strings.ContainsRune(phraseSigns, r) || r >= utf8.RuneSelf && !unicode.IsLetter(r) && !unicode.IsMark(r)
		})
		if w == "" || slotRE.MatchString(f) || slotRE.MatchString(w) || len(w) <= 4 && digitsOnly(w) == w {
			continue
		}
		for _, p := range strings.FieldsFunc(w, func(r rune) bool { return strings.ContainsRune(wordJoints, r) }) {
			if !wordLike(p) || strings.IndexFunc(p, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) }) >= 0 {
				return false
			}
		}
		words++
	}
	return words > 0
}

// counts reports whether v was made up by counting, as examples are:
// a1b2c3d4-e5f6-7890-abcd-ef1234567890, abcdefghijklmnopqrstuvwxyz0123456789.
// Its letters follow each other in the alphabet and its digits in number, and
// either starts again after three. A random value does not, for eight characters.
func counts(v string) bool {
	next := func(c, last, first byte, run *int) bool {
		if last != 0 && c == last+1 || last == '9' && c == '0' || last == '0' && c == '1' {
			*run++
			return true
		}
		ok := last == 0 || c == first && *run >= 3
		*run = 1
		return ok
	}
	var letter, digit byte
	letters, digits, n := 0, 0, 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case isDigit(c):
			if !next(c, digit, '1', &digits) {
				return false
			}
			digit = c
		case isAlnum(c):
			c |= 0x20
			if !next(c, letter, 'a', &letters) {
				return false
			}
			letter = c
			n++
		case c != '-' && c != '_':
			return false
		}
	}
	return n >= 3 && len(v) >= 8
}

// removedWords stand where a program took a secret out.
var removedWords = words("redacted hidden masked filtered removed censored omitted scrubbed sanitized")

// saysRemoved reports whether lv, in lower case, says that a value was here:
// (redacted), ***removed***, redacted_password. In brackets it may say what of:
// [redacted:email]. By itself hidden doesn't say so: it is a word like others.
func saysRemoved(lv string) bool {
	in := strings.Trim(lv, "[](){}<>*#-_ ")
	enclosed := len(in) < len(lv) && strings.IndexByte("[({<*#", lv[0]) >= 0 && strings.IndexByte("])}>*#", lv[len(lv)-1]) >= 0
	removed := false
	parts := strings.FieldsFunc(in, func(r rune) bool { return strings.ContainsRune("-_: ", r) })
	for i, p := range parts {
		known := removedWords[p] && (p != "hidden" || enclosed || len(parts) > 1)
		removed = removed || known
		switch {
		case known, stopwords[p], defaults[p], credentialWords[p]:
		case enclosed && removed && i < 3 && wordOnly(p):
		default:
			return false
		}
	}
	return removed
}

// saysNothing reports whether lv, in lower case, is a choice of answers, as a
// text writes what there may be: true/false, yes|no.
func saysNothing(lv string) bool {
	parts := strings.FieldsFunc(lv, func(r rune) bool { return r == '/' || r == '|' })
	for _, p := range parts {
		switch strings.TrimSpace(p) {
		case "true", "false", "yes", "no", "on", "off":
		default:
			return false
		}
	}
	return len(parts) > 1
}

var (
	// verdictRE is a table's cell with a verdict and the start of its reason, a
	// sentence.
	verdictRE = re(`\| (?i:pass): \S+ \p{Ll}`)
	// goesOnRE is a sentence behind a word of it.
	goesOnRE = re(`^ \p{Ll}`)
)

// tableWindow is how far around a verdict others are looked for. In monica's 181
// two others are at most 732 bytes away.
const tableWindow = 2 << 10

// verdict reports whether v = text[s:e], behind the word pass, starts the reason
// for a verdict and is made of words, as in a table of a review:
//
//	| II. Simplicity | Pass: one component, three methods on an existing one |
//	| XI. Short record | Pass: data-model and contracts omitted |
//
// Close to it have to be two others or more. By itself such a cell may be a note
// of somebody's password, and a line below the table is one.
func verdict(text string, s, e int) bool {
	v := text[s:e]
	return s >= 8 && strings.EqualFold(text[s-8:s], "| pass: ") && goesOnRE.MatchString(text[e:min(len(text), e+8)]) &&
		textLike(v) && !strings.ContainsAny(v, "0123456789") &&
		len(verdictRE.FindAllStringIndex(text[max(0, s-tableWindow):min(len(text), e+tableWindow)], 3)) == 3
}
