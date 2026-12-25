package detect

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// What stands around a value in a text and is none of it: the quotes of a text (“V”), those of
// a string in another string (\"V\") and of a page (&quot;V&quot;), the signs and the tags of a
// mark-up (**V**, <code>V</code>). Taken with them, a value would be known nowhere else; taken
// for code, it would show.

// wrapKind says what a wrap holds when it holds a value.
type wrapKind int

const (
	asQuotes wrapKind = iota // anything on the line, as a language's quotes do
	asCode                   // one word, or a passphrase of several: else it is code
	asStress                 // one word: else it is a sentence
)

// A wrap is what stands around a value: a text that opens it, and one that
// closes it, or several with a space between.
type wrap struct {
	open, end string
	kind      wrapKind
}

// wraps are those with a fixed text, by its first byte, longer ones first.
var wraps = func() (by [256][]wrap) {
	for _, w := range []wrap{
		{`"""`, `"""`, asQuotes}, {"'''", "'''", asQuotes}, // TOML's and Python's
		{"“", "” “", asQuotes}, {"”", "”", asQuotes}, {"„", "“ ”", asQuotes}, {"＂", "＂", asQuotes},
		{"‘", "’ ‘", asQuotes}, {"’", "’", asQuotes}, {"‚", "‘ ’", asQuotes},
		{"«", "»", asQuotes}, {"»", "«", asQuotes}, {"‹", "›", asQuotes}, {"›", "‹", asQuotes}, {"「", "」", asQuotes}, {"『", "』", asQuotes},
		{"&quot;", "&quot;", asQuotes}, {"&#34;", "&#34;", asQuotes}, {"&#x22;", "&#x22;", asQuotes}, {"&ldquo;", "&rdquo;", asQuotes},
		{"&apos;", "&apos;", asQuotes}, {"&#39;", "&#39;", asQuotes}, {"&#x27;", "&#x27;", asQuotes}, {"&lsquo;", "&rsquo;", asQuotes}, {"&laquo;", "&raquo;", asQuotes},
		{"``", "``", asCode}, {"`", "`", asCode},
		{"***", "***", asStress}, {"**", "**", asStress}, {"*", "*", asStress}, {"~~", "~~", asStress},
	} {
		by[w.open[0]] = append(by[w.open[0]], w)
	}
	return by
}()

// codeTagRE and stressTagRE open what a page puts around a word.
var (
	codeTagRE   = regexp.MustCompile(`^(?i:<(code|kbd|samp|tt)(?:\s[^<>]*)?>)`)
	stressTagRE = regexp.MustCompile(`^(?i:<(b|strong|i|em|u|s|mark|span|font|big|small)(?:\s[^<>]*)?>)`)
)

const (
	maxWraps = 3   // around one value: <b><code>"V"</code></b>
	maxTag   = 256 // bytes of a tag that opens
)

// wrapAt returns the wrap that opens at i of text. A language's quotes are one
// only inside of another.
func wrapAt(text string, i int, inside bool) (w wrap, ok bool) {
	switch c := byteAt(text, i); c {
	case '\\':
		n := pastByte(text, i, '\\')
		if q := byteAt(text, n); q == '"' || q == '\'' {
			return wrap{text[i : n+1], text[i : n+1], asQuotes}, true
		} else if q == '`' {
			return wrap{text[i : n+1], text[i : n+1], asCode}, true
		}
	case '<':
		tag := text[i:min(len(text), i+maxTag)]
		if m := codeTagRE.FindStringSubmatch(tag); m != nil {
			return wrap{m[0], "</" + m[1] + ">", asCode}, true
		} else if m := stressTagRE.FindStringSubmatch(tag); m != nil {
			return wrap{m[0], "</" + m[1] + ">", asStress}, true
		}
	default:
		for _, w := range wraps[c] {
			if strings.HasPrefix(text[i:], w.open) {
				return w, true
			}
		}
		if inside && (c == '"' || c == '\'') {
			return wrap{string(c), string(c), asQuotes}, true
		}
	}
	return wrap{}, false
}

// pastByte returns where the run of c at i of text ends.
func pastByte(text string, i int, c byte) int {
	for i < len(text) && text[i] == c {
		i++
	}
	return i
}

// closedBy returns where w ends if what closes it stands at i of text, else 0.
func (w wrap) closedBy(text string, i int) int {
	for end := range strings.SplitSeq(w.end, " ") {
		if strings.HasPrefix(text[i:], end) {
			return i + len(end)
		}
	}
	return 0
}

// wrapped returns the value at i of text without what is around it: one in quotes, and to be
// judged as such. There is none where the line ends first, where something else than a value is
// in it, or where it goes on behind it (PASSWORD=`a`b).
func wrapped(text string, i int) (s, e int) {
	var around []wrap
	kind := asQuotes
	s = i
	for len(around) < maxWraps {
		w, ok := wrapAt(text, s, len(around) > 0)
		if !ok {
			break
		}
		around, kind = append(around, w), max(kind, w.kind)
		s += len(w.open)
	}
	if len(around) == 0 {
		return 0, 0
	}
	e, end := around[len(around)-1].holds(text, s)
	for n := len(around) - 2; n >= 0 && end > 0; n-- {
		end = around[n].closedBy(text, end)
	}
	if end == 0 || kind != asQuotes && around[0].open[0] != '<' && isAlnum(byteAt(text, end)) {
		return 0, 0
	}
	v := text[s:e]
	if joinedRE.MatchString(v) || longText(v) || fillInRE.MatchString(v) || kind != asQuotes && expressionRE.MatchString(v) {
		return 0, 0
	}
	s, e = trimSpace(text, s, e)
	if v = text[s:e]; kind != asQuotes && strings.ContainsAny(v, " \t") &&
		(kind == asStress || !passphraseRE.MatchString(v) || text[i-1] == '=') { // PASSWORD=`pwgen -s 12 1` is a command
		return 0, 0
	}
	return s, e
}

var (
	// joinedRE is code between two strings: "<b>" + password + "</b>".
	joinedRE = re(`^\s*[+.,&].*[+.,&]\s*$`)
	// fillInRE is a place that a program puts a value into: '{pw}'.format(pw=pw).
	fillInRE = re(`^\{[\w.]*\}$`)
	// expressionRE is what a program computes a value by, read(), env[NAME],
	// or finds one by: \b\d{4}\b.
	expressionRE = re(`\$\{|[\w\]](?:\([^()]*\)|\[[^\[\]]*\])$|^[(\[{].*[)\]}]$|\\[bBdDsSwW](?:[^A-Za-z\d]|$)`)
	// passphraseRE is a passphrase of words. A command is shorter, or has a
	// sign of its own, a path or an option. A sentence has short words.
	passphraseRE = re(`^(?:[\pL']{3,}|\d+)(?:[ \-](?:[\pL']{3,}|\d+)){2,}$`)
)

// holds returns where the value ends that starts at s behind w's first text, and where w does,
// 0 if it doesn't on that line. No value has that text in it, or a language's quotes: so no
// line is read once for each (<b>x<b>x<b>…), and "<b>" + password + "</b>" holds none.
func (w wrap) holds(text string, s int) (e, end int) {
	escaped, own := w.open[0] == '\\', w.open[len(w.open)-1]
	for e = s; e < len(text) && text[e] != '\n'; {
		if end = w.closedBy(text, e); end > 0 {
			return e, end
		}
		c := text[e]
		if escaped && (c == '\\' || c == own) {
			// The quotes of a string in this one have more backslashes. With
			// fewer they are those of the string around, and its line breaks
			// have as many.
			n := pastByte(text, e, '\\')
			quote := byteAt(text, n) == own
			if quote && n-e < len(w.open)-1 || n-e == len(w.open)-1 && (byteAt(text, n) == 'n' || byteAt(text, n) == 'r') {
				return 0, 0
			}
			if e = n; quote {
				e++
			}
			continue
		}
		if strings.HasPrefix(text[e:], w.open) || w.open[0] == '<' && c == '<' ||
			!escaped && c != w.open[0] && strings.IndexByte("\"'`", c) >= 0 {
			return 0, 0
		}
		_, n := utf8.DecodeRuneInString(text[e:])
		e += n
	}
	return 0, 0
}

// spokenAsCode reports whether what starts at s of text is code of a mark-up's: behind
// its quote or its tag.
func spokenAsCode(text string, s int) bool {
	if s == 0 || text[s-1] != '>' {
		return s > 0 && text[s-1] == '`'
	}
	from := max(0, s-maxTag)
	i := strings.LastIndexByte(text[from:s], '<')
	return i >= 0 && len(codeTagRE.FindString(text[from+i:s])) == s-from-i
}
