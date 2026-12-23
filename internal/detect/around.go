package detect

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Most of gitleaks' rules look for a service's name and for a value that
// stands behind it. Such an expression takes one or two seconds for a million
// characters that are a single word, and a picture in a notebook, a font in a
// style sheet and a source map are one. In as many characters of base64
// stands every name of four letters by chance (okta, etsy, snyk). A match is
// nowhere but around the name, so only that is read: as far as a match can
// reach (rule.reach).

// maxSpelled is how many words an expression may stand for, to be taken as
// these words.
const maxSpelled = 100

// reach returns how many bytes a match of expr has at most, if every match
// has one of words in it, whatever its case. If one can do without, or has no
// longest, it returns 0, and the rule reads the whole text.
func reach(expr string, words []string) int {
	x, err := syntax.Parse(expr, syntax.Perl)
	if err != nil || !needs(x, words) {
		return 0
	}
	n, _ := longest(x)
	return n
}

// longest returns how many bytes a match of x has at most, and 0 and false if
// there is no such number.
func longest(x *syntax.Regexp) (n int, ok bool) {
	switch x.Op {
	case syntax.OpLiteral:
		for _, r := range x.Rune {
			width := utf8.RuneLen(r)
			for f := unicode.SimpleFold(r); f != r && x.Flags&syntax.FoldCase != 0; f = unicode.SimpleFold(f) {
				width = max(width, utf8.RuneLen(f)) // (?i)k matches the sign for kelvin too
			}
			n += width
		}
		return n, true
	case syntax.OpCharClass:
		return utf8.RuneLen(x.Rune[len(x.Rune)-1]), true
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return utf8.UTFMax, true
	case syntax.OpStar, syntax.OpPlus:
		return 0, false
	case syntax.OpRepeat:
		n, ok = longest(x.Sub[0])
		return max(n*x.Max, 0), ok && x.Max >= 0
	}
	for _, sub := range x.Sub { // none in what matches between two characters
		m, ok := longest(sub)
		if !ok {
			return 0, false
		}
		if x.Op == syntax.OpAlternate {
			n = max(n, m)
		} else {
			n += m
		}
	}
	return n, true
}

// needs reports whether every match of x has one of words in it.
func needs(x *syntax.Regexp, words []string) bool {
	all := func(said []string) bool {
		return len(said) > 0 && !slices.ContainsFunc(said, func(s string) bool { return !containsAny(s, words) })
	}
	if said := spelled(x); said != nil {
		return all(said)
	}
	needs := func(x *syntax.Regexp) bool { return needs(x, words) }
	switch x.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return needs(x.Sub[0])
	case syntax.OpRepeat:
		return x.Min > 0 && needs(x.Sub[0])
	case syntax.OpAlternate:
		return !slices.ContainsFunc(x.Sub, func(x *syntax.Regexp) bool { return !needs(x) })
	case syntax.OpConcat:
		for i := range x.Sub {
			if needs(x.Sub[i]) {
				return true
			}
			for said, j := []string{""}, i; said != nil && j < len(x.Sub); j++ { // live, then _
				if said = joined(said, spelled(x.Sub[j])); all(said) {
					return true
				}
			}
		}
	}
	return false
}

// spelled returns all that x matches, in lower case, or nil if that is more
// than maxSpelled words.
func spelled(x *syntax.Regexp) (all []string) {
	switch x.Op {
	case syntax.OpEmptyMatch:
		return []string{""}
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(x.Rune))}
	case syntax.OpCharClass:
		for i := 0; i < len(x.Rune); i += 2 {
			for r := x.Rune[i]; r <= x.Rune[i+1]; r++ {
				if all = append(all, strings.ToLower(string(r))); len(all) > maxSpelled {
					return nil
				}
			}
		}
		return all
	case syntax.OpCapture:
		return spelled(x.Sub[0])
	case syntax.OpQuest:
		if all = spelled(x.Sub[0]); all != nil {
			all = append(all, "")
		}
		return all
	case syntax.OpConcat:
		all = []string{""}
		for _, sub := range x.Sub {
			all = joined(all, spelled(sub))
		}
		return all
	case syntax.OpAlternate:
		for _, sub := range x.Sub {
			said := spelled(sub)
			if all = append(all, said...); said == nil || len(all) > maxSpelled {
				return nil
			}
		}
		return all
	}
	return nil
}

// joined returns each of as with each of bs behind it, or nil if that is more
// than maxSpelled words, or one of the two is nil.
func joined(as, bs []string) (all []string) {
	if len(as)*len(bs) > maxSpelled {
		return nil
	}
	for _, a := range as {
		for _, b := range bs {
			all = append(all, a+b)
		}
	}
	return all
}

// around returns the matches of r in text: what r.re finds in all of it, but
// read are only the r.reach bytes before and behind each of r.keywords. One
// more on both sides shows what stands beside a match. One that began or ended
// at the border of what is read would be longer than there are.
func (r *rule) around(text string) (out [][]int) {
	if strings.Contains(text, "\u017f") || strings.Contains(text, "\u212a") {
		return r.re.FindAllStringSubmatchIndex(text, -1) // an s and a k to (?i), and to no search for a word
	}
	var at [][2]int // what is to be read
	for _, word := range r.keywords {
		for i := indexFold(text, word, 0); i >= 0; i = indexFold(text, word, i+1) {
			at = append(at, [2]int{max(i-r.reach-1, 0), min(i+len(word)+r.reach+1, len(text))})
		}
	}
	slices.SortFunc(at, func(a, b [2]int) int { return a[0] - b[0] })
	for i := 0; i < len(at); {
		s, e := at[i][0], at[i][1]
		for i++; i < len(at) && at[i][0] <= e; i++ {
			e = max(e, at[i][1])
		}
		for _, m := range r.re.FindAllStringSubmatchIndex(text[s:e], -1) {
			for k := range m {
				if m[k] >= 0 {
					m[k] += s
				}
			}
			out = append(out, m)
		}
	}
	return out
}

// indexFold returns where word, ASCII in lower case, stands in text from i on,
// in any case, or -1.
func indexFold(text, word string, i int) int {
	lower := word[0]
	upper := lower
	if 'a' <= lower && lower <= 'z' {
		upper -= 'a' - 'A'
	}
	for ; i+len(word) <= len(text); i++ {
		if c := text[i]; (c == lower || c == upper) && strings.EqualFold(text[i:i+len(word)], word) {
			return i
		}
	}
	return -1
}
