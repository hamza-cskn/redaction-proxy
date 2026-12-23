package detect

import (
	"crypto/sha256"
	_ "embed"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/marker"
)

// A wallet's seed phrase is all of its keys, written as words that a person can
// note down (BIP39): 12, 15, 18, 21 or 24 of a list of 2048, eleven bits each,
// of which the last few are a checksum. So it is known by itself, wherever it
// stands and whatever stands between its words. Behind a name of its own the
// words are enough: they are of another language's list, or one is mistyped, and
// it is somebody's all the same.

// The English list, which nearly all wallets use, as the proposal has it
// (github.com/bitcoin/bips, bip-0039/english.txt, MIT).
//
//go:embed bip39/english.txt
var seedList string

// seedNumbers holds the number of each word.
var seedNumbers = sync.OnceValue(func() map[string]int {
	ns := make(map[string]int, 2048)
	for i, w := range strings.Fields(seedList) {
		ns[w] = i
	}
	return ns
})

const (
	minSeed = 12 // words of a phrase; each longer one has three more
	maxSeed = 24
)

// publicSeeds are the phrases that tools give everybody for tests: Ganache's,
// Truffle's and Substrate's. Hardhat's (test test test … junk) and those of the
// proposal (abandon abandon … about) repeat their words, as no wallet's does.
var publicSeeds = map[string]bool{
	"myth like bonus scare over problem client lizard pioneer submit female collect": true,
	"candy maple cake sugar pudding cream honey rich smooth crumble sweet treat":     true,
	"bottom drive obey lake curtain smoke basket hold race lonely fit walk":          true,
}

func publicSeed(ws []string) bool {
	distinct := map[string]bool{}
	for _, w := range ws {
		distinct[w] = true
	}
	return 4*len(distinct) <= 3*len(ws) || publicSeeds[strings.Join(ws, " ")]
}

// seedWord is a word of the list in a text: its span, and its number in the list.
type seedWord struct{ s, e, n int }

// seedPhrases finds the phrases in text, by their words and their checksum, and
// by their name.
func seedPhrases(text string) (out []Finding) {
	var run []seedWord // with nothing but signs between them
	end := func() {
		if len(run) >= minSeed {
			out = append(out, seedsIn(text, run)...)
		}
		run = run[:0]
	}
	for i := 0; i < len(text); {
		s, e := nextWord(text, i)
		if strings.ContainsFunc(text[i:s], noSeedSign) {
			end()
		}
		i = e
		if s < e && s > 0 && text[s-1] == '\\' && strings.IndexByte("nrt", text[s]) >= 0 {
			s++ // a line break that a string writes out
		}
		if s == e {
			continue
		}
		if c := text[e-1] | 0x20; c == 'c' || c == 'd' || c == 'e' || c == 's' { // as seedEnds do
			// Its words are looked at all the same: they may go on in the next line.
			if from, to := namedSeed(text, e); from < to {
				out = append(out, seedFinding(from, to))
			}
		}
		n, known := 0, false
		if e-s >= 3 && e-s <= 8 { // as all of the list have
			n, known = seedNumbers()[strings.ToLower(text[s:e])]
		}
		if known {
			run = append(run, seedWord{s, e, n})
		} else {
			end()
		}
	}
	end()
	return out
}

func seedFinding(s, e int) Finding {
	return Finding{Start: s, End: e, Type: marker.PrivateKey, Rule: "seed-phrase", prio: 95}
}

// noSeedSign reports whether r stands between the words of code (snake_case, a {)
// rather than of a phrase. What isn't ASCII, as a typographic quote or a bullet, may
// stand there.
func noSeedSign(r rune) bool {
	return r < utf8.RuneSelf && strings.IndexByte(" \t\r\n,.:;\"'`*|-+#>/()[]\\0123456789", byte(r)) < 0
}

// letterAt returns how many bytes the character at i of text has, and whether it is
// a letter, of any language, or an accent on one.
func letterAt(text string, i int) (size int, ok bool) {
	if c := text[i]; c < utf8.RuneSelf {
		return 1, c|0x20 >= 'a' && c|0x20 <= 'z'
	}
	r, size := utf8.DecodeRuneInString(text[i:])
	return size, r == utf8.RuneError || unicode.IsLetter(r) || unicode.IsMark(r)
}

// nextWord returns the span of the first word in text[i:], or an empty one at the
// end of text.
func nextWord(text string, i int) (s, e int) {
	s = len(text)
	for e = i; e < len(text); {
		n, letter := letterAt(text, e)
		if letter {
			s = min(s, e)
		} else if s < e {
			break
		}
		e += n
	}
	return s, e
}

// seedsIn finds the phrases among the words at run. Every twelve to 24 of them are
// judged by themselves, however many stand around them: whoever writes a text could
// fill any limit, and two phrases below each other would do so too.
//
// One in sixteen twelve words have a right checksum by chance, and so a phrase often
// has one that lies over its end. Where a phrase stands alone, with other signs around
// it than between its words, that one goes, and a label in front (cash: …) stays
// readable. But it only goes if no more than a third of its words are left in clear,
// for it could be the phrase, and the other one be there by chance.
func seedsIn(text string, run []seedWord) (out []Finding) {
	ns, gaps := make([]int, len(run)), make([]string, len(run)) // gaps[i] is before word i
	for i, w := range run {
		if ns[i] = w.n; i > 0 {
			gaps[i] = strings.Map(noDigit, text[run[i-1].e:w.s]) // the numbers of a list
		}
	}
	hidden := make([]bool, len(run)) // by a phrase that stands alone
	var others [][2]int
	for i := range run {
		falls, rises := 0, 0 // in the order of the alphabet
		for e := i + 2; e <= min(i+maxSeed, len(run)); e++ {
			if ns[e-1] < ns[e-2] {
				falls++
			} else if ns[e-1] > ns[e-2] {
				rises++
			}
			if e-i < minSeed || (e-i)%3 != 0 || !seedOK(ns[i:e], min(falls, rises)) || publicSeed(wordsAt(text, run[i:e])) {
				continue
			}
			between := gaps[i+1 : e]
			if e < len(run) && slices.Contains(between, gaps[e]) || !alike(between) ||
				i > 0 && slices.Contains(between, gaps[i]) && !seedNameRE.MatchString(text[max(0, run[i-1].e-24):run[i-1].e]) {
				others = append(others, [2]int{i, e})
				continue
			}
			out = append(out, seedFinding(run[i].s, run[e-1].e))
			for k := range hidden[i:e] {
				hidden[i+k] = true
			}
		}
	}
	for _, o := range others {
		clear := 0
		for _, h := range hidden[o[0]:o[1]] {
			if !h {
				clear++
			}
		}
		if 3*clear > o[1]-o[0] {
			out = append(out, seedFinding(run[o[0]].s, run[o[1]-1].e))
		}
	}
	return out
}

func wordsAt(text string, run []seedWord) (ws []string) {
	for _, w := range run {
		ws = append(ws, strings.ToLower(text[w.s:w.e]))
	}
	return ws
}

func noDigit(r rune) rune {
	if r >= '0' && r <= '9' {
		return -1
	}
	return r
}

// alike reports whether the same signs stand in all gaps, but for the white space.
func alike(gaps []string) bool {
	first := strings.Fields(gaps[0])
	return !slices.ContainsFunc(gaps[1:], func(g string) bool { return !slices.Equal(strings.Fields(g), first) })
}

// seedOK reports whether the words with the numbers ns, as many as a phrase has, are
// one: they have its checksum, the last bits of the last word, and are no list. What is
// in the order of the alphabet, either way, but for breaks places, is one. So is a table
// of our list, which breaks the order at the end of each line: at least as many of its
// words have their next one below them.
func seedOK(ns []int, breaks int) bool {
	if breaks < 2 {
		return false
	}
	var key [maxSeed / 3 * 4]byte
	size, bits, have, at := len(ns)/3*4, uint64(0), 0, 0
	for _, n := range ns {
		bits, have = bits<<11|uint64(n), have+11
		for ; have >= 8 && at < size; have -= 8 {
			key[at] = byte(bits >> (have - 8))
			at++
		}
	}
	sum, check := sha256.Sum256(key[:size]), len(ns)/3
	if sum[0]>>(8-check) != byte(bits)&(1<<check-1) {
		return false
	}
	ns = slices.Sorted(slices.Values(ns))
	for i := range ns[1:] {
		if ns[i+1] == ns[i]+1 {
			breaks--
		}
	}
	return breaks > 0
}

// seedNameRE is what a phrase is called. A processor's instruction is a mnemonic
// too, and a generator of numbers has a seed: they are one word, or a number.
var seedNameRE = re(`(?i)(?:(?:mnemonic|seed|recovery|backup|secret|wallet)[_\- ]?(?:phrase|words)|mnemonic(?:s|[_\- ]?code)?|seed)$`)

// seedEnds are the last words of such a name.
var seedEnds = strings.Fields("mnemonic mnemonics code seed phrase words")

// seedSetRE is what stands between the name and the phrase.
var seedSetRE = re("^[\"'`*)\\]]*[ \t]*(?:=>|:=|[=:,>])?[ \t]*[\"'`*\\\\]*")

// seedNamed reports whether value, which key names, is a phrase.
func seedNamed(key, value string) bool {
	if !seedNameRE.MatchString(key) {
		return false
	}
	ws, e := seedWords(value, 0)
	return e == len(value) && seedLike(ws, true)
}

// namedSeed returns the span of the phrase behind the name that ends at i of text.
func namedSeed(text string, i int) (s, e int) {
	name := text[max(0, i-32):i]
	if !slices.ContainsFunc(seedEnds, func(w string) bool {
		return len(name) >= len(w) && strings.EqualFold(name[len(name)-len(w):], w)
	}) || !seedNameRE.MatchString(name) {
		return 0, 0
	}
	set := len(seedSetRE.FindString(text[i:min(len(text), i+formWindow)]))
	ws, e := seedWords(text, i+set)
	ends := e == len(text) || strings.IndexByte("\"'`<\\\r\n", text[e]) >= 0
	if !seedLike(ws, ends && set > 0) {
		return 0, 0
	}
	return i + set, e
}

// seedWords returns the words from text[i] on, with blanks between them, and
// where they end. It reads one more than a phrase has.
func seedWords(text string, i int) (ws []string, e int) {
	e = i
	for len(ws) <= maxSeed {
		s := i
		for i < len(text) {
			n, letter := letterAt(text, i)
			if !letter {
				break
			}
			i += n
		}
		if i == s {
			break
		}
		ws, e = append(ws, text[s:i]), i
		i = len(text) - len(strings.TrimLeftFunc(text[i:], func(r rune) bool {
			return unicode.IsSpace(r) && r != '\r' && r != '\n' // Japanese has a wide one
		}))
	}
	return ws, e
}

// fillWords are in no list, and hardly a sentence is without one.
var fillWords = words("the a an of to in is are your and or for with by it be as from on at we if not was")

// seedLike reports whether ws are as many as a phrase has, and either nearly all
// from the list or, where they are all of a value, no sentence.
func seedLike(ws []string, value bool) bool {
	if len(ws) < minSeed || len(ws) > maxSeed || len(ws)%3 != 0 || publicSeed(ws) {
		return false
	}
	unknown := 0
	for _, w := range ws {
		l := strings.ToLower(w)
		if _, ok := seedNumbers()[l]; !ok {
			unknown++
		}
		if fillWords[l] || w != l && w != strings.ToUpper(w) {
			return false
		}
	}
	return value || 6*unknown <= len(ws)
}
