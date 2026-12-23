package detect

import (
	"crypto/sha256"
	_ "embed"
	"slices"
	"strings"
	"sync"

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
	// maxSeedRun is how many words of the list stand behind each other where
	// a phrase is among them. More are a list of words.
	maxSeedRun = 40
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

// seedPhrases finds the phrases in text, by their words and their checksum, and
// by their name.
func seedPhrases(text string) (out []Finding) {
	var run []span // words of the list, with nothing but signs between them
	end := func() {
		if len(run) >= minSeed && len(run) <= maxSeedRun {
			out = append(out, seedsIn(text, run)...)
		}
		run = run[:0]
	}
	for i := 0; i < len(text); {
		if !seedByte(text[i]) {
			if strings.IndexByte(" \t\r\n,.:;\"'`*|-#/()[]\\0123456789", text[i]) < 0 {
				end()
			}
			i++
			continue
		}
		s := i
		for i < len(text) && seedByte(text[i]) {
			i++
		}
		if s > 0 && text[s-1] == '\\' && strings.IndexByte("nrt", text[s]) >= 0 {
			s++ // a line break that a string writes out
		}
		if s == i {
			continue
		}
		if c := text[i-1] | 0x20; c == 'c' || c == 'd' || c == 'e' || c == 's' { // as seedEnds do
			if from, to := namedSeed(text, i); from < to {
				out = append(out, Finding{Start: from, End: to, Type: marker.PrivateKey, Rule: "seed-phrase", prio: 95})
				end()
				i = to
				continue
			}
		}
		known := false
		if n := i - s; n >= 3 && n <= 8 { // as all of the list have
			_, known = seedNumbers()[strings.ToLower(text[s:i])]
		}
		if known {
			run = append(run, span{s, i})
		} else {
			end()
		}
	}
	end()
	return out
}

// seedByte reports whether c is a letter, in any language.
func seedByte(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' || c >= 0x80 }

// seedsIn finds the phrases among the words of the list at run. By chance one in
// sixteen has its checksum, so those count that begin and end where the signs
// between the words change, as at a quote, or else at one end, and so on.
func seedsIn(text string, run []span) (out []Finding) {
	words, gaps := make([]string, len(run)), make([]string, len(run)+1) // gaps[i] is before words[i]
	for i, w := range run {
		words[i] = strings.ToLower(text[w.s:w.e])
		if i > 0 {
			gaps[i] = strings.Trim(text[run[i-1].e:w.s], "0123456789") // the numbers of a list
		}
	}
	best := 0
	for i := range run {
		for e := i + minSeed; e <= min(i+maxSeed, len(run)); e += 3 {
			if !seedOK(words[i:e]) {
				continue
			}
			ends := 0
			if i == 0 || gaps[i] != gaps[i+1] || seedNameRE.MatchString(text[max(0, run[i-1].e-24):run[i-1].e]) {
				ends++
			}
			if e == len(run) || gaps[e] != gaps[e-1] {
				ends++
			}
			if ends > best {
				best, out = ends, nil
			}
			if ends == best {
				out = append(out, Finding{Start: run[i].s, End: run[e-1].e, Type: marker.PrivateKey, Rule: "seed-phrase", prio: 95})
			}
		}
	}
	return out
}

// seedOK reports whether ws, as many words of the list as a phrase has, have its
// checksum. Words in the order of the alphabet are a list.
func seedOK(ws []string) bool {
	bits, falls := make([]byte, 0, maxSeed*11), 0 // one bit in each
	for i, w := range ws {
		for n, b := seedNumbers()[w], 10; b >= 0; b-- {
			bits = append(bits, byte(n>>b&1))
		}
		if i > 0 && w < ws[i-1] {
			falls++
		}
	}
	key := make([]byte, len(ws)/3*4)
	for i := range len(key) * 8 {
		key[i/8] |= bits[i] << (7 - i%8)
	}
	sum := sha256.Sum256(key)
	for i, b := range bits[len(key)*8:] {
		if sum[0]>>(7-i)&1 != b {
			return false
		}
	}
	return falls > 1 && !publicSeed(ws)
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
		for i < len(text) && seedByte(text[i]) {
			i++
		}
		if i == s {
			break
		}
		ws, e = append(ws, text[s:i]), i
		for i < len(text) && isHSpace(text[i]) {
			i++
		}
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
