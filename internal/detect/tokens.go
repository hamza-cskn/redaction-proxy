package detect

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/base64"
	"math"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Token efficiency, after Betterleaks (github.com/betterleaks/betterleaks,
// MIT; see cl100k/LICENSE.betterleaks): the bytes of a value per token of
// a language model's tokenizer. A tokenizer's vocabulary is made of what
// text and code are full of, so a name or a phrase takes few, long tokens
// (meta.diff.header.to-file: 24 bytes in 7) and a random value many short
// ones (a hex key of 32: about 20). Entropy can't tell the two apart: it
// counts characters, and a name has as many different ones as a key.
//
// The vocabulary is OpenAI's cl100k_base (github.com/openai/tiktoken, MIT;
// see cl100k/NOTICE), imported by tools/cl100k/update.sh. Tokens are only
// counted, with Betterleaks' counting-only byte pair merge; the split
// before it is written out by hand in place of tiktoken's regular
// expression, which needs a lookahead that Go's regexp lacks.

//go:embed cl100k/cl100k_base.tiktoken.gz
var cl100kGzip []byte

// cl100kRanks maps each token to its rank: the lower, the earlier the
// merge. It is loaded on first use (about 100,000 tokens). The data is
// embedded, so an error is a broken import: it panics, and the tests load
// it.
var cl100kRanks = sync.OnceValue(func() map[string]uint32 {
	gz, err := gzip.NewReader(bytes.NewReader(cl100kGzip))
	if err != nil {
		panic("detect: cl100k vocabulary: " + err.Error())
	}
	ranks := make(map[string]uint32, 100_256)
	sc := bufio.NewScanner(gz)
	for sc.Scan() {
		tok, rank, ok := bytes.Cut(sc.Bytes(), []byte{' '})
		b, err := base64.StdEncoding.DecodeString(string(tok))
		n, err2 := strconv.ParseUint(string(rank), 10, 32)
		if !ok || err != nil || err2 != nil {
			panic("detect: cl100k vocabulary: bad line " + strconv.Quote(sc.Text()))
		}
		ranks[string(b)] = uint32(n)
	}
	if err := sc.Err(); err != nil {
		panic("detect: cl100k vocabulary: " + err.Error())
	}
	return ranks
})

// maxTextLike is the longest value textLike judges. The merge is quadratic
// in the length of a piece, and no name or phrase is this long.
const maxTextLike = 256

// textLike reports whether v reads as text, a name or a phrase rather
// than as a random value: 2.5 bytes or more per token, Betterleaks'
// threshold. A value without a letter is not judged: every number of
// three digits is a token, so a random number reads like a word.
func textLike(v string) bool {
	if len(v) > maxTextLike || strings.IndexFunc(v, unicode.IsLetter) < 0 {
		return false
	}
	n := tokenCount(v)
	return n > 0 && 2*len(v) >= 5*n
}

// keyPart reports whether v, the value of name, is one word and a part of it no
// text: what a provider makes, behind the prefix that says what it is (secret_…,
// dp.st.prd.…). Every part of a name reads as text (user.session,
// my-client-secret), but for some that say nothing: short ones and numbers, what
// name has too (TAVILY_KEY: system-tavily-api-key), and a word for a secret in
// another language (Zugriffstoken). A constant's name is one as a whole.
func keyPart(name, v string) bool {
	if len(v) > maxTextLike || !oneWordRE.MatchString(v) || constantNameRE.MatchString(v) {
		return false
	}
	name = strings.ToLower(name)
	for part := range strings.FieldsFuncSeq(v, func(r rune) bool { return !isAlnum(byte(r)) }) {
		if len(part) <= maxShort || strings.IndexFunc(part, unicode.IsLetter) < 0 || readsAsText(part) {
			continue
		}
		lower := strings.ToLower(part)
		if !strings.Contains(name, lower) && (!lettersOnly(part) || !saysSecret(lower)) {
			return true
		}
	}
	return false
}

const maxShort = 4 // characters of a part that says nothing

// constantNameRE is the name of a constant or of an environment's variable, of two
// words and more: AWS_FOURTH_SECRET_ACCESS_KEY, __E2E_USER_PASSWORD__.
var constantNameRE = re(`^_*(?:[A-Z]+[0-9]{0,2}|[A-Z0-9]{1,4})(?:_+(?:[A-Z]+[0-9]{0,2}|[A-Z0-9]{1,4}))+_*$`)

func lettersOnly(v string) bool {
	return strings.IndexFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }) < 0
}

// oneWordRE is what keys and names are made of, and no document, list or command.
var oneWordRE = re(`^[A-Za-z0-9_.~$:+/=\-]+$`)

// tokenCount returns the number of cl100k_base tokens of text.
func tokenCount(text string) int {
	ranks := cl100kRanks()
	n := 0
	for len(text) > 0 {
		k := pieceLen(text)
		if _, ok := ranks[text[:k]]; ok {
			n++
		} else {
			n += mergedCount(text[:k], ranks)
		}
		text = text[k:]
	}
	return n
}

// pieceLen returns the length of the piece s starts with. Tokens never
// cross pieces. It is tiktoken's split for cl100k_base,
//
//	(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+
//
// one alternative after the other.
func pieceLen(s string) int {
	r, w := utf8.DecodeRuneInString(s)
	letter := func(r rune) bool { return unicode.IsLetter(r) }
	number := func(r rune) bool { return unicode.IsNumber(r) }
	other := func(r rune) bool { return !unicode.IsSpace(r) && !unicode.IsLetter(r) && !unicode.IsNumber(r) }
	// run returns the end of the run of runes from i on that is holds.
	run := func(i int, is func(rune) bool, most int) int {
		for n := 0; i < len(s) && n != most; n++ {
			r, w := utf8.DecodeRuneInString(s[i:])
			if !is(r) {
				break
			}
			i += w
		}
		return i
	}
	// A contraction: 's 't 'm 'd 're 've 'll.
	if r == '\'' && len(s) > 1 {
		switch s[1] | 0x20 {
		case 's', 't', 'm', 'd':
			return 2
		case 'r', 'v':
			if len(s) > 2 && s[2]|0x20 == 'e' {
				return 3
			}
		case 'l':
			if len(s) > 2 && s[2]|0x20 == 'l' {
				return 3
			}
		}
	}
	// Letters, maybe with the one character before them.
	i := 0
	if !letter(r) && !number(r) && r != '\r' && r != '\n' {
		i = w
	}
	if j := run(i, letter, -1); j > i {
		return j
	}
	// Up to three digits.
	if j := run(0, number, 3); j > 0 {
		return j
	}
	// Punctuation, maybe after a space, with the line ends after it.
	i = 0
	if r == ' ' {
		i = 1
	}
	if j := run(i, other, -1); j > i {
		return run(j, func(r rune) bool { return r == '\r' || r == '\n' }, -1)
	}
	// White space: up to its last line end; else all of it at the end of
	// the text, and all but its last character before a word.
	end, lineEnd, last := 0, 0, 0
	for end < len(s) {
		r, w := utf8.DecodeRuneInString(s[end:])
		if !unicode.IsSpace(r) {
			break
		}
		last = end
		end += w
		if r == '\r' || r == '\n' {
			lineEnd = end
		}
	}
	switch {
	case lineEnd > 0:
		return lineEnd
	case end < len(s) && last > 0:
		return last
	}
	return end
}

// mergedCount returns the number of tokens of piece, which is no token
// itself: bytes, merged pair by pair, the pair of the lowest rank first,
// until no pair is a token. After Betterleaks' bytePairCount.
func mergedCount(piece string, ranks map[string]uint32) int {
	// bounds[i] is where part i starts; the last is the end of the piece.
	var buf [maxTextLike + 1]int
	bounds := buf[:0]
	if len(piece) >= len(buf) {
		bounds = make([]int, 0, len(piece)+1)
	}
	for i := 0; i <= len(piece); i++ {
		bounds = append(bounds, i)
	}
	for len(bounds) > 2 {
		best, at := uint32(math.MaxUint32), -1
		for i := 0; i+2 < len(bounds); i++ {
			if rank, ok := ranks[piece[bounds[i]:bounds[i+2]]]; ok && rank < best {
				best, at = rank, i
			}
		}
		if at < 0 {
			break
		}
		bounds = append(bounds[:at+1], bounds[at+2:]...)
	}
	return len(bounds) - 1
}
