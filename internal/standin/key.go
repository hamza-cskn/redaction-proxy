package standin

import (
	"crypto/sha256"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// A key gets a key: as long as the real one and with its kinds of characters,
// because programs look at that before they start ("must be exactly 64
// hexadecimal characters"). Which values are keys is for the engine to say
// (package detect).

// KeyHead begins the stand-in of a key, in capitals if the real key has no small
// letters. It is a word that hex, base32 and base64 can all have, so a person
// or an agent sees what it is, and a text without it needs no search.
const KeyHead = store.KeyHead

// KeyMin is the length of the shortest key that gets one: with fewer characters
// behind KeyHead a stand-in could be in a text by chance.
const KeyMin = store.KeyStart

// KeyMinHex is KeyMin for a key in hex, which has fewer characters to pick from.
const KeyMinHex = 16

// KeyMax is the length of the longest: the 128 bytes that a hash takes for a key
// at most, in hex.
const KeyMax = 256

const (
	digits = "0123456789"
	small  = "abcdefghijklmnopqrstuvwxyz"
)

var capitals = strings.ToUpper(small)

var (
	smallHexRE   = regexp.MustCompile(`^[0-9a-f]+$`)
	capitalHexRE = regexp.MustCompile(`^[0-9A-F]+$`)
)

// alphabet returns the characters for the stand-in of the key body, and the kinds
// of them that it must have. Signs are left out: an escape for JSON or for a URL
// would change them, and what is written then is not found again. Of small letters
// or capitals with digits only those of base32 are taken, in case it is that.
func alphabet(body string) (chars string, kinds []string) {
	switch {
	case smallHexRE.MatchString(body):
		return digits + "abcdef", nil // of digits alone too: KeyHead has letters
	case capitalHexRE.MatchString(body):
		return digits + "ABCDEF", nil
	}
	for _, kind := range []string{small, capitals, digits} {
		if strings.ContainsAny(body, kind) {
			kinds = append(kinds, kind)
		}
	}
	chars = strings.Join(kinds, "")
	if len(kinds) == 2 && kinds[1] == digits {
		chars = kinds[0] + "234567"
	}
	return chars, kinds
}

// Key returns the stand-in of the key value with marker ID id, making and
// recording one the first time. It is made from the ID, which is a keyed hash: it
// says how long the key is and what kinds of characters it has, and nobody without
// the store's own key can tell from it whether a guess at the value is right.
func Key(st *store.Store, id, value string) (string, bool) {
	if a, ok := st.Alias(id); ok {
		return a, true
	}
	if len(value) < KeyMin || len(value) > KeyMax {
		return "", false
	}
	body := strings.TrimRight(value, "=")
	pad := value[len(body):]
	lead := ""
	if hex, ok := strings.CutPrefix(body, "0x"); ok && (smallHexRE.MatchString(hex) || capitalHexRE.MatchString(hex)) {
		lead, body = "0x", hex
	}
	chars, kinds := alphabet(body)
	if len(pad) > 2 || len(body) < KeyMin || kinds == nil && len(body) < KeyMinHex || chars == "" {
		return "", false
	}
	head := KeyHead
	if !strings.ContainsAny(body, small) && strings.ContainsAny(body, capitals) {
		head = strings.ToUpper(head)
	}
	for try := range 256 {
		rest := random(strconv.Itoa(try)+" "+id, chars, len(body)-len(head))
		if last := lastOf(len(body), pad, kinds); last != "" {
			rest = rest[:len(rest)-1] + random("last "+strconv.Itoa(try)+" "+id, last, 1)
		}
		made := head + rest
		for _, kind := range kinds {
			if !strings.ContainsAny(made, kind) {
				made = ""
			}
		}
		if made == "" {
			continue
		}
		if a, ok := st.SetAlias(id, lead+made+pad); ok {
			return a, true
		}
	}
	return "", false
}

// lastOf returns what a base64 text of n characters can end in, if it may be one
// whose last character has bits that no byte takes: strict readers want them to be
// zero.
func lastOf(n int, pad string, kinds []string) string {
	if pad == "" && len(kinds) < 3 {
		return ""
	}
	switch n % 4 {
	case 2:
		return "AQgw"
	case 3:
		return "AEIMQUYcgkosw048"
	}
	return ""
}

// random returns n of chars, picked by seed, each as likely as any other.
func random(seed, chars string, n int) string {
	out := make([]byte, 0, n)
	fair := 256 - 256%len(chars)
	for block := 0; len(out) < n; block++ {
		sum := sha256.Sum256([]byte("key stand-in " + strconv.Itoa(block) + " " + seed))
		for _, b := range sum {
			if int(b) < fair && len(out) < n {
				out = append(out, chars[int(b)%len(chars)])
			}
		}
	}
	return string(out)
}

// eachKey calls f for each beginning of a key's stand-in in s: where it starts, how
// far s goes on like it, and whether that is all of it. A program may have
// changed its case, left out the "=" at its end or put that into a URL's escapes.
func eachKey(st *store.Store, s string, f func(start, end int, alias string, whole bool)) {
	for _, head := range []string{KeyHead, strings.ToUpper(KeyHead)} {
		for at := 0; ; at++ {
			i := strings.Index(s[at:], head)
			if i < 0 {
				break
			}
			at += i
			if len(s)-at < KeyMin {
				break
			}
			start, end, alias, whole := 0, 0, "", false
			for _, a := range st.KeyAliases(s[at : at+KeyMin]) {
				body := strings.TrimRight(a, "=")
				from := at - (len(body) - len(strings.TrimPrefix(body, "0x")))
				if from < 0 {
					continue
				}
				to, all := from+common(s[from:], body), false
				if all = to-from == len(body); all {
					for range len(a) - len(body) {
						switch rest := s[to:]; {
						case strings.HasPrefix(rest, "="):
							to++
						case len(rest) > 2 && strings.EqualFold(rest[:3], "%3D"):
							to += 3
						}
					}
				}
				same := strings.HasPrefix(s[from:], body)
				if to-from >= KeyMin && (alias == "" || all && !whole || all == whole && (to > end || same)) {
					start, end, alias, whole = from, to, a, all
				}
			}
			if alias != "" {
				f(start, end, alias, whole)
			}
		}
	}
}

// common returns how many characters s and a begin with that are the same but for
// their case.
func common(s, a string) int {
	n := 0
	for n < len(s) && n < len(a) && lower(s[n]) == lower(a[n]) {
		n++
	}
	return n
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

// CutKeys returns where s has the beginning of a key's stand-in and not all of it,
// as a log shows it. It is no value, and no way back to one.
func CutKeys(st *store.Store, s string) (spans [][2]int) {
	eachKey(st, s, func(start, end int, _ string, whole bool) {
		if !whole {
			spans = append(spans, [2]int{start, end})
		}
	})
	return spans
}

var keyRE = regexp.MustCompile(`^(?:0x)?(?:` + KeyHead + `|` + strings.ToUpper(KeyHead) + `)[A-Za-z0-9]+(?:=|%3[Dd]){0,2}$`)

// keyTailRE is what a stream can end in while a key's stand-in is on its way.
var keyTailRE = regexp.MustCompile(`^(?:` + KeyHead + `|` + strings.ToUpper(KeyHead) + `)[A-Za-z0-9]*(?:=|%3[Dd]){0,2}(?:%3?)?$`)

// KeyPrefix reports whether t, the end of a text that goes on, may be the beginning
// of a key's stand-in. How long that gets it can't say.
func KeyPrefix(t string) bool {
	if t == "0" || t == "0x" {
		return true
	}
	t = strings.TrimPrefix(t, "0x")
	if len(t) < len(KeyHead) {
		return t != "" && (strings.HasPrefix(KeyHead, t) || strings.HasPrefix(strings.ToUpper(KeyHead), t))
	}
	return len(t) < KeyMax+len("%3D%3D") && keyTailRE.MatchString(t)
}

// Padded returns value, a key, with as many "=" at its end as found has, the
// stand-in of it in a text: a program may have left them out.
func Padded(found, value string) string {
	if !keyRE.MatchString(found) {
		return value
	}
	has := strings.Count(found, "=") + strings.Count(strings.ToUpper(found), "%3D")
	body := strings.TrimRight(value, "=")
	return value[:len(body)+min(has, len(value)-len(body))]
}

// spelledKey is Spelled for a key.
func spelledKey(found, value string) string {
	if value = Padded(found, value); keyRE.MatchString(found) && strings.Contains(found, "%") {
		return url.QueryEscape(value)
	}
	return value
}

// OfKey returns the stand-in of the value with marker ID id if it is a key's.
func OfKey(st *store.Store, id string) (string, bool) {
	a, ok := st.Alias(id)
	return a, ok && isKey(a)
}

// IsKey reports whether m, found in s, is the stand-in of a key there.
func IsKey(s string, m marker.Match) bool { return isKey(s[m.Start:m.End]) }

func isKey(s string) bool {
	return keyRE.MatchString(s) || laravelRE.MatchString(s) || keyRE.MatchString(strings.ToLower(s))
}
