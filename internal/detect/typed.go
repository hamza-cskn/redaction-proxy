package detect

import (
	"encoding/base64"
	"net/url"
	"strings"

	"redactproxy/internal/marker"
)

// What the sandbox writes to the user's own disk in clear, and what is a known value, is a
// guess or a leak. Of most values nobody can say which: an address, a host, a route, a word,
// a phone number and the beginning that all values of a format share are written by
// somebody who never read them here. A value that looks random is not: an issuer's token,
// the body of a key, a long password of no words. Only the text that was written is asked,
// and its type, which its marker names too: the sandbox has both, so the answer tells it
// nothing.

// Guessable reports whether v, a known value of type t as the sandbox wrote it, is one that
// can be written without having been read: no piece of it looks random.
func Guessable(t marker.Type, v string) bool {
	switch t {
	case marker.IP, marker.Hostname, marker.Email, marker.Phone:
		return true // they have few forms (alarm.InClear)
	}
	return !opaqueIn(v, 3)
}

// opaqueIn reports whether a piece of v looks random: a word of it, or in a word a run of
// what tokens are made of (tokenRE). What stands in base64 or behind percent signs is asked
// as the text that it is, depth times: the head of every JWT says no more than
// {"alg":"HS256","typ":"JWT"}.
func opaqueIn(v string, depth int) bool {
	if strings.Contains(v, "%") && depth > 0 {
		if dec, err := url.PathUnescape(v); err == nil && dec != v {
			return opaqueIn(dec, depth-1)
		}
	}
	for word := range strings.FieldsSeq(v) {
		runs, text := 0, false
		for run := range strings.FieldsFuncSeq(word, func(r rune) bool { return !tokenChar(r) }) {
			if runs++; len(run) < minOpaque {
				continue
			}
			if dec, ok := textInBase64(run); ok && depth > 0 {
				if text = true; opaqueIn(dec, depth-1) {
					return true
				}
			} else if randomWord(run) {
				return true
			}
		}
		// A key with other signs in it has no long run: Django's, a hash with its salt. A
		// short one is a pattern, a placeholder or a host as often ({env:API_TOKEN}).
		if !text && runs > 1 && len(word) >= minWhole && isASCII(word) && randomWord(word) {
			return true
		}
	}
	return false
}

// randomWord reports whether s, which has no blank, looks random by the measure of the rules
// (opaqueToken, whatever its signs are), or is a key in hex, with its dashes or without.
func randomWord(s string) bool {
	if hex := strings.ReplaceAll(s, "-", ""); hexRE.MatchString(hex) && entropy(hex) >= 3 {
		return true
	}
	return Random(s) && opaquePieces(s) && !pathForm(s, true) && !plainWords(s, "-_/+", 4, 8)
}

func isASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r >= 0x80 }) < 0
}

// minOpaque is the shortest run that the rules call random (randomValue), minWhole the
// shortest secret that is known by its pieces (minPartial).
const minOpaque, minWhole = 16, 24

// tokenChar reports whether r is one of tokenRE's characters.
func tokenChar(r rune) bool {
	return r < 0x80 && (isAlnum(byte(r)) || strings.ContainsRune(`+/_-!@#%^&*?~=`, r))
}

// textInBase64 returns the text that run is the base64 of, in either alphabet.
func textInBase64(run string) (string, bool) {
	raw := strings.TrimRight(run, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if dec, err := enc.DecodeString(raw); err == nil && printable(dec) && !strings.ContainsFunc(string(dec), func(r rune) bool { return r < ' ' && r != '\n' && r != '\r' && r != '\t' }) {
			return string(dec), true
		}
	}
	return "", false
}
