package detect

import (
	"encoding/base64"
	"encoding/hex"
	"slices"

	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Decoding before detection (D-79): encoded runs are decoded up to
// maxDecodeDepth levels and scanned. If the decoded text holds a sensitive
// value, the whole encoded run is redacted.

const (
	maxDecodeDepth  = 2
	maxDecodedBytes = 1 << 20 // per scan, to bound the work
	maxCandidateLen = 1 << 16
	printCheckLen   = 1024
)

var (
	b64Cand    = re(`[A-Za-z0-9+/]{20,}={0,2}`)
	b64URLCand = re(`[A-Za-z0-9_\-]{20,}={0,2}`)
	hexCand    = re(`\b(?:[0-9a-fA-F]{2}){10,}\b`)
	pctCand    = re(`[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*`)
	escCand    = re(`(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){4,}`)
)

func (e *Engine) decoded(text string, p Profile, depth int) []Finding {
	budget := maxDecodedBytes
	var out []Finding
	// try scans dec, the decoded text[s:end]. pos, if not nil, maps an
	// offset in dec to one in text[s:end].
	try := func(s, end int, dec []byte, pos []int) {
		if len(dec) < 8 || budget <= 0 || !printable(dec) {
			return
		}
		budget -= len(dec)
		inner, _ := e.maskRegistered(string(dec))
		fs := e.scan(inner, p, depth+1)
		if strings.Contains(text[s:end], "://") {
			// A plain URL whose password holds %XX escapes is already handled
			// by the URL scanner; only other values count here.
			kept := fs[:0]
			for _, f := range fs {
				if f.Rule != "url-password" {
					kept = append(kept, f)
				}
			}
			fs = kept
		}
		if len(fs) == 0 {
			return
		}
		// A random part of a percent-encoded URL is redacted alone, as it
		// is when it isn't encoded, and so is a known value (the same part,
		// on the next pass of the taint sweep): each spans all of its value.
		// Whatever else is found takes the whole run, so an escape can't
		// split a value from its rest (the assignment rule stops at "&").
		narrow := func(f Finding) bool { return f.Rule == "secret-heavy-url" || strings.HasPrefix(f.Rule, "known-value") }
		if pos != nil && !slices.ContainsFunc(fs, func(f Finding) bool { return !narrow(f) }) {
			for _, f := range fs {
				out = append(out, Finding{Start: s + pos[f.Start], End: s + pos[f.End], Type: f.Type, Rule: "decoded/" + f.Rule, prio: f.prio})
			}
			return
		}
		best := fs[0]
		for _, f := range fs[1:] {
			if f.prio > best.prio {
				best = f
			}
		}
		out = append(out, Finding{Start: s, End: end, Type: best.Type, Rule: "decoded/" + best.Rule, prio: best.prio})
	}
	for _, m := range b64Cand.FindAllStringIndex(text, -1) {
		if dec, ok := decodeB64(text[m[0]:m[1]], base64.RawStdEncoding); ok {
			try(m[0], m[1], dec, nil)
		}
	}
	for _, m := range b64URLCand.FindAllStringIndex(text, -1) {
		c := text[m[0]:m[1]]
		if !strings.ContainsAny(c, "-_") {
			continue // already tried as standard base64
		}
		if dec, ok := decodeB64(c, base64.RawURLEncoding); ok {
			try(m[0], m[1], dec, nil)
		}
	}
	for _, m := range hexCand.FindAllStringIndex(text, -1) {
		if m[1]-m[0] > maxCandidateLen {
			continue
		}
		if dec, err := hex.DecodeString(text[m[0]:m[1]]); err == nil {
			try(m[0], m[1], dec, nil)
		}
	}
	for _, m := range pctCand.FindAllStringIndex(text, -1) {
		// Decoded leniently: a stray % stays, so broken encoding can't hide a
		// value. The legacy proxy rejected such requests instead, which locks
		// the conversation if the text stays in the history.
		c := text[m[0]:m[1]]
		if dec, pos := lenientUnescape(c); dec != c {
			try(m[0], m[1], []byte(dec), pos)
		}
	}
	for _, m := range escCand.FindAllStringIndex(text, -1) {
		if dec, ok := unescape(text[m[0]:m[1]]); ok {
			try(m[0], m[1], []byte(dec), nil)
		}
	}
	return out
}

// decodeB64 decodes a base64 candidate, checking a prefix first so large
// binary blobs (images) are rejected cheaply.
func decodeB64(c string, enc *base64.Encoding) ([]byte, bool) {
	if len(c) > maxCandidateLen {
		return nil, false
	}
	c = strings.TrimRight(c, "=")
	if len(c)%4 == 1 {
		return nil, false
	}
	if len(c) > printCheckLen {
		head, err := enc.DecodeString(c[:printCheckLen])
		if err != nil || !printable(head) {
			return nil, false
		}
	}
	dec, err := enc.DecodeString(c)
	return dec, err == nil
}

// printable reports whether b is UTF-8 text that is at least 90% printable.
func printable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	total, ok := 0, 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			ok++
		}
	}
	return total > 0 && ok*10 >= total*9
}

// lenientUnescape decodes valid %XX escapes and keeps everything else. pos
// maps each offset in the decoded text, and its length, to the offset in s.
func lenientUnescape(s string) (string, []int) {
	var b strings.Builder
	pos := make([]int, 0, len(s)+1)
	for i := 0; i < len(s); i++ {
		pos = append(pos, i)
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), append(pos, len(s))
}

// unescape decodes a run of \uXXXX and \xXX escapes.
func unescape(s string) (string, bool) {
	var b strings.Builder
	var pending rune // high surrogate waiting for its pair
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			return "", false
		}
		var n int
		switch s[i+1] {
		case 'u':
			n = 4
		case 'x':
			n = 2
		default:
			return "", false
		}
		if i+2+n > len(s) {
			return "", false
		}
		v, err := strconv.ParseUint(s[i+2:i+2+n], 16, 32)
		if err != nil {
			return "", false
		}
		r := rune(v)
		switch {
		case r >= 0xd800 && r < 0xdc00:
			pending = r
		case r >= 0xdc00 && r < 0xe000 && pending != 0:
			b.WriteRune(0x10000 + (pending-0xd800)<<10 + (r - 0xdc00))
			pending = 0
		default:
			b.WriteRune(r)
		}
		i += 2 + n
	}
	return b.String(), true
}
