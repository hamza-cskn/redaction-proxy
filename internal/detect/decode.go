package detect

import (
	"encoding/base64"
	"encoding/hex"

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
	try := func(s, end int, dec []byte) {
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
		best := fs[0]
		for _, f := range fs[1:] {
			if f.prio > best.prio {
				best = f
			}
		}
		out = append(out, Finding{Start: s, End: end, Type: best.Type, Rule: "decoded/" + best.Rule, prio: best.prio})
	}
	wrappedEnd := 0
	for _, m := range b64Cand.FindAllStringIndex(text, -1) {
		// A run wrapped over lines is tried as one value too, once: not
		// again from each of its lines.
		if m[0] >= wrappedEnd {
			ends, joined := wrappedB64(text, m[0], m[1])
			// Without its last line as well: a word that ends the text
			// around it (a here-document's EOF) reads as one more line.
			for i := len(ends) - 1; i >= 0 && i >= len(ends)-2; i-- {
				wrappedEnd = max(wrappedEnd, ends[i].end)
				n := len(out)
				if dec, ok := decodeB64(joined[:ends[i].n], base64.RawStdEncoding); ok {
					try(m[0], ends[i].end, dec)
				}
				if len(out) > n {
					break
				}
			}
		}
		if dec, ok := decodeB64(text[m[0]:m[1]], base64.RawStdEncoding); ok {
			try(m[0], m[1], dec)
		}
	}
	for _, m := range b64URLCand.FindAllStringIndex(text, -1) {
		c := text[m[0]:m[1]]
		if !strings.ContainsAny(c, "-_") {
			continue // already tried as standard base64
		}
		if dec, ok := decodeB64(c, base64.RawURLEncoding); ok {
			try(m[0], m[1], dec)
		}
	}
	for _, m := range hexCand.FindAllStringIndex(text, -1) {
		if m[1]-m[0] > maxCandidateLen {
			continue
		}
		if dec, err := hex.DecodeString(text[m[0]:m[1]]); err == nil {
			try(m[0], m[1], dec)
		}
	}
	for _, m := range pctCand.FindAllStringIndex(text, -1) {
		// Decoded leniently: a stray % stays, so broken encoding can't hide a
		// value. The legacy proxy rejected such requests instead, which locks
		// the conversation if the text stays in the history.
		c := text[m[0]:m[1]]
		if dec := lenientUnescape(c); dec != c {
			try(m[0], m[1], []byte(dec))
		}
	}
	for _, m := range escCand.FindAllStringIndex(text, -1) {
		if dec, ok := unescape(text[m[0]:m[1]]); ok {
			try(m[0], m[1], []byte(dec))
		}
	}
	return out
}

// wrapEnd is where a wrapped base64 run ends after one of its
// continuation lines: end in the text, n in the joined run.
type wrapEnd struct{ end, n int }

// wrappedB64 returns the base64 run that starts at text[s:e] and goes on
// over the lines below, joined, when text[s:e] ends its line and each
// line below is base64 and nothing else, indented or not: a YAML block
// or wrapped plain value, the output of base64. ends has an entry for
// each continuation line. The lines are wrapped at one width: none is
// longer than the first (than the second, when the first starts after
// its key), and a shorter one below the first, or a padded one, is the
// last. Values of their own, one per line, rarely
// read so.
func wrappedB64(text string, s, e int) (ends []wrapEnd, joined string) {
	var b strings.Builder
	b.WriteString(text[s:e])
	width, last := e-s, false
	for i := e; !last && !strings.HasSuffix(b.String(), "=") && b.Len() <= maxCandidateLen; {
		// The rest of this line is blank, and the next line is base64.
		for i < len(text) && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r') {
			i++
		}
		if i >= len(text) || text[i] != '\n' {
			break
		}
		i++
		for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		j := i
		for j < len(text) && (isAlnum(text[j]) || text[j] == '+' || text[j] == '/') {
			j++
		}
		k := j
		for k < len(text) && k < j+2 && text[k] == '=' {
			k++
		}
		if rest := strings.TrimLeft(text[k:], " \t\r"); j == i || rest != "" && rest[0] != '\n' {
			break
		}
		if len(ends) == 0 && k-i > width {
			// Only a first line that starts after other text (its key)
			// is shorter than the rest.
			if strings.TrimLeft(text[strings.LastIndexByte(text[:s], '\n')+1:s], " \t") == "" {
				break
			}
			width = k - i
		}
		if k-i > width {
			break
		}
		last = k-i < width
		b.WriteString(text[i:k])
		ends = append(ends, wrapEnd{k, b.Len()})
		i = k
	}
	return ends, b.String()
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

// lenientUnescape decodes valid %XX escapes and keeps everything else.
func lenientUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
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
