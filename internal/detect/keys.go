package detect

import (
	"regexp"
	"strings"

	"redactproxy/internal/marker"
)

var privateKeyMarkerRE = regexp.MustCompile(`-----(BEGIN|END) ((?:[A-Z0-9]+ )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|\bPuTTY-User-Key-File-\d+:`)

// privateKeys finds private keys, ported from the legacy proxy. A block with
// its matching footer is one value (D-75). An unterminated BEGIN or a PuTTY
// header runs to the end of the text, and an orphan END reaches back to the
// previous block or the start: a truncated key is redacted, never let through.
func privateKeys(text string) []Finding {
	if !strings.Contains(text, "PRIVATE KEY") && !strings.Contains(text, "PuTTY-User-Key-File-") {
		return nil
	}
	var out []Finding
	cursor := 0
	for _, m := range privateKeyMarkerRE.FindAllStringSubmatchIndex(text, -1) {
		if m[0] < cursor {
			continue
		}
		start, stop := m[0], len(text)
		if m[2] >= 0 {
			if text[m[2]:m[3]] == "BEGIN" {
				footer := "-----END " + text[m[4]:m[5]] + "-----"
				if i := strings.Index(text[m[1]:], footer); i >= 0 {
					stop = m[1] + i + len(footer)
				}
			} else {
				// Orphan END. Registered markers are masked as NUL bytes; the
				// block starts after the last one.
				start, stop = cursor, m[1]
				if i := strings.LastIndexByte(text[cursor:m[0]], 0); i >= 0 {
					start = cursor + i + 1
				}
			}
		}
		out = append(out, Finding{Start: start, End: stop, Type: marker.PrivateKey, Rule: "private-key", prio: 100})
		cursor = stop
	}
	return out
}
