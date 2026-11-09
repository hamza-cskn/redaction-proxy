package detect

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Declared secrets (D-64) follow the legacy proxy's user-defined secrets
// rules: exact, case-sensitive literals, whitespace kept, at most 1024
// entries of 4096 bytes. Empty and whitespace-only entries, single ASCII
// characters and the marker namespace are rejected.

// ErrDeclared never contains an entry, so it is safe to log.
var ErrDeclared = errors.New("declared secrets must be nonempty literal strings, not single-character ASCII entries " +
	"(maximum 1024 entries, 4096 bytes each; the marker prefix __redacted_ is reserved)")

// ValidateDeclared checks and deduplicates entries, keeping their order. It
// also returns the indexes of entries shorter than five characters, which
// match widely and deserve a warning (the index only, never the value).
func ValidateDeclared(values []string) (out []string, short []int, err error) {
	if len(values) > 1024 {
		return nil, nil, ErrDeclared
	}
	seen := map[string]bool{}
	for i, v := range values {
		if strings.TrimSpace(v) == "" || len(v) > 4096 || !utf8.ValidString(v) ||
			(len(v) == 1 && v[0] <= 127) || strings.Contains(v, "__redacted_") {
			return nil, nil, ErrDeclared
		}
		if utf8.RuneCountInString(v) < 5 {
			short = append(short, i)
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out, short, nil
}
