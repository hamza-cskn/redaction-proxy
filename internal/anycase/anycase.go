// Package anycase compares the names of files as the disks of macOS and of
// Windows do, which don't tell case apart. The proxy runs on Linux, in a
// container, and so does the sandbox: there CONFIG, config and conﬁg are three
// files. In the user's folder, which such a disk holds, they are one. So what
// is held back there by its name is held back under every name that is that one
// on some disk.
package anycase

import (
	"slices"
	"strings"
	"unicode"
)

// ligatures are the letters that Unicode's case folding makes several of, as
// far as these are ASCII: APFS finds "config" by "conﬁg". Those that it makes
// one of, the Kelvin sign of a k and the long s, unicode.SimpleFold knows.
var ligatures = strings.NewReplacer("ß", "ss", "ẞ", "ss", "ﬀ", "ff", "ﬁ", "fi", "ﬂ", "fl", "ﬃ", "ffi", "ﬄ", "ffl", "ﬅ", "st", "ﬆ", "st")

// Fold returns s, a name or a path, as it is compared: two are one for a disk
// that doesn't tell case apart if this is the same of both. ASCII letters are
// small in it. That é can also be written as e with an accent behind it, which
// is one name on a Mac too, it doesn't know: no name that is looked for here has
// one.
func Fold(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) < 0 {
		return strings.ToLower(s)
	}
	return strings.Map(func(r rune) rune {
		// Not unicode.ToLower: İzin and izin are two files everywhere.
		least := r
		for o := unicode.SimpleFold(r); o != r; o = unicode.SimpleFold(o) {
			least = min(least, o)
		}
		if 'A' <= least && least <= 'Z' {
			least += 'a' - 'A'
		}
		return least
	}, ligatures.Replace(s))
}

// Is reports whether c, a part of a path, is one of names on some disk: in
// another case, with the code points that HFS+ leaves out, or in one of NTFS's
// spellings (dots and spaces at the end, the name of a stream). These are the
// names that git itself refuses for .git (core.protectHFS, protectNTFS).
func Is(c string, names ...string) bool {
	c = Fold(plain(c))
	return slices.ContainsFunc(names, func(n string) bool { return c == Fold(n) })
}

// plain is a part of a path without what some disk ignores in it.
func plain(c string) string {
	c = strings.Map(func(r rune) rune {
		if r >= 0x200c && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x206a && r <= 0x206f || r == 0xfeff {
			return -1
		}
		return r
	}, c)
	if i := strings.IndexByte(c, ':'); i >= 0 {
		c = c[:i]
	}
	return strings.TrimRight(c, ". ")
}
