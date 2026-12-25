package gitexec

import "strings"

// sign is one sign of a pattern: a star, or the bytes that can stand there.
type sign struct {
	many bool
	set  [4]uint64
}

func (s *sign) add(from, to byte) {
	for c := int(from); c <= int(to); c++ {
		s.set[c>>6] |= 1 << (c & 63)
	}
}

func (s *sign) has(c byte) bool { return s.set[c>>6]&(1<<(c&63)) != 0 }

// fold makes a letter the same large and small.
func (s *sign) fold() {
	for c := byte('a'); c <= 'z'; c++ {
		if up := c - 'a' + 'A'; s.has(c) || s.has(up) {
			s.add(c, c)
			s.add(up, up)
		}
	}
}

// glob is a pattern as git reads it where a star goes over a slash too, in a
// pathspec and in the name of a ref (wildmatch without WM_PATHNAME). It is
// matched in one go over the name: the pattern is the sandbox's, and one with
// many stars takes a matcher that tries them all for ever.
type glob []sign

// isGlob reports whether git takes s for a pattern. A backslash makes one too.
func isGlob(s string) bool { return strings.ContainsAny(s, `*?[\`) }

// newGlob reads the pattern p, with prefix before it as it stands. With fold a
// letter is the same large and small. One that git can't read matches nothing,
// and is nil.
func newGlob(prefix, p string, fold bool) glob {
	g := glob{}
	one := func(from, to byte) sign {
		var s sign
		if s.add(from, to); fold {
			s.fold()
		}
		return s
	}
	for i := range len(prefix) {
		g = append(g, one(prefix[i], prefix[i]))
	}
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '*':
			g = append(g, sign{many: true})
		case '?':
			g = append(g, one(0, 255))
		case '[':
			s, n := class(p[i+1:], fold)
			if n < 0 {
				return nil
			}
			g = append(g, s)
			i += n
		case '\\':
			if i++; i == len(p) {
				return nil
			}
			g = append(g, one(p[i], p[i]))
		default:
			g = append(g, one(c, c))
		}
	}
	return g
}

// classes are the ones with a name, [:digit:].
var classes = map[string]func(c byte) bool{
	"alnum":  func(c byte) bool { return letter(c) || c >= '0' && c <= '9' },
	"alpha":  letter,
	"blank":  func(c byte) bool { return c == ' ' || c == '\t' },
	"cntrl":  func(c byte) bool { return c < ' ' || c == 127 },
	"digit":  func(c byte) bool { return c >= '0' && c <= '9' },
	"graph":  func(c byte) bool { return c > ' ' && c < 127 },
	"lower":  func(c byte) bool { return c >= 'a' && c <= 'z' },
	"print":  func(c byte) bool { return c >= ' ' && c < 127 },
	"punct":  func(c byte) bool { return c > ' ' && c < 127 && !letter(c) && (c < '0' || c > '9') },
	"space":  func(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' },
	"upper":  func(c byte) bool { return c >= 'A' && c <= 'Z' },
	"xdigit": func(c byte) bool { return strings.IndexByte("0123456789abcdefABCDEF", c) >= 0 },
}

func letter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// class reads the signs in square brackets, p being what stands behind the
// first of them. n is the length with the last one, -1 without that.
func class(p string, fold bool) (s sign, n int) {
	i, not := 0, false
	if p != "" && (p[0] == '!' || p[0] == '^') {
		i, not = 1, true
	}
	// A bracket that comes first is one of the signs. last is the sign before,
	// where a range can begin.
	for first, last := true, 0; ; first, i = false, i+1 {
		if i >= len(p) {
			return s, -1
		}
		c := p[i]
		if c == ']' && !first {
			break
		}
		if c == '[' && strings.HasPrefix(p[i+1:], ":") {
			if end := strings.IndexByte(p[i+2:], ']'); end < 0 {
				return s, -1
			} else if name := p[i+2 : i+2+end]; strings.HasSuffix(name, ":") {
				in := classes[name[:len(name)-1]]
				if in == nil {
					return s, -1
				}
				for c := range 256 {
					if in(byte(c)) {
						s.add(byte(c), byte(c))
					}
				}
				i, last = i+2+end, 0
				continue
			}
		}
		from := c
		if c == '-' && last != 0 && i+1 < len(p) && p[i+1] != ']' {
			i, from = i+1, byte(last)
			last = -1 // a range ends here, and none begins
		}
		if p[i] == '\\' {
			if i++; i >= len(p) {
				return s, -1
			}
			if last != -1 {
				from = p[i]
			}
		}
		// Git makes the name's letter small, and not a single one here: with fold
		// a large one stands for nothing.
		if !fold || last == -1 || p[i] < 'A' || p[i] > 'Z' {
			s.add(from, p[i])
		}
		if last == -1 {
			last = 0
		} else {
			last = int(p[i])
		}
	}
	if fold {
		s.fold()
	}
	if not {
		for i := range s.set {
			s.set[i] = ^s.set[i]
		}
	}
	return s, i + 1
}

// hole stands in a name for something hidden: any signs or none, but no slash.
const hole = -1

// matches reports whether g matches a name, given in bytes and holes. A name
// with a hole is matched only if it is so whatever the hole is, that is, if a
// star takes it; with maybe, if there is something that could be there.
func (g glob) matches(name []rune, maybe bool) bool {
	if g == nil {
		return false
	}
	at, next := make([]bool, len(g)+1), make([]bool, len(g)+1) // at[i]: the first i signs have been matched
	at[0] = true
	for i, s := range g {
		at[i+1] = at[i] && s.many
	}
	for _, c := range name {
		clear(next)
		for i, s := range g {
			switch {
			case c == hole && maybe:
				next[i] = next[i] || at[i]
				next[i+1] = next[i] && s != slash
			case at[i] && s.many:
				next[i] = true
			case at[i] && c != hole && s.has(byte(c)):
				next[i+1] = true
			}
			if next[i] && s.many { // which takes nothing as well
				next[i+1] = true
			}
		}
		if c == hole && maybe {
			next[len(g)] = next[len(g)] || at[len(g)]
		}
		at, next = next, at
	}
	return at[len(g)]
}

var slash = func() (s sign) { s.add('/', '/'); return s }()

// runes is a name without a hole.
func runes(name string) []rune {
	r := make([]rune, len(name))
	for i := range r {
		r[i] = rune(name[i])
	}
	return r
}
