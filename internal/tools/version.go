package tools

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// version is a version as far as a file names it: 1.26 has two parts, 1.26.4
// has three. It is all of a project's files that reaches a Dockerfile, so it
// holds numbers, and String makes a text of them again.
type version struct {
	part  [3]int
	named int
}

// ver is a version of this program's own.
func ver(parts ...int) version {
	v := version{named: len(parts)}
	copy(v.part[:], parts)
	return v
}

// versionRE takes four digits at most: more is a date, or meant to harm.
var versionRE = regexp.MustCompile(`^[vV]?(\d{1,4})(?:\.(\d{1,4}))?(?:\.(\d{1,4}))?`)

// parseVersion reads the version a text begins with. What follows it (rc1,
// -bookworm, .RELEASE) is left out.
func parseVersion(s string) (version, bool) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil || len(s) > len(m[0]) && s[len(m[0])] >= '0' && s[len(m[0])] <= '9' {
		return version{}, false
	}
	var v version
	for _, n := range m[1:] {
		if n != "" {
			v.part[v.named], _ = strconv.Atoi(n)
			v.named++
		}
	}
	return v, true
}

func (v version) String() string {
	s := make([]string, v.named)
	for i := range s {
		s[i] = strconv.Itoa(v.part[i])
	}
	return strings.Join(s, ".")
}

// short is v with n parts at most.
func (v version) short(n int) version {
	for i := n; i < len(v.part); i++ {
		v.part[i] = 0
	}
	v.named = min(v.named, n)
	return v
}

// newest is the last version of v's line: what an image tagged 3.12 holds is
// some 3.12.x, taken for the latest there will be.
func (v version) newest() version {
	for i := v.named; i < len(v.part); i++ {
		v.part[i] = 9999
	}
	v.named = len(v.part)
	return v
}

// compare takes the parts that aren't named for zeros.
func (v version) compare(w version) int {
	return cmp.Or(cmp.Compare(v.part[0], w.part[0]), cmp.Compare(v.part[1], w.part[1]), cmp.Compare(v.part[2], w.part[2]))
}

// covers reports whether w is v or one of its line: 3.12 covers 3.12.4.
func (v version) covers(w version) bool { return w.named >= v.named && w.short(v.named) == v }

// highest is the highest of them; of 3.12 and 3.12.0 the one that names more.
func highest(vs []version) version {
	var top version
	for _, v := range vs {
		if c := v.compare(top); c > 0 || c == 0 && v.named > top.named {
			top = v
		}
	}
	return top
}

// limits are the versions a manifest allows: one of the lists, all of a list.
// None allows every version.
type limits [][]limit

type limit struct {
	op string
	v  version
}

// style is where the languages' ranges differ.
type style int

const (
	plain    style = iota // Python, Ruby, Elixir: 1.2 is 1.2.0
	npm                   // 1.2 is all of 1.2, in ">1.2" and "<=1.2" too
	composer              // "~1.2" goes up to 2, not 1.3
)

var (
	orRE    = regexp.MustCompile(`\|\|?|\bor\b`)
	rangeRE = regexp.MustCompile(`(\d\S*)\s+-\s+(\d)`)
	limitRE = regexp.MustCompile(`(>=|<=|!=|===?|~=|~>|[<>=~^])?\s*([vV]?\d[\w.*]*)`)
)

// parseLimits reads a range, as ">=3.9,<4", "^8.2 || ^8.3", "~> 3.2.0" or
// "20.x". What it doesn't understand limits nothing.
func parseLimits(s string, of style) limits {
	var ls limits
	for _, all := range orRE.Split(s, -1) {
		var l []limit
		for _, m := range limitRE.FindAllStringSubmatch(rangeRE.ReplaceAllString(all, ">=$1 <=$2"), -1) {
			if v, ok := parseVersion(m[2]); ok {
				l = append(l, limitsOf(m[1], v, of)...)
			}
		}
		if l == nil {
			return nil
		}
		ls = append(ls, l)
	}
	return ls
}

// limitsOf is one part of a range as plain comparisons.
func limitsOf(op string, v version, of style) []limit {
	upTo := func(parts int) []limit { return []limit{{">=", v}, {"<", v.next(parts)}} }
	switch op {
	case "^":
		for i := range v.named {
			if v.part[i] != 0 {
				return upTo(i + 1)
			}
		}
		return upTo(v.named)
	case "~>", "~=":
		return upTo(max(v.named-1, 1))
	case "~":
		if of == composer {
			return upTo(max(v.named-1, 1))
		}
		return upTo(min(v.named, 2))
	case ">":
		if of == npm && v.named < 3 {
			return []limit{{">=", v.next(v.named)}}
		}
	case "<=":
		if of == npm && v.named < 3 {
			return []limit{{"<", v.next(v.named)}}
		}
	case "", "==", "===":
		op = "="
	}
	return []limit{{op, v}}
}

// next is the first version after all those that share v's first parts.
func (v version) next(parts int) version {
	n := v.short(parts)
	if n.named > 0 {
		n.part[n.named-1]++
	}
	return n
}

// allow reports whether the limits let v pass.
func (ls limits) allow(v version) bool {
	return len(ls) == 0 || slices.ContainsFunc(ls, func(l []limit) bool {
		return !slices.ContainsFunc(l, func(one limit) bool { return !one.allows(v) })
	})
}

func (l limit) allows(v version) bool {
	c := v.compare(l.v)
	switch l.op {
	case ">=":
		return c >= 0
	case ">":
		return c > 0
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case "!=":
		return !l.v.covers(v)
	}
	return l.v.covers(v) // "="
}

// allows reports whether each of several manifests lets this very version pass.
func allows(all []limits, v version) bool {
	return !slices.ContainsFunc(all, func(ls limits) bool { return !ls.allow(v) })
}

// allAllow is allows for the image of a version: 3.12 is its latest patch.
func allAllow(all []limits, v version) bool { return allows(all, v.newest()) }

// ranges are the versions that a project's manifests allow, taken in from the
// nearest to the root on.
type ranges struct {
	all, near []limits // near: of those that lie nearest to the root
	depth     int
}

func (r *ranges) add(ls limits, depth int) {
	if ls == nil {
		return
	}
	if r.all == nil {
		r.depth = depth
	}
	r.all = append(r.all, ls)
	if depth == r.depth {
		r.near = append(r.near, ls)
	}
}

// full are the full versions that the limits name with one of these signs.
func (ls limits) full(ops ...string) (vs []version) {
	for _, l := range ls {
		for _, one := range l {
			if slices.Contains(ops, one.op) && one.v.named == 3 {
				vs = append(vs, one.v)
			}
		}
	}
	return vs
}
