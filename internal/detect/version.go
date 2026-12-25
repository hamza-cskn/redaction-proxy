package detect

import (
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"redactproxy/internal/marker"
)

// A manifest or a lock file says which version of which package a project
// needs. A version of four parts looks like an IPv4 address (click-plugins
// 1.1.1.2), one under a package's name like a password (parse-passwd:
// 1.0.0), and one behind it like an e-mail address
// (typescript-native-bridge@6.0.3-bridge.19.tsgo). Replaced, the project
// can't be installed, and as a known value 1.0.0 is replaced in every other
// file. What a value looks like does not tell: 24.12.1985 is a birthday,
// and a password, and a known address may stand behind "==" too. The
// structure of the file does.

const (
	// aPiece is a word, a number or a short hash behind a version's numbers.
	// A token is none of these: 1.0.0-ghp_… holds one, and is no version.
	aPiece = `(?:[0-9]+|[A-Za-z]{1,12}[0-9]{0,4}|[0-9a-f]{6,12})`
	// aVersion is a version of two parts or more: 7.5.5, 5.0.0-beta.25,
	// 3.0.dev0, 1.2.x, 0.0.0-use.local.
	aVersion = `v?[0-9]+(?:\.(?:[0-9]+|[x*]))+(?:[.\-+_]?` + aPiece + `(?:[.\-+_]` + aPiece + `)*)?`
	// aCompare says how a version is compared, and aRange is one version or
	// several, each maybe with that: ^9.0.3, >=2.14.1,<3.0, ^1.0 || ^2.0.
	aCompare = `(?:[~^<>=!]{1,3} ?)`
	aRange   = aCompare + `?` + aVersion + `(?:(?: ?(?:,|\|\|?) ?| (?:- )?)` + aCompare + `?` + aVersion + `)*`
	// aPackage is a package's name, and aRequired the start of a line, or of
	// a string, up to a version that a Python package needs:
	// click==, email-validator[dns]>=2.1,<.
	aPackage  = `[@A-Za-z][A-Za-z0-9_.@/\-]*`
	aRequired = `[A-Za-z][A-Za-z0-9_.\-]*(?:\[[A-Za-z0-9_,\- ]*\])?[ \t]*(?:` + aCompare + aVersion + `[ \t]*,[ \t]*)*` + aCompare
)

var (
	versionWordRE = re(`^` + aVersion + `$`)
	semverRE      = re(`^[0-9]+\.[0-9]+\.[0-9]+-` + aPiece + `(?:[.\-]` + aPiece + `)*$`)
	fourPartRE    = re(`[0-9]+(?:\.[0-9]+){3}`)
	// peersRE is what pnpm puts behind a version: (react@19.2.0)(next@16.2.10).
	peersRE = re(`\(.*\)$`)
	rangeRE = re(`^(?:[a-z]+:)?` + aRange + `$`)
	// versionPairRE is a line that gives a package (1) its version (3), as
	// YAML, JSON and TOML do: after ":" or "=" (2), maybe with the package
	// that stands in for the named one (npm:other@1.0.0), and with what
	// pnpm says about its peers in brackets.
	versionPairRE = re(`^[ \t]*["']?(` + aPackage + `)["']?[ \t]*([:=])[ \t]*["']?((?:[a-z]+:)?(?:` + aPackage + `@)?` + aRange + `)(?:\([^ \t]*\))?["']?[ \t]*,?[ \t]*(?:#.*)?$`)
	// versionKeyRE ends at a value under a name that says version
	// (version = ", "version": ", <AssemblyVersion>), maybe inside a range,
	// which NuGet writes in brackets (Version="[4.0.23.4,5.0)").
	versionKeyRE = re(`(?i)(?:version|specifier)["']?[ \t]*[:=>][ \t]*["']?(?:` + aCompare + aVersion + `[ \t]*,[ \t]*)*(?:` + aCompare + `|[\[(][ \t]*(?:` + aVersion + `?[ \t]*,[ \t]*)?)?$`)
	// versionsKeyRE is the name of a list of versions, as a registry gives it.
	versionsKeyRE = re(`(?i)versions$`)
	// upperEndRE ends at the upper end of a range, whose "<" alone says
	// nothing: "email-validator>=2.1,<", and lowerEndRE goes on after one
	// that comes first: <3.0.0.0,>=2.1.
	upperEndRE = re(`(?:^|["'])[ \t]*` + aRequired + `$`)
	lowerEndRE = re(`^,[ \t]*` + aCompare + `[0-9]`)
	// requiredRE is a line of a list of requirements: click==8.1.7, in
	// quotes or not. The version is group 1.
	requiredRE = re(`^[ \t]*["']?` + aRequired + `(` + aVersion + `)["']?[ \t]*(?:[,;\\#]|$)`)
	// requiredRestRE is a line that may stand between two of them: a
	// comment, an option (--hash=…, -r base.txt), nothing.
	requiredRestRE = re(`^[ \t]*(?:$|#|-)`)

	// dependencyKeyRE is the key of a block whose members are packages and
	// their versions, and dependencyTableRE a table's header in TOML.
	// versionTableRE is that of a table of nothing but versions.
	dependencyKeyRE   = re(`^(?:[A-Za-z_\-]*[dD]ependencies|require|require-dev|requires)$`)
	dependencyTableRE = re(`^\[{1,2}[^\]\n]*(?:[dD]ependencies|packages)["']?\]`)
	versionTableRE    = re(`^\[versions\]`)
	blockKeyRE        = re(`^["']?([A-Za-z_\-]+)["']?[ \t]*:[ \t]*\{?[ \t]*$`)
	// gemBlockRE is the head of a block of gems in Bundler's lock file.
	gemBlockRE = re(`^(?:specs:|DEPENDENCIES|CHECKSUMS)[ \t]*$`)

	// coordinateRE is a Maven artifact as Gradle names it, in quotes:
	// 'org.xerial:sqlite-jdbc:3.36.0.3'. No name starts with a digit:
	// "127.0.0.1:5432:10.0.0.5:5432" forwards a port.
	coordinateRE = re(`^["'][A-Za-z][A-Za-z0-9_\-]*(?:\.[A-Za-z][A-Za-z0-9_\-]*)+:[A-Za-z][A-Za-z0-9_.\-]*:` + aVersion + `(?::[A-Za-z][A-Za-z0-9_\-]*)?(?:@[a-z]+)?["']$`)
	// wheelRE is the file of a Python package, and sdistRE that of its
	// source, which only the hash behind it tells from a backup's.
	wheelRE     = re(`^[A-Za-z0-9][A-Za-z0-9_.]*-[0-9][A-Za-z0-9_.+]*(?:-[A-Za-z0-9_.]+){3,4}\.whl$`)
	sdistRE     = re(`^[A-Za-z0-9][A-Za-z0-9_.\-]*-[0-9][A-Za-z0-9_.+]*\.(?:tar\.gz|tar\.bz2|tgz|zip)$`)
	sdistHashRE = re(`^["']?(?:, *["']?hash["']? *[=:] *["']|#)sha256[:=]`)
	// packageAtRE is a package and its version, with the ending of a patch
	// for it: name@6.0.3-bridge.19.tsgo, name@4.16.4.patch.
	packageAtRE = re(`^[A-Za-z0-9._\-]+@[0-9]+\.[0-9]+\.[0-9]+(?:-` + aPiece + `(?:[.\-+_]` + aPiece + `)*|\.(?:patch|diff))$`)
	atNameRE    = re(`[A-Za-z0-9_.\-]@$`)
	// birthdayRE is a date, as people choose one for a password, and
	// shortDateRE one with a year of two digits, which many versions are too.
	birthdayRE  = re(`^(?:[0-3]?[0-9]\.[0-3]?[0-9]\.(?:19|20)[0-9]{2}|(?:19|20)[0-9]{2}\.[01]?[0-9]\.[0-3]?[0-9])$`)
	shortDateRE = re(`^(?:0?[1-9]|[12][0-9]|3[01])\.(?:0?[1-9]|[12][0-9]|3[01])\.[0-9]{2}$`)
	// lineNumberRE is the number a tool prints before a file's line, for
	// the agent (cat -n) or in a search (grep -n).
	lineNumberRE = re(`^[ \t]*[0-9]{1,7}(?:\t|→|:|-)`)
)

// lineWindow is how far around a finding its line is read.
const lineWindow = 1024

// versions finds in one text the places where a manifest or a lock file has
// a version. The members of its blocks are read once, for the first finding
// that asks for them.
type versions struct {
	text    string
	read    bool
	members []member
}

// member is a line of a block of packages. A line's number before it does
// not count: start is behind it.
type member struct {
	start int
	of    memberKind
}

type memberKind uint8

const (
	memberKey      memberKind = 1 << iota // under the key "dependencies:", in YAML or JSON
	memberTable                           // in the table [dependencies], in TOML
	memberVersions                        // in the table [versions], in TOML
	memberGem                             // in Bundler's lock file
	memberList                            // in a list of requirements
)

// place reports whether f is a version, or a part of one. An address, a host
// or a card's number was found by what it looks like, and is none where the
// file's structure says version. Anything else was found by the name beside it,
// or is a known value, and is none only when it is the whole version.
func (v *versions) place(f Finding) bool {
	found := v.text[f.Start:f.End]
	if len(found) > lineWindow {
		return false // no version is that long, and reading its line would cost its length
	}
	byForm := f.Type == marker.IP || f.Type == marker.Hostname || f.Type == marker.Card
	if strings.IndexByte(found, '\n') >= 0 || !byForm && strings.IndexByte(found, '.') < 0 {
		return false
	}
	at, line, whole := v.line(f.Start, f.End)
	s, e := f.Start-at, f.End-at
	if !byForm {
		if cs, ce := around(line, s, e, "._-+:@"); cs < s && quoted(line, cs, ce, coordinateRE) {
			return true // the name is the artifact's group: io.jsonwebtoken:jjwt-api:0.11.2
		}
		found = peersRE.ReplaceAllString(found, "")
		e = s + len(found)
	}
	ws, we := around(line, s, e, "._-+")
	word, before, after := line[ws:we], line[:ws], line[we:]
	switch {
	case f.Type == marker.IP:
		if v.fileVersion(line, s, e, word, after) {
			return true
		}
		if !versionWordRE.MatchString(word) {
			return false
		}
		return versionKeyRE.MatchString(before) || rangeEnd(before, after) ||
			whole && (f.Rule == "ipv4" && versionContext(line, s, e) || v.listed(line, at, ws, we)) // line is without its number
	case f.Type == marker.Hostname:
		return semverRE.MatchString(word) && versionKeyRE.MatchString(before) // 0.0.0-use.local
	case f.Type != marker.Card && (ws != s || we != e || !rangeRE.MatchString(found)), f.Type == marker.Card && !versionWordRE.MatchString(word):
		return false
	}
	return versionKeyRE.MatchString(before) || atNameRE.MatchString(before) || whole && v.pair(line, at, s, e)
}

// fileVersion reports whether the address line[s:e], in word, is the version
// of an artifact or of a package's file.
func (v *versions) fileVersion(line string, s, e int, word, after string) bool {
	if wheelRE.MatchString(word) || sdistRE.MatchString(word) && sdistHashRE.MatchString(after) {
		return true
	}
	cs, ce := around(line, s, e, "._-+:@")
	return quoted(line, cs, ce, coordinateRE)
}

// rangeEnd reports whether an address between before and after is the upper
// end of a range of versions, whose other end can be no address.
func rangeEnd(before, after string) bool {
	return upperEndRE.MatchString(before) && (strings.Contains(before, ",") || lowerEndRE.MatchString(after)) &&
		!fourPartRE.MatchString(before) && !fourPartRE.MatchString(after)
}

// listed reports whether the address line[s:e] is a version in a line of a
// list of packages: a requirement, a gem, or a package and its version.
func (v *versions) listed(line string, at, s, e int) bool {
	if m := requiredRE.FindStringSubmatchIndex(line); m != nil && e <= m[3] {
		return v.in(at, memberList)
	}
	return gemDeclRE.MatchString(line[:s]) || gemLockRE.MatchString(line) && v.in(at, memberGem) || v.pair(line, at, s, e)
}

// pair reports whether line[s:e] is the version in a line that gives a
// package its version, in a block of these. In TOML only Gradle's table of
// versions has some of four parts without a comparison.
func (v *versions) pair(line string, at, s, e int) bool {
	m := versionPairRE.FindStringSubmatchIndex(line)
	if m == nil || s < m[6] || e > m[7] {
		return false
	}
	name, version := line[m[2]:m[3]], line[m[6]:m[7]]
	if line[m[4]] == '=' {
		return packageVersion(name, version) && (v.in(at, memberVersions) || !fourParts(version) && v.in(at, memberTable))
	}
	return jsonVersion(name, version) && v.in(at, memberKey)
}

// line returns the line around text[s:e], where it starts, and whether it
// is whole: a long one is cut (lineWindow). A line's number is left out.
func (v *versions) line(s, e int) (int, string, bool) {
	from, to := max(0, s-lineWindow), min(len(v.text), e+lineWindow)
	whole, end := from == 0, to == len(v.text)
	if i := strings.LastIndexByte(v.text[from:s], '\n'); i >= 0 {
		from, whole = from+i+1, true
	}
	if i := strings.IndexByte(v.text[e:to], '\n'); i >= 0 {
		to, end = e+i, true
	}
	if whole {
		from += len(lineNumberRE.FindString(v.text[from:s]))
	}
	line := v.text[from:to]
	if to > e {
		line = strings.TrimSuffix(line, "\r")
	}
	return from, line, whole && end
}

// in reports whether the line that starts at is a member of a block.
func (v *versions) in(at int, of memberKind) bool {
	if !v.read {
		v.members, v.read = readMembers(v.text), true
	}
	i := sort.Search(len(v.members), func(i int) bool { return v.members[i].start >= at })
	return i < len(v.members) && v.members[i].start == at && v.members[i].of&of != 0
}

// readMembers returns the lines of text that are in a block of packages. In
// YAML, JSON and Bundler's lock file the block of a line is the next line
// above it that is indented less, in TOML the last table's header. A
// requirement is one of a list when another stands beside it, whose version
// can be no address.
func readMembers(text string) []member {
	type block struct {
		indent int
		of     memberKind
	}
	var ms []member
	var above []block
	var table memberKind
	required := -1 // the member that is the last requirement, with nothing but comments since
	for at := 0; at < len(text); {
		end := len(text)
		if i := strings.IndexByte(text[at:], '\n'); i >= 0 {
			end = at + i
		}
		n := len(lineNumberRE.FindString(text[at:end]))
		start, line := at+n, strings.TrimRight(text[at+n:end], " \t\r")
		at = end + 1
		if m := requiredRE.FindStringSubmatch(line); m != nil {
			ms = append(ms, member{start: start})
			if last := required; last >= 0 && (!fourParts(m[1]) || ms[last].of&memberList != 0) {
				ms[last].of |= memberList
				ms[len(ms)-1].of = memberList
			} else if !fourParts(m[1]) {
				ms[len(ms)-1].of = memberList
			}
			required = len(ms) - 1
			continue
		}
		if !requiredRestRE.MatchString(line) {
			required = -1
		}
		body := strings.TrimLeft(line, " \t")
		if body == "" || body[0] == '#' {
			continue
		}
		if body[0] == '[' {
			switch table = 0; {
			case versionTableRE.MatchString(body):
				table = memberVersions
			case dependencyTableRE.MatchString(body):
				table = memberTable
			}
			continue
		}
		indent := len(line) - len(body)
		for len(above) > 0 && above[len(above)-1].indent >= indent {
			above = above[:len(above)-1]
		}
		of := table
		if len(above) > 0 {
			of |= above[len(above)-1].of
		}
		if of != 0 {
			ms = append(ms, member{start, of})
		}
		inside := of & memberGem // what a gem needs stands below it
		if m := blockKeyRE.FindStringSubmatch(body); m != nil && dependencyKeyRE.MatchString(m[1]) {
			inside |= memberKey
		}
		if gemBlockRE.MatchString(body) {
			inside |= memberGem
		}
		above = append(above, block{indent, inside})
	}
	return ms
}

// around widens line[s:e] by the letters, digits and characters of more
// beside it.
func around(line string, s, e int, more string) (int, int) {
	in := func(c byte) bool { return isAlnum(c) || strings.IndexByte(more, c) >= 0 }
	for s > 0 && in(line[s-1]) {
		s--
	}
	for e < len(line) && in(line[e]) {
		e++
	}
	return s, e
}

// quoted reports whether line[s:e] matches p together with the character on
// both sides of it.
func quoted(line string, s, e int, p *regexp.Regexp) bool {
	return s > 0 && e < len(line) && p.MatchString(line[s-1:e+1])
}

func fourParts(v string) bool {
	return strings.Count(v, ".") == 3 && strings.Trim(v, "0123456789.") == ""
}

// packageVersion reports whether v can be the version of the package name,
// in a block of these. "Password" alone is a setting's name, a date under a
// name that has the word in it is a birthday, and a private address, or a
// number that is written like an address, stays one.
func packageVersion(name, v string) bool {
	if credentialWords[strings.ToLower(name)] || birthdayRE.MatchString(v) && secretName(name) {
		return false
	}
	return !fourParts(v) || !addressShaped(v) && !privateAddress(v)
}

// jsonVersion is packageVersion for JSON and YAML. Only Composer has
// packages with a version of four parts there, and their names have a
// vendor: "jshttp/mime-db": "1.54.0.1". Under any other an address stays
// one.
func jsonVersion(name, v string) bool {
	return packageVersion(name, v) && (!fourParts(v) || strings.Contains(name, "/"))
}

// versionOnly reports whether v, found as a secret by the name beside it,
// has a version's form and not that of a date. One line of a manifest,
// without its block, has nothing else to tell: grep passwd pnpm-lock.yaml
// prints "parse-passwd: 1.0.0". It is hidden there, and is no known value,
// which would be a marker in every file that says 1.0.0 (Engine.plain).
func versionOnly(rule, v string) bool {
	return keyRules[rule] && rangeRE.MatchString(v) && !birthdayRE.MatchString(v) && !shortDateRE.MatchString(v)
}

func privateAddress(v string) bool {
	a, err := netip.ParseAddr(v)
	return err == nil && a.IsPrivate()
}

// jsonPlace follows the objects of a JSON document from string to string.
type jsonPlace struct{ keys []string }

// step takes gap, what stands between two strings, and the object key last
// read before it: that of an object which starts right behind it, and of no
// other.
func (p *jsonPlace) step(gap, key string) {
	colon := false
	for i := 0; i < len(gap); i++ {
		switch gap[i] {
		case '{', '[':
			if !colon {
				key = ""
			}
			p.keys = append(p.keys, key)
		case '}', ']':
			p.keys = p.keys[:max(len(p.keys)-1, 0)]
		case ' ', '\t', '\r', '\n':
			continue
		}
		colon = gap[i] == ':'
	}
}

// version reports whether v, the value of key in the object p is in, is a
// version by its place: a dependency's, or under a version's key.
func (p *jsonPlace) version(key, v string) bool {
	return rangeRE.MatchString(v) && (versionKeyRE.MatchString(key+":") ||
		len(p.keys) > 0 && dependencyKeyRE.MatchString(p.keys[len(p.keys)-1]) && jsonVersion(key, v))
}

// listed reports whether v, an element of the list that p is in, is a version, as
// the list's name says: {"versions": ["4.0.0", "4.0.23.4"]}.
func (p *jsonPlace) listed(v string) bool {
	return len(p.keys) > 0 && versionsKeyRE.MatchString(p.keys[len(p.keys)-1]) && rangeRE.MatchString(v) && !holdsAddress(v)
}

// locked reports whether v, the value of key, is what NuGet's lock file says of a
// package, in the block of a framework under "dependencies": "requested": "[4.0.23.4, )",
// "resolved": "4.0.23.4".
func (p *jsonPlace) locked(key, v string) bool {
	return len(p.keys) == 4 && p.keys[1] == "dependencies" && (key == "requested" || key == "resolved") &&
		rangeRE.MatchString(strings.Trim(v, "[(, )]")) && !holdsAddress(v)
}

// holdsAddress reports whether one of v's numbers of four parts is a private network's
// address, or written as addresses are.
func holdsAddress(v string) bool {
	return slices.ContainsFunc(fourPartRE.FindAllString(v, -1), func(n string) bool { return addressShaped(n) || privateAddress(n) })
}

var (
	// majorRE is a version of one number, as a manifest may ask for one: 9, ^4, >=3.
	majorRE = re(`^` + aCompare + `?v?[0-9]{1,3}$`)
	// packageLineRE is a line that gives a package (1) such a version (3).
	packageLineRE = re(`^[ \t]*["']?(` + aPackage + `)["']?[ \t]*([:=])[ \t]*["']?(` + aCompare + `?v?[0-9]{1,3})["']?[ \t]*,?[ \t]*(?:#.*)?$`)
	// specRE is what a manifest says of a package in place of a version: where it is, or
	// which one: workspace:*, npm:other@^1.0, latest. No address with a login in it.
	specRE = re(`^(?:(?:workspace|npm|catalog|patch|file|link|portal|github):[A-Za-z0-9@._/^~*#+\-]*|latest|next|\*)$`)
)

// spareVersions marks which of fs are none in a file, and in other texts that nobody
// chose, as judge does: what the structure of a manifest or a lock file says is a
// version, or a package with its own (versions.place). That is no guess, so it holds in
// paranoid mode too. A private network's address is hidden there all the same.
func spareVersions(text string, fs []Finding) []Finding {
	v := versions{text: text}
	for i, f := range fs {
		if !privateIn(text[f.Start:f.End]) && (v.place(f) || v.major(f)) {
			fs[i].spared, fs[i].open = true, true
		}
	}
	return fs
}

// major reports whether f is a version of one number in a block of packages.
func (v *versions) major(f Finding) bool {
	if f.End-f.Start > lineWindow || !majorRE.MatchString(v.text[f.Start:f.End]) {
		return false
	}
	at, line, whole := v.line(f.Start, f.End)
	m := packageLineRE.FindStringSubmatchIndex(line)
	if !whole || m == nil || f.Start-at < m[6] || f.End-at > m[7] || credentialWords[strings.ToLower(line[m[2]:m[3]])] {
		return false
	}
	return v.in(at, map[byte]memberKind{'=': memberTable | memberVersions, ':': memberKey}[line[m[4]]])
}

// required reports whether v, the value of key in the object p is in, says which one of a
// package a project needs, in words or by one number.
func (p *jsonPlace) required(key, v string) bool {
	return len(p.keys) > 0 && dependencyKeyRE.MatchString(p.keys[len(p.keys)-1]) && !credentialWords[strings.ToLower(key)] &&
		(majorRE.MatchString(v) || specRE.MatchString(v))
}

// privateIn reports whether one of v's numbers of four parts is a private network's address.
func privateIn(v string) bool {
	return slices.ContainsFunc(fourPartRE.FindAllString(v, -1), privateAddress)
}
