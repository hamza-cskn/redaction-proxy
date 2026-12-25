package detect

import (
	"slices"
	"strings"
)

// Four numbers with dots between them are an address by their form, and in many
// places something else: a browser's version, the number of an algorithm, a
// section of a standard, a release. Where the place says which, they stay.
//
// A name and a slash before them do not say it. Java writes a host and its
// address that way (kafka/10.4.8.15), and a path has an address between its
// slashes too. Nor does a sentence about a change: "update the proxy to" goes on
// with an address.

const (
	// aProgram is what a user agent calls a program, and aRelease its version:
	// AppleWebKit/537.36, Gecko/20070322. No version of four parts, which may be
	// an address itself, and none of one: tcp/443 is a port.
	aProgram = `[A-Za-z][A-Za-z0-9_.\-]*`
	aRelease = `(?:[0-9]+\.[0-9]+(?:\.[0-9]+)?|[0-9]{8,10})(?:[A-Za-z_+\-][A-Za-z0-9_.+\-]*)?`
	// aRemark is what a user agent says about it in brackets.
	aRemark = `(?: \([^()]*\))?`
)

var (
	// programRE ends at the version of a program, agentRE at that of one behind
	// another one, and agentStartRE at that of a string's first one, behind which
	// agentRestRE goes on with another or with a remark. agentNameRE is the
	// header's name before it.
	programRE    = re(`(?:^|[^A-Za-z0-9_./\-])` + aProgram + `/$`)
	agentRE      = re(`(?:^|[^A-Za-z0-9_./\-])(` + aProgram + `)/` + aRelease + aRemark + ` ` + aProgram + `/$`)
	agentStartRE = re("[\"'`]" + aProgram + `/$`)
	agentRestRE  = re(`^[A-Za-z0-9_.+\-]*(?:` + aRemark + ` ` + aProgram + `/` + aRelease + `(?:[^0-9.]|$)| \([^()]*;)`)
	agentNameRE  = re(`(?i)user[_\-]?agent["']?[ \t]*[:=][ \t]*["']?` + aProgram + `/$`)

	// sectionRE ends at a section of a standard, maybe behind others: section
	// 4.1.2.1, sections 2.4.4 and 2.4.4.1, §3.2.1.4, rfc6749#section-4.1.2.1.
	sectionRE = re(`(?i)(?:§|(?:^|[^a-z])(?:sections?|clauses?)[ \-]|#sec-|(?:^|[^a-z0-9])rfc[0-9]{3,5}-)[ ]?(?:[0-9]+(?:\.[0-9]+)*(?:,? (?:and|or|to) |, ?|-|–|/)§?)*$`)
	// objectRE ends at the number of an algorithm or an attribute, behind the
	// word for one: urn:oid:2.5.4.42, OID_COMMON_NAME = "2.5.4.3". standardRE are
	// those of X.509: the attributes of a name, the extensions of a certificate
	// and the keys of RFC 8410. In quotes they say it themselves.
	objectRE   = re(`(?i)(?:^|[^a-z])(?:oids?|object ?identifiers?)(?:_[a-z0-9_]*|["'\])]*)[ \t]*(?:=>|:=|[:=(\[{])?[ \t]*["'(\[{]*$`)
	standardRE = re(`^(?:2\.5\.(?:4|29)\.[0-9]{1,2}|1\.3\.101\.11[0-3])$`)

	// generatorRE ends at the version of the tool that wrote a class in .NET.
	generatorRE = re(`\bGeneratedCode(?:Attribute)?\("[^"]*",[ \t]*"$`)

	// imageRE is a line up to a number in the tag of a container's image:
	// FROM hexpm/elixir:1.20.5-erlang-28.5.0.9. One in the registry's place, before
	// the name, is an address.
	imageRE = re(`(?i)^[ \t]*(?:-[ \t]+)?(?:FROM[ \t]+(?:--[^ \t]+[ \t]+)?|["']?(?:image|container)["']?[ \t]*[:=][ \t]*["']?)(?:[a-z0-9.\-]+(?::[0-9]+)?/)*[a-z0-9_.\-]+:(?:[a-z0-9_][a-z0-9_.\-]*)?$`)

	// releaseRE ends in the path of a release, and linkRE is the rest of a link in
	// Markdown whose text is the number.
	releaseRE = re("/(?:releases/(?:tag|download)|refs/tags|compare)/[^ \t\"'<>()`]*$")
	linkRE    = re("^[`*_]*\\]\\(([^ \t()]+)\\)")
	// bumpRE ends at the version that a package was raised to, or from.
	bumpRE = re("(?i)(?:^|[^a-z])bump(?:s|ed|ing)? [^ \t]+(?: from [^ \t]+)? (?:from|to) [`*\"']*$")
	// headingRE is a heading in Markdown up to a version, headingDateRE what stands
	// behind one that was released, and headingEndRE behind any. headingOtherRE is
	// another version's heading.
	headingRE      = re(`^#{1,6} \[?$`)
	headingDateRE  = re(`^\]?(?:\([^()]*\))?[ \t]*[-–—/(]?[ \t]*\(?(?:19|20)[0-9]{2}-[0-9]{2}-[0-9]{2}`)
	headingEndRE   = re(`^\]?(?:\([^()]*\))?[ \t]*$`)
	headingOtherRE = re(`^#{1,6} \[?v?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:\]|[ \t\r]|$)`)
)

// otherNumber reports whether the four numbers v, between before and after on
// their line, are no address by their place. start says that before is the line
// from its start.
func otherNumber(before, v, after string, start bool) bool {
	next := byteAt(after, 0)
	if (next == '/' || next == ':') && isDigit(byteAt(after, 1)) {
		return false // a network, or a machine's port
	}
	last := byte(0)
	if before != "" {
		last = before[len(before)-1]
	}
	switch {
	case last == '/':
		return agentVersion(before, v, after) || releaseRE.MatchString(before)
	case last != 0 && strings.IndexByte("\"'`", last) >= 0 && next == last && standardRE.MatchString(v):
		return true
	case strings.HasSuffix(before, "; rv:"): // Mozilla/5.0 (X11; en-US; rv:1.9.0.1)
		return true
	case sectionRE.MatchString(before):
		return !addressShaped(v)
	case objectRE.MatchString(before), releaseRE.MatchString(before), generatorRE.MatchString(before):
		return true
	case start && imageRE.MatchString(before):
		return true
	case bumpRE.MatchString(before):
		return !privateAddress(v)
	}
	m := linkRE.FindStringSubmatch(after)
	if m == nil {
		return false
	}
	i := strings.LastIndex(m[1], v)
	return i >= 0 && releaseRE.MatchString(m[1][:i])
}

// agentVersion reports whether v is a program's version in a user agent. The
// browsers say nothing but their first number, Chrome/120.0.0.0: that is no
// machine's address, and stays in a piece of one too.
func agentVersion(before, v, after string) bool {
	if strings.HasSuffix(v, ".0.0.0") && programRE.MatchString(before) || agentNameRE.MatchString(before) {
		return true
	}
	if privateAddress(v) {
		return false
	}
	if m := agentRE.FindStringSubmatch(before); m != nil && m[1] != "HTTP" {
		return true // "GET / HTTP/1.1 web-1/52.14.23.67" is a server's line
	}
	return agentStartRE.MatchString(before) && agentRestRE.MatchString(after)
}

// releaseHeading reports whether the four numbers text[s:e], in a line that is
// before them and after behind, are the heading of a release in a list of
// changes. A page about machines has such headings too, but no date behind
// them, and none beside them of three numbers.
func releaseHeading(text string, s, e int, before, after string) bool {
	if !headingRE.MatchString(before) {
		return false
	}
	return headingDateRE.MatchString(after) || headingEndRE.MatchString(after) && besideRelease(text, s, e)
}

// headingWindow is how far around a release's heading another is looked for, and
// headingsNear how many headings on either side. In the measured projects one is
// at most 733 bytes away, with four between.
const (
	headingWindow = 2 << 10
	headingsNear  = 8
)

// besideRelease reports whether a heading close to the line of text[s:e] is that
// of a version with two or three numbers.
func besideRelease(text string, s, e int) bool {
	above := strings.Split(text[max(0, s-headingWindow):s], "\n")
	below := strings.Split(text[e:min(len(text), e+headingWindow)], "\n")
	slices.Reverse(above)
	for _, lines := range [][]string{above, below} {
		n := 0
		for _, l := range lines[1:] { // the first is the number's own
			if n < headingsNear && strings.HasPrefix(l, "#") {
				if n++; headingOtherRE.MatchString(l) {
					return true
				}
			}
		}
	}
	return false
}

// ipWords are about a machine's address too, besides hostWords.
var ipWords = words("ip ips ipv4 cidr subnet dns nameserver gateway route remote peer listen bind via ping tcp udp allow deny")

// railsPartRE ends in the name of one of Rails' gems, whose versions have four parts.
var railsPartRE = re(`(?:^|[^A-Za-z0-9_.\-])(?:railties|action(?:cable|mailbox|mailer|pack|text|view)|active(?:job|model|record|storage|support)) $`)

// urlPathRE is a URL up to somewhere in its path, which is its group.
var urlPathRE = re("://[^/ \t\"'`]+/([^ \t\"'`]*)$")

// maybeVersion reports whether f, an address in text, may as well be a version: it is
// written like one, and nothing before it on its line says address. A comment names
// the package that it is about (activestorage 8.1.4.1), a table of what a release needs
// has a number in each row, a file has it in its name. Such a number is hidden where it
// is, and is no known value: as one it was a marker in each list of versions that a
// registry gives, and the request for that very package was held back. What that costs:
// a public address of this form, with no word for one beside it, is in clear in what
// only known values are looked for in. In a file and in an output the rule for
// addresses finds it again.
func maybeVersion(text string, f Finding) bool {
	s, e, v := f.Start, f.End, f.Value
	if f.Rule != "ipv4" || !fourParts(v) || addressShaped(v) || privateAddress(v) {
		return false
	}
	before := text[max(0, s-versionWindow):s]
	before = before[strings.LastIndexByte(before, '\n')+1:]
	after, _, _ := strings.Cut(text[e:min(len(text), e+versionWindow)], "\n")
	if blank(before) && blank(after) || strings.HasSuffix(before, "//") || strings.HasSuffix(before, "@") ||
		byteAt(after, 0) == ':' && isDigit(byteAt(after, 1)) {
		return false // a list of machines, a URL's host, a machine's port
	}
	if railsPartRE.MatchString(before) {
		return true // whatever else the comment is about: :urls_expire_in, activestorage 8.1.4.1
	}
	if m := urlPathRE.FindStringSubmatch(before); m != nil {
		before = m[1] // the setting's name is about its host
	}
	return !slices.ContainsFunc(splitIdent(before), func(w string) bool { return hostWords[w] || ipWords[w] })
}
