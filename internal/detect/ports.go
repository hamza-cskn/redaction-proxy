package detect

import (
	"slices"
	"strconv"
	"strings"
	"sync"

	"redactproxy/internal/database"
)

// The user's own computer has many servers under one name, and only the port says which of
// them a password is for.

// notTold is a port that a file has and that can't be read there: a variable, or two.
const notTold = "?"

// saidPortRE is a port that a text gives a server on the user's computer: behind one of its
// names, or as the value of a setting that says port.
var saidPortRE = re(`(?i)(?:(?:localhost|internal|\.[0-9]{1,3}|:[0-9a-f]*\])\.?:|port[a-z0-9_.\-]*[^a-z0-9]{1,12})([0-9]{1,5})`)

// Ports returns the ports that text names so, each behind a ":", in the order they stand in.
// It asks for less than LocalPorts does: it tells which ports a sandbox wrote. Each is
// written as LocalPorts writes it, without zeros in front.
func Ports(text string) (out []string) {
	for _, m := range saidPortRE.FindAllStringSubmatch(text, -1) {
		out = append(out, ":"+strings.TrimLeft(m[1], "0"))
	}
	return out
}

var portLineRE = re(`(?i)port[a-z0-9_.\-]*[ \t"']*[:=]`)

// PortSigns returns all by which LocalPorts tells a port that the text doesn't give, or that
// it gives none: its ports, and its lines that set one or name a database.
func PortSigns(text string) []string {
	out := Ports(text)
	for line := range strings.Lines(text) {
		if portLineRE.MatchString(line) || kindRE.MatchString(line) {
			out = append(out, strings.TrimRight(line, "\r\n"))
		}
	}
	return out
}

// ConnString is what says of a password that it stands in a connection string between
// semicolons. Redis' clients read none: a project that has Redis too means the other one.
const ConnString = ";"

// LocalPorts tells which port of the user's computer a text means by each password in it. It
// reads the text once, and only for a password that is for that computer.
func LocalPorts(text string) func(port, by string) string {
	named := sync.OnceValue(func() []string { return slices.Compact(slices.Sorted(slices.Values(Ports(text)))) })
	kinds := sync.OnceValue(func() (kinds []database.Kind) {
		for _, s := range kindRE.FindAllString(text, -1) {
			if k := kindOf(s); !slices.Contains(kinds, k) {
				kinds = append(kinds, k)
			}
		}
		return kinds
	})
	// port is the one that the text gives, and by the names that say which database it is.
	// Without a port it is that one's usual port, or if by says none, the one of the only
	// database that the text names and the password can be for. "" if it can't be told.
	return func(port, by string) string {
		if port != "" {
			n, err := strconv.ParseUint(port, 10, 16)
			if _, ok := slices.BinarySearch(named(), ":"+strings.TrimLeft(port, "0")); err != nil || n == 0 || !ok {
				return ""
			}
			return strconv.Itoa(int(n))
		}
		kind := kindOf(by)
		if kind == "" {
			may := kinds()
			if by == ConnString {
				may = slices.DeleteFunc(slices.Clone(may), func(k database.Kind) bool { return k == database.Redis })
			}
			if len(may) != 1 {
				return ""
			}
			kind = may[0]
		}
		return strconv.Itoa(int(kind.Port()))
	}
}

// IsDatabase reports whether a URL with this scheme is for a login that the proxy does.
func IsDatabase(scheme string) bool { return kindOf(scheme) != "" }
