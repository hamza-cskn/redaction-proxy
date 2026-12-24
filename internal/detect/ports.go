package detect

import (
	"slices"
	"strconv"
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
// It asks for less than LocalPorts does: it tells which ports a sandbox wrote.
func Ports(text string) (out []string) {
	for _, m := range saidPortRE.FindAllStringSubmatch(text, -1) {
		out = append(out, ":"+m[1])
	}
	return out
}

// LocalPorts tells which port of the user's computer a text means by each password in it. It
// reads the text once, and only for a password that is for that computer.
func LocalPorts(text string) func(port, by string) string {
	named := sync.OnceValue(func() []string { return slices.Compact(slices.Sorted(slices.Values(Ports(text)))) })
	only := sync.OnceValue(func() (kind database.Kind) {
		for _, s := range kindRE.FindAllString(text, -1) {
			if k := kindOf(s); kind != "" && k != kind {
				return ""
			} else {
				kind = k
			}
		}
		return kind
	})
	// port is the one that the text gives, and by the names that say which database it is.
	// Without a port it is that one's usual port, or if by says none, the one of the only
	// database that the text names. "" if it can't be told.
	return func(port, by string) string {
		if port != "" {
			n, err := strconv.ParseUint(port, 10, 16)
			if _, ok := slices.BinarySearch(named(), ":"+port); err != nil || n == 0 || !ok {
				return ""
			}
			return strconv.Itoa(int(n))
		}
		kind := kindOf(by)
		if kind == "" {
			kind = only()
		}
		if kind == "" {
			return ""
		}
		return strconv.Itoa(int(kind.Port()))
	}
}

// IsDatabase reports whether a URL with this scheme is for a login that the proxy does.
func IsDatabase(scheme string) bool { return kindOf(scheme) != "" }
