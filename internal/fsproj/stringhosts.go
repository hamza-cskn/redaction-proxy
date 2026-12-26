package fsproj

import (
	"net/url"
	"regexp"
	"strings"
)

// The forms in which one string, or one entry of a file, has a password and its host, as
// inferBindings reads them, but for the password. It can be a placeholder of any sort here,
// with blanks in it too, or missing, and the file can have any name.
var (
	// scheme://user:password@host. What counts is any "@" that has a URL before it on its
	// line; ssh://git@host asks for none.
	atHostRE = regexp.MustCompile(`@([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])`)
	// scheme://host, where the user puts name and password in. Those of the web stand in every other
	// file, a lockfile has thousands, so they don't count.
	bareHostRE = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*)://([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]*)?(?:[^@:A-Za-z0-9.-]|$)`)
	// user:password@tcp(host:port), tcp(host:port)
	driverHostRE = regexp.MustCompile(`(?:@|\btcp[46]?)\(([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]+)?\)`)
	connServerRE = regexp.MustCompile(`(?im)(?:^|[;"'=])[ \t]*(?:host|server)=[ \t]*(` + connValue + `)`)
	machineRE    = regexp.MustCompile(`\bmachine\s+(\S+)`)
	registryRE   = regexp.MustCompile(`//([^/:\s]+)[^\s]*:_(?:authToken|password|auth)\b`)
	authsRE      = regexp.MustCompile(`"([^"]+)"\s*:\s*\{`)
	serverRE     = regexp.MustCompile(`\bserver:[ \t]*["']?([^\s,}"']+)`)
)

// stringHosts returns the hosts that text names where a password can come into one string
// with them, form by form and in the order they stand in. What it says hangs on no
// password: a host that it finds in what a sandbox wrote is the one that inferBindings
// finds there when the user has put a password in.
func stringHosts(text string) []string {
	var out []string
	add := func(h string) {
		if h != "" {
			out = append(out, strings.ToLower(h))
		}
	}
	if strings.Contains(text, "://") {
		for line := range strings.Lines(text) {
			i := strings.Index(line, "://")
			if i < 0 {
				continue
			}
			for _, m := range atHostRE.FindAllStringSubmatchIndex(line[i:], -1) {
				if !strings.HasSuffix(line[:i+m[0]], "ssh://git") {
					add(strings.Trim(line[i+m[2]:i+m[3]], "[]"))
				}
			}
			for _, m := range bareHostRE.FindAllStringSubmatch(line, -1) {
				if s := strings.ToLower(m[1]); s != "http" && s != "https" {
					add(strings.Trim(m[2], "[]"))
				}
			}
		}
	}
	if strings.Contains(text, "(") {
		for _, m := range driverHostRE.FindAllStringSubmatch(text, -1) {
			add(strings.Trim(m[1], "[]"))
		}
	}
	if low := strings.ToLower(text); strings.Contains(low, "host=") || strings.Contains(low, "server=") {
		for _, m := range connServerRE.FindAllStringSubmatchIndex(text, -1) {
			// HOST=localhost on a line of its own is a setting, and no string of pairs.
			if strings.IndexByte(`;"'=`, text[m[0]]) >= 0 || strings.HasPrefix(strings.TrimLeft(text[m[3]:], " \t"), ";") {
				add(connHost(text[m[2]:m[3]]))
			}
		}
	}
	if strings.Contains(text, "machine") {
		for _, m := range machineRE.FindAllStringSubmatch(text, -1) {
			add(m[1])
		}
	}
	if strings.Contains(text, ":_") {
		for _, m := range registryRE.FindAllStringSubmatch(text, -1) {
			add(m[1])
		}
	}
	if strings.Contains(text, `"auths"`) {
		for _, m := range authsRE.FindAllStringSubmatch(text, -1) {
			add(dockerHost(m[1]))
		}
	}
	if strings.Contains(text, "server:") {
		for _, m := range serverRE.FindAllStringSubmatch(text, -1) {
			if u, err := url.Parse(m[1]); err == nil {
				add(u.Hostname())
			}
		}
	}
	return out
}
