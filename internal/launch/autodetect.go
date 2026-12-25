package launch

import (
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
)

// Offer is a credential file found at its standard place in the user's
// home: the launcher offers it to the user, once, as a scrubbed copy for
// the sandbox, with the hosts it names for the policy's allow list.
type Offer struct {
	Host   string   // the file, on the host
	Target string   // where the sandbox gets its copy
	Allow  []string // the hosts the file names, as allow entries
	Note   string   // what of the file is used, when not all of it
	// currentContext: a kubeconfig, of which the sandbox gets the current
	// context only (kubeCurrentContext).
	currentContext bool
}

// standardFiles are the credential files the launcher looks for, by their
// place under the home directory. Of several places of one target, the
// first that exists is taken.
var standardFiles = []struct {
	rel, target string
	hosts       func(text string) []string
}{
	{".kube/config", sandboxHome + "/.kube/config", nil},
	{".npmrc", sandboxHome + "/.npmrc", npmrcHosts},
	{".netrc", sandboxHome + "/.netrc", netrcHosts},
	{".git-credentials", sandboxHome + "/.git-credentials", urlHosts}, // git's store helper: one URL a line
	{".config/git/credentials", sandboxHome + "/.git-credentials", urlHosts},
	{".docker/config.json", sandboxHome + "/.docker/config.json", dockerHosts},
	{".aws/credentials", sandboxHome + "/.aws/credentials", awsHosts},
	{".aws/config", sandboxHome + "/.aws/config", urlHosts},
	{".config/gh/hosts.yml", sandboxHome + "/.config/gh/hosts.yml", ghHosts},
	{".m2/settings.xml", sandboxHome + "/.m2/settings.xml", mavenHosts},
	{".config/pip/pip.conf", sandboxHome + "/.config/pip/pip.conf", pipHosts},
	{".pip/pip.conf", sandboxHome + "/.config/pip/pip.conf", pipHosts},
	{"Library/Application Support/pip/pip.conf", sandboxHome + "/.config/pip/pip.conf", pipHosts},
	{".nuget/NuGet/NuGet.Config", sandboxHome + "/.nuget/NuGet/NuGet.Config", nugetHosts},
	{".config/NuGet/NuGet.Config", sandboxHome + "/.nuget/NuGet/NuGet.Config", nugetHosts},
	{".ssh/known_hosts", knownHostsFile, nil},
}

// Detect returns the credential files in home. It reads them for the hosts
// they name and keeps nothing else of them. A file it can't use safely is
// left out, with a line in log saying why.
func Detect(home string, log io.Writer) []Offer {
	var out []Offer
	for _, f := range standardFiles {
		if slices.ContainsFunc(out, func(o Offer) bool { return o.Target == f.target }) {
			continue
		}
		p := filepath.Join(home, filepath.FromSlash(f.rel))
		// Stat first: opening a FIFO would block.
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		o := Offer{Host: p, Target: f.target}
		switch {
		case f.target == knownHostsFile:
			if !knownHostsOK(b) {
				fmt.Fprintf(log, "~/%s is not offered to the sandbox: not every line is a host key line\n", f.rel)
				continue
			}
		case f.hosts == nil: // the kubeconfig
			_, name, server, ok := kubeCurrentContext(b)
			if !ok {
				fmt.Fprintf(log, "~/%s is not offered to the sandbox: its current context can't be told from the others; "+
					"mount a file with that context only (-mount)\n", f.rel)
				continue
			}
			o.currentContext, o.Note = true, fmt.Sprintf("the current context %q only", name)
			o.Allow = urlHosts(server)
		default:
			if o.Allow = f.hosts(string(b)); f.rel == ".docker/config.json" && len(o.Allow) == 0 {
				continue // no login in it: the credentials are in a helper's store
			}
		}
		out = append(out, o)
	}
	return out
}

// allowEntry is host and port as a policy allow entry, "" for what the
// policy can't name or the proxy can't reach: an entry without a port
// covers 80 and 443.
func allowEntry(host, port string) string {
	host = netutil.NormHost(host)
	if a, err := netip.ParseAddr(host); host == "localhost" || err == nil && (a.IsLoopback() || a.Is6()) {
		return ""
	}
	if port != "" && port != "443" && port != "80" {
		host += ":" + port
	}
	if _, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{host}}); err != nil {
		return ""
	}
	return host
}

// hostEntry is the allow entry of "host" or "host:port".
func hostEntry(s string) string {
	u, err := url.Parse("//" + s)
	if err != nil {
		return ""
	}
	return allowEntry(u.Hostname(), u.Port())
}

func addHost(out []string, e string) []string {
	if e == "" || slices.Contains(out, e) {
		return out
	}
	return append(out, e)
}

var urlRE = regexp.MustCompile(`https?://[^\s"'<>]+`)

// urlHosts are the hosts of the http and https URLs in text.
func urlHosts(text string) []string {
	var out []string
	for _, m := range urlRE.FindAllString(text, -1) {
		if u, err := url.Parse(m); err == nil {
			out = addHost(out, allowEntry(u.Hostname(), u.Port()))
		}
	}
	return out
}

// matchHosts adds the first group of each match of re, a host with or
// without a port.
func matchHosts(out []string, re *regexp.Regexp, text string) []string {
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		out = addHost(out, hostEntry(m[1]))
	}
	return out
}

var (
	npmrcAuthRE   = regexp.MustCompile(`(?m)^\s*//([^/\s]+)/`) // //registry.example/:_authToken=…
	netrcRE       = regexp.MustCompile(`(?m)(?:^|\s)machine\s+(\S+)`)
	ghHostRE      = regexp.MustCompile(`(?m)^([A-Za-z0-9.-]+):\s*$`)
	mavenURLRE    = regexp.MustCompile(`<url>\s*(https?://[^<\s]+)`)
	pipTrustedRE  = regexp.MustCompile(`(?m)^\s*trusted-host\s*[=:]\s*(\S+)`)
	nugetSourceRE = regexp.MustCompile(`value\s*=\s*"(https?://[^"]+)"`)
)

func npmrcHosts(text string) []string { return matchHosts(urlHosts(text), npmrcAuthRE, text) }
func netrcHosts(text string) []string { return matchHosts(nil, netrcRE, text) }
func pipHosts(text string) []string   { return matchHosts(urlHosts(text), pipTrustedRE, text) }

// awsHosts: a key in the shared credentials file is for AWS's services,
// whose hosts the file doesn't name. Requests there are signed with it
// (egress, sigv4.go).
func awsHosts(text string) []string {
	return addHost(urlHosts(text), allowEntry("*.amazonaws.com", ""))
}

// ghHosts: gh talks to github.com's API on another name.
func ghHosts(text string) []string {
	out := matchHosts(nil, ghHostRE, text)
	if slices.Contains(out, "github.com") {
		out = addHost(out, "api.github.com")
	}
	return out
}

// mavenHosts and nugetHosts take the repositories' URLs only: the files'
// XML namespaces are URLs too.
func mavenHosts(text string) []string { return matchURLs(mavenURLRE, text) }
func nugetHosts(text string) []string { return matchURLs(nugetSourceRE, text) }

// matchURLs are the hosts of the URLs that are the first group of re's
// matches.
func matchURLs(re *regexp.Regexp, text string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		for _, h := range urlHosts(m[1]) {
			out = addHost(out, h)
		}
	}
	return out
}

// dockerHosts are the registries a Docker configuration holds a login for.
func dockerHosts(text string) []string {
	var cfg struct {
		Auths map[string]struct {
			Auth          string `json:"auth"`
			IdentityToken string `json:"identitytoken"`
		} `json:"auths"`
	}
	if json.Unmarshal([]byte(text), &cfg) != nil {
		return nil
	}
	var out []string
	for name, a := range cfg.Auths {
		if a.Auth == "" && a.IdentityToken == "" {
			continue
		}
		if strings.Contains(name, "://") {
			out = append(out, urlHosts(name)...)
		} else {
			host, _, _ := strings.Cut(name, "/")
			out = append(out, hostEntry(host))
		}
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(h string) bool { return h == "" })
}

// knownHostsOK reports whether knownHostsCopy will take the file.
func knownHostsOK(b []byte) bool {
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if _, hosts, _, _, _, err := ssh.ParseKnownHosts([]byte(line)); err != nil || len(hosts) == 0 {
			return false
		}
		n++
	}
	return n > 0
}

// kubeItem is one entry of a kubeconfig's list, as its lines.
type kubeItem struct {
	indent int // of its "- "
	lines  []string
}

// field is the value of the item's own key ("name"), not of one nested
// deeper.
func (it kubeItem) field(key string) string {
	for i, line := range it.lines {
		if i == 0 {
			line = strings.Replace(line, "- ", "  ", 1)
		}
		if v, ok := strings.CutPrefix(line, strings.Repeat(" ", it.indent+2)+key+":"); ok {
			return kubeScalar(v)
		}
	}
	return ""
}

// nested is the value of the first key nested in the item ("server" in
// "cluster:").
func (it kubeItem) nested(key string) string {
	for _, line := range it.lines {
		t := strings.TrimLeft(line, " ")
		if v, ok := strings.CutPrefix(t, key+":"); ok && len(line)-len(t) > it.indent+2 {
			return kubeScalar(v)
		}
	}
	return ""
}

func kubeScalar(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return v
}

// kubeCurrentContext returns a kubeconfig with the current context of b
// only, its cluster and its user as they are written in b, and the
// context's name and the cluster's server. The other clusters, users and
// contexts of the file never leave the host. ok is false for a file whose
// current context, cluster and user can't be told apart with certainty
// (JSON or flow style, several documents, a name that is there twice):
// nothing of such a file is used.
func kubeCurrentContext(b []byte) (out []byte, name, server string, ok bool) {
	sections := map[string][]string{}
	current, cur := "", ""
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		switch {
		case strings.ContainsRune(line, '\t') || strings.HasPrefix(line, "---") && len(sections) > 0:
			return nil, "", "", false
		case line == "" || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "#"):
		case line[0] != ' ' && line[0] != '-':
			k, v, found := strings.Cut(line, ":")
			if _, dup := sections[k]; !found || dup {
				return nil, "", "", false
			}
			cur, sections[k] = k, []string{}
			switch k {
			case "current-context":
				current = strings.TrimSpace(v)
			case "clusters", "contexts", "users":
				if strings.TrimSpace(v) != "" {
					return nil, "", "", false // flow style
				}
			}
		default:
			sections[cur] = append(sections[cur], line)
		}
	}
	name = kubeScalar(current)
	// find returns the one item of a list with the given name.
	find := func(section, name string) (kubeItem, bool) {
		var items []kubeItem
		for _, line := range sections[section] {
			t := strings.TrimLeft(line, " ")
			d := len(line) - len(t)
			switch {
			case strings.HasPrefix(t, "- ") && (len(items) == 0 || d == items[0].indent):
				items = append(items, kubeItem{indent: d})
			case len(items) == 0:
				return kubeItem{}, false
			}
			items[len(items)-1].lines = append(items[len(items)-1].lines, line)
		}
		var found []kubeItem
		for _, it := range items {
			if it.field("name") == name {
				found = append(found, it)
			}
		}
		if name == "" || len(found) != 1 {
			return kubeItem{}, false
		}
		return found[0], true
	}
	ctx, ok := find("contexts", name)
	if !ok {
		return nil, "", "", false
	}
	cluster, ok := find("clusters", ctx.nested("cluster"))
	if !ok || cluster.nested("server") == "" {
		return nil, "", "", false
	}
	user, ok := find("users", ctx.nested("user"))
	if !ok {
		return nil, "", "", false
	}
	text := "apiVersion: v1\nkind: Config\n"
	for _, s := range []struct {
		key  string
		item kubeItem
	}{{"clusters", cluster}, {"contexts", ctx}, {"users", user}} {
		text += s.key + ":\n" + strings.Join(s.item.lines, "\n") + "\n"
	}
	return []byte(text + "current-context: " + current + "\n"), name, cluster.nested("server"), true
}
