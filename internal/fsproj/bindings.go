package fsproj

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

// A credential that comes with its destination attached is bound to it
// silently (brief §6): it may then go to that host, in the auth position,
// and nowhere else. These are the forms recognised.
var (
	// scheme://user:password@host — git credentials, DATABASE_URL, .env.
	userinfoRE = regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@'"]*:([^\s@/'"]+)@([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])`)
	// .netrc: machine host login user password secret
	netrcRE = regexp.MustCompile(`(?m)\bmachine\s+(\S+)(?:\s+login\s+\S+)?\s+password\s+(\S+)`)
	// .npmrc: //registry.host/:_authToken=secret
	npmrcRE = regexp.MustCompile(`(?m)^//([^/:\s]+)[^\s]*:_(?:authToken|password|auth)\s*=\s*(\S+)`)
	// kubeconfig: a user's credentials (see kubeBindings).
	// A value folded over lines (a block scalar, a wrapped plain value) is
	// taken with the lines of base64 below it, as detection registers it.
	kubeCredRE = regexp.MustCompile(`(?m)^\s*(?:token|client-key-data|password):[ \t]*(?:[|>][+\-0-9]*[ \t]*\n)?\s*["']?([^\s"']+(?:[ \t]*\n[ \t]+[A-Za-z0-9+/]+={0,2}[ \t]*$)*)`)
	// docker config.json: "host": {"auth": "secret"}
	dockerRE = regexp.MustCompile(`"([^"]+)"\s*:\s*\{\s*"auth"\s*:\s*"([^"]+)"`)
)

type binding struct{ value, host string }

// inferBindings finds credentials with their destinations in a real file.
func inferBindings(real, text string) []binding {
	var out []binding
	for _, m := range userinfoRE.FindAllStringSubmatch(text, -1) {
		if v, err := url.PathUnescape(m[1]); err == nil {
			out = append(out, binding{v, strings.ToLower(strings.Trim(m[2], "[]"))})
		}
	}
	base := path.Base(real)
	if base == ".netrc" || base == "_netrc" {
		for _, m := range netrcRE.FindAllStringSubmatch(text, -1) {
			out = append(out, binding{m[2], strings.ToLower(m[1])})
		}
	}
	if base == ".npmrc" {
		for _, m := range npmrcRE.FindAllStringSubmatch(text, -1) {
			out = append(out, binding{strings.Trim(m[2], `"'`), strings.ToLower(m[1])})
		}
	}
	if strings.Contains(text, "clusters:") && strings.Contains(text, "server:") {
		out = append(out, kubeBindings(text)...)
	}
	if base == "config.json" && strings.Contains(text, `"auths"`) {
		for _, m := range dockerRE.FindAllStringSubmatch(text, -1) {
			h := m[1]
			if u, err := url.Parse(h); err == nil && u.Host != "" {
				h = u.Host
			}
			out = append(out, binding{m[2], strings.ToLower(h)})
		}
	}
	return out
}

// KubeServers returns the hosts of a kubeconfig's clusters' servers, in
// lower case and in order, each once.
func KubeServers(text string) []string {
	var out []string
	for _, b := range kubeItems(text, "clusters") {
		if u, err := url.Parse(kubeField(b, "server")); err == nil && u.Hostname() != "" {
			if h := strings.ToLower(u.Hostname()); !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	return out
}

// kubeBindings binds a kubeconfig user's credentials to the servers of the
// clusters a context pairs with that user, and to no other: in a file with
// two clusters, A's token never resolves toward B.
func kubeBindings(text string) []binding {
	servers := map[string]string{}
	for _, b := range kubeItems(text, "clusters") {
		if u, err := url.Parse(kubeField(b, "server")); err == nil && u.Hostname() != "" {
			servers[kubeField(b, "name")] = strings.ToLower(u.Hostname())
		}
	}
	creds := map[string][]string{}
	for _, b := range kubeItems(text, "users") {
		for _, m := range kubeCredRE.FindAllStringSubmatch(b, -1) {
			creds[kubeField(b, "name")] = append(creds[kubeField(b, "name")], m[1])
		}
	}
	var out []binding
	contexts := kubeItems(text, "contexts")
	if len(contexts) == 0 && len(servers) == 1 {
		// No contexts: one cluster, so whatever credentials there are go
		// with it.
		for _, host := range servers {
			for _, vs := range creds {
				for _, v := range vs {
					out = append(out, binding{v, host})
				}
			}
		}
	}
	for _, b := range contexts {
		host := servers[kubeField(b, "cluster")]
		if host == "" {
			continue
		}
		for _, v := range creds[kubeField(b, "user")] {
			out = append(out, binding{v, host})
		}
	}
	return out
}

var kubeTopRE = regexp.MustCompile(`^[A-Za-z]`)

// kubeItems returns the list items under a top-level key of a kubeconfig,
// one text block each.
func kubeItems(text, key string) []string {
	var items []string
	in, indent := false, -1
	for _, line := range strings.Split(text, "\n") {
		if kubeTopRE.MatchString(line) {
			in = strings.HasPrefix(line, key+":")
			continue
		}
		if !in {
			continue
		}
		trimmed := strings.TrimLeft(line, " ")
		if d := len(line) - len(trimmed); strings.HasPrefix(trimmed, "- ") && (indent < 0 || d == indent) {
			indent = d
			items = append(items, "")
		}
		if len(items) > 0 {
			items[len(items)-1] += line + "\n"
		}
	}
	return items
}

// kubeField is the scalar value of key in a kubeconfig item, block or flow
// style ("cluster: a" or "{cluster: a, user: b}").
func kubeField(block, key string) string {
	m := regexp.MustCompile(`(?m)(?:^|[\s{,])` + regexp.QuoteMeta(key) + `:[ \t]*["']?([^\s,}"']+)`).FindStringSubmatch(block)
	if m == nil {
		return ""
	}
	return m[1]
}

// bind binds each credential to its destination, after the file was
// redacted: only a value the detectors took for a secret is bound, so a
// placeholder ("postgres", "password") never becomes a dictionary value.
func (p *Projector) bind(real, text string) {
	BindCredentials(p.cfg.Store, p.cfg.Engine, real, text)
}

// BindCredentials binds the credentials in a credential file (name is its
// path, text its real content, already redacted once) to their
// destinations. The launcher uses it for the files it mounts.
func BindCredentials(st *store.Store, eng *detect.Engine, name, text string) {
	for _, b := range inferBindings(name, text) {
		if b.host == "" {
			continue
		}
		for _, h := range eng.KnownHits(b.value) {
			if h.Start == 0 && h.End == len(b.value) {
				st.Bind(h.ID, store.Binding{Host: b.host, Position: "auth", Ref: name})
			}
		}
	}
}
