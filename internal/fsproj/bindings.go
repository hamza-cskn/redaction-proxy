package fsproj

import (
	"net/url"
	"path"
	"regexp"
	"strings"

	"redactproxy/internal/marker"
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
	// kubeconfig: server URLs and the credentials beside them.
	kubeServerRE = regexp.MustCompile(`(?m)^\s*server:\s*["']?(https?://[^\s"']+)`)
	kubeCredRE   = regexp.MustCompile(`(?m)^\s*(?:token|client-key-data|password):\s*["']?([^\s"']+)`)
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
		var hosts []string
		for _, m := range kubeServerRE.FindAllStringSubmatch(text, -1) {
			if u, err := url.Parse(m[1]); err == nil && u.Hostname() != "" {
				hosts = append(hosts, strings.ToLower(u.Hostname()))
			}
		}
		for _, m := range kubeCredRE.FindAllStringSubmatch(text, -1) {
			for _, h := range hosts {
				out = append(out, binding{m[1], h})
			}
		}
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

// bind registers each credential with its destination, before the file is
// redacted: a credential a detector would miss is then known, and redacted
// too.
func (p *Projector) bind(real, text string) {
	for _, b := range inferBindings(real, text) {
		if len(b.value) < 4 || b.host == "" || strings.HasPrefix(b.value, "${") || strings.HasPrefix(b.value, "$") {
			continue // too short to be a secret, or a template
		}
		mk, err := p.cfg.Store.Register(b.value, marker.Password, origin(real))
		if err != nil {
			continue
		}
		p.cfg.Store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: b.host, Position: "auth", Ref: real})
	}
}
