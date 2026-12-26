package fsproj

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/detect"
)

// A URL often has the password by the name of a setting (detect.WithReferences). For a login
// to a database that is as good as the password itself, and for nothing else. Two lines say
// it then, the one that refers to the setting and the one that sets it, and neither counts
// if a sandbox wrote it: with the first alone it could send a password that the user puts in
// later to another server of theirs.

// composeRE is a compose file, by its name. What it refers to it gets from the .env beside it.
var composeRE = regexp.MustCompile(`(?i)^(?:docker-)?compose(?:[._-][a-z0-9._-]*)?\.ya?ml$`)

const envFile = ".env"

// referredBindings are the bindings that text, what the file real holds, has by the names of
// settings: its own, or for a compose file those of env, the .env beside it.
func referredBindings(real, text, env string) []binding {
	var set map[string][]string
	if composeRE.MatchString(path.Base(real)) {
		set = detect.Settings(env)
	}
	written, refs := detect.WithReferences(text, set)
	if len(refs) == 0 {
		return nil
	}
	// No host counts that hostsBySandbox wouldn't say a sandbox wrote.
	told := setOf(slices.Concat(stringHosts(text), hostsOf(detect.LoginHosts(text)), hostsOf(detect.LoginHosts(env))))
	by := map[string]detect.Reference{} // each has a word of its own
	for _, r := range refs {
		by[r.Word] = r
	}
	var out []binding
	for _, b := range inferBindings(real, written) {
		if r, ok := by[b.value]; ok && told[b.host] {
			out = append(out, binding{value: r.Value, host: b.host, port: b.port, usual: b.usual, login: true, names: strings.Join(r.Names, " ")})
		}
	}
	return out
}

// hostsOf returns the hosts of logins (detect.LoginHosts).
func hostsOf(logins []string) (hosts []string) {
	for _, l := range logins {
		_, h, _ := strings.Cut(l, "=")
		hosts = append(hosts, h)
	}
	return hosts
}

// bindingsOf are all the bindings of a workspace file with text. Those of a compose file by
// its .env are the .env's too: that one has the password.
func (p *Projector) bindingsOf(real, text string) []binding {
	out := inferBindings(real, text)
	switch base := path.Base(real); {
	case composeRE.MatchString(base):
		return append(out, referredBindings(real, text, p.withMarkers(p.realText(path.Join(path.Dir(real), envFile))))...)
	case base == envFile:
		for _, f := range p.composeBeside(real) {
			out = append(out, referredBindings(f, p.realText(f), text)...)
		}
	}
	return append(out, referredBindings(real, text, "")...)
}

// composeBeside returns the compose files beside real.
func (p *Projector) composeBeside(real string) (files []string) {
	all, err := fs.ReadDir(p.real.FS(), path.Dir(real))
	if err != nil {
		return nil // the login asks
	}
	for _, f := range all {
		if composeRE.MatchString(f.Name()) {
			files = append(files, path.Join(path.Dir(real), f.Name()))
		}
	}
	return files
}

// realText is what the workspace file real holds now, "" if it is none, or no text.
func (p *Projector) realText(real string) string {
	fi, err := p.real.Lstat(real)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > p.cfg.MaxFile {
		return ""
	}
	b, err := p.real.ReadFile(real)
	if err != nil {
		return ""
	}
	text, _, _ := readText(b)
	return text
}

// referencesBySandbox returns the references to a password of which the sandbox wrote a line,
// as the store keeps them, beside the hosts that it named: is is the text of the file real
// now, and was the one before.
func (p *Projector) referencesBySandbox(real, was, is string) (out []string) {
	var also []string
	if path.Base(real) == envFile {
		for _, f := range p.composeBeside(real) {
			also = append(also, detect.ReferredNames(p.realText(f))...)
		}
	}
	for _, l := range between(detect.ReferenceLines(was, also), detect.ReferenceLines(is, also)) {
		name, _, _ := strings.Cut(l, "=")
		out = append(out, kept(name))
	}
	return out
}

// kept is the reference to a setting as the store keeps it, which no host can be.
func kept(name string) string { return "${" + strings.ToLower(name) + "}" }
