package fsproj

import (
	"bytes"
	"net/netip"
	"path"
	"slices"
	"strings"

	"redactproxy/internal/database"
	"redactproxy/internal/detect"
)

// maxSettings is how long a file with settings is at most. Longer ones are data.
const maxSettings = 256 << 10

// databases returns the databases that the workspace's files name. The first launch tells
// the user of them, before any sandbox has written there, and it opens none.
func (p *Projector) databases() (out []database.Named) {
	for _, f := range sortedKeys(p.byReal) {
		if e := p.byReal[f]; e.kind == kindText {
			out = append(out, Databases(f, e.r0, func() string { return p.realText(path.Join(path.Dir(f), envFile)) })...)
		}
	}
	return out
}

// localSigns are what a text has one of that names this computer (database.IsLocal).
var localSigns = [][]byte{[]byte("localhost"), []byte("127."), []byte("0.0.0.0"), []byte("::"), []byte("0:0:"), []byte("host.docker.internal")}

// Databases returns the databases that the file f of a workspace names, for its user to
// be asked about: text is what the file says, and env reads the .env beside it, where a
// Compose file's settings come from. The launcher asks with it before the proxy runs.
func Databases(f string, text []byte, env func() string) (out []database.Named) {
	base := path.Base(f)
	if len(text) > maxSettings {
		return nil
	}
	var set map[string][]string
	if composeRE.MatchString(base) {
		set = detect.Settings(env())
	} else if base != envFile {
		// Only this computer's count there, and the rest is slow.
		if low := bytes.ToLower(text); !slices.ContainsFunc(localSigns, func(s []byte) bool { return bytes.Contains(low, s) }) {
			return nil
		}
	}
	for _, d := range detect.Databases(string(text), set) {
		// Code, tests and documentation name servers that don't exist. The .env has the
		// one that the project uses.
		// Below 1024 no database listens: a line for SSH's port would be a trap.
		if d.Port >= 1024 && (d.Host == database.Local || base == envFile && elsewhere(d.Host)) {
			d.File = f
			out = append(out, d)
		}
	}
	return out
}

// elsewhere reports whether host can be a server on another computer. A name without a dot is
// mostly a container's.
func elsewhere(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil || strings.Contains(host, ".")
}
