package fsproj

import (
	"net/netip"
	"path"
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
		e, base := p.byReal[f], path.Base(f)
		if e.kind != kindText || len(e.r0) > maxSettings {
			continue
		}
		var set map[string][]string
		if composeRE.MatchString(base) {
			set = detect.Settings(p.realText(path.Join(path.Dir(f), envFile)))
		}
		for _, d := range detect.Databases(string(e.r0), set) {
			// Code, tests and documentation name servers that don't exist. The .env has the
			// one that the project uses.
			// Below 1024 no database listens: a line for SSH's port would be a trap.
			if d.Port >= 1024 && (d.Host == database.Local || base == envFile && elsewhere(d.Host)) {
				d.File = f
				out = append(out, d)
			}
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
