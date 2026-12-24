package fsproj

import (
	"path"

	"redactproxy/internal/database"
	"redactproxy/internal/detect"
)

// maxSettings is how long a file with settings is at most. Longer ones are data.
const maxSettings = 256 << 10

// databases returns the databases on the user's computer that the workspace's files name.
// The first launch tells the user of them, before any sandbox has written there, and it
// opens none.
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
			// Below 1024 no database listens: a line for SSH's port would be a trap.
			if d.Host == database.Local && d.Port >= 1024 {
				out = append(out, d)
			}
		}
	}
	return out
}
