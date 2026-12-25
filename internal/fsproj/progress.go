package fsproj

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ProgressFile, in the state directory, says how far the first projection
// is. The launcher waits for that as long as the file changes.
const ProgressFile = "progress"

// sayEvery is how often step writes.
var sayEvery = time.Second

// step says that done of the of files of a pass over the tree (%s in pass)
// are through: once a second, as it is called for every file, and at the end.
// Every pass before the sandbox starts calls it: the launcher gives up on a
// silent one.
func (p *Projector) step(pass string, done, of int) {
	if p.cfg.State == "" || done < of && time.Since(p.said) < sayEvery {
		return
	}
	p.said = time.Now()
	tree := p.cfg.Name
	if tree == "" {
		tree = "the workspace"
	}
	text := fmt.Sprintf(pass+": %d of %d files\n", tree, done, of)
	if err := os.WriteFile(filepath.Join(p.cfg.State, ProgressFile), []byte(text), 0o600); err != nil {
		p.cfg.Log.Error("progress not written", "err", err) // the launcher may give up on it
	}
}
