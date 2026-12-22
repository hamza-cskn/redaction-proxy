package launch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"redactproxy/internal/statedir"
)

// Stop takes down the workspace's sandbox, for one whose console is gone,
// and reports whether there was any. The agent's sessions and the state stay.
func Stop(ctx context.Context, workspace string, d Deps) (bool, error) {
	dc := docker{run: d.Run, project: projectOf(workspace)}
	out, err := dc.compose(ctx, nil, "ps", "-aq")
	if err == nil && strings.TrimSpace(out) == "" {
		return false, nil
	}
	if err == nil {
		out, err = dc.compose(ctx, nil, "down", "-t", "10")
	}
	if err != nil {
		return false, d.dockerSaid("stopping the sandbox", out, err)
	}
	return true, nil
}

// Kept is what a workspace's sandbox has kept for its next launch, which
// Reset removes.
type Kept struct {
	StateDir string
	There    bool // there is a state directory
	// Files are the copies of the user's files in it, of those the agent
	// deleted or that both sides had changed: Reset removes them too.
	Files int
}

// WhatIsKept looks at what Reset would remove. A directory that is none of
// the launcher's is an error: -state-dir was mistyped.
func WhatIsKept(workspace, stateDir string) (Kept, error) {
	k := Kept{StateDir: stateDir}
	if stateDir == "" {
		var err error
		if k.StateDir, err = StateDir(workspace); err != nil {
			return k, err
		}
	}
	entries, err := os.ReadDir(k.StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	} else if err != nil {
		return k, err
	}
	k.There = true
	if stateDir != "" && len(entries) > 0 && !statedir.Is(os.DirFS(k.StateDir), ".") &&
		!slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == savedFile || e.Name() == composeFile }) {
		return k, &Trouble{Cause: k.StateDir + " is no state directory of redactproxy's, and stays as it is", Fix: "leave -state-dir out, or name the folder that you gave launch"}
	}
	for _, sub := range []string{"trash", "conflicts"} {
		filepath.WalkDir(filepath.Join(k.StateDir, sub), func(_ string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				k.Files++
			}
			return nil
		})
	}
	return k, nil
}

// Reset removes a sandbox's containers, volumes, image and state directory:
// what was kept in marker form under a store key that is gone.
func Reset(ctx context.Context, workspace, stateDir string, d Deps) error {
	k, err := WhatIsKept(workspace, stateDir)
	if err != nil {
		return err
	}
	dc := docker{run: d.Run, project: projectOf(workspace)}
	if out, err := dc.compose(ctx, nil, "down", "-v", "-t", "5"); err != nil {
		return d.dockerSaid("removing the sandbox", out, err)
	}
	// The image the launcher built is named after the state's container ID.
	if b, err := os.ReadFile(filepath.Join(k.StateDir, statedir.IDFile)); err == nil {
		if id := strings.TrimSpace(string(b)); idRE.MatchString(id) {
			out, err := d.Run(ctx, nil, nil, "docker", "image", "rm", sandboxTag(id))
			if err != nil && !strings.Contains(strings.ToLower(string(out)), "no such image") {
				return d.dockerSaid("removing the sandbox's image", string(out), err)
			}
		}
	}
	return os.RemoveAll(k.StateDir)
}

// dockerSaid is a failed docker command outside of a launch: there is no log
// to point at, what it said last stands for it.
func (d Deps) dockerSaid(step, out string, err error) error {
	if t := d.machine().explain(out); t != nil {
		return t
	}
	return fmt.Errorf("%s failed: %s", step, clean(lastLine(out, err)))
}
