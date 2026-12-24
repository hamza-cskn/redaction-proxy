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
	"redactproxy/internal/store"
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
		if state, err := StateDir(workspace); err == nil {
			dc.outlived(ctx, state)
		}
		out, err = dc.takeDown(ctx, "-t", "10")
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
	// Shut is why the store in it can't be opened. What only that knows, a
	// value that the agent put where no rule finds it, is lost with it then.
	Shut error
}

// WhatIsKept looks at what Reset would remove. A directory that is none of
// the launcher's is an error: -state-dir was mistyped.
func WhatIsKept(workspace, stateDir string, d Deps) (Kept, error) {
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
	_, _, k.Shut = openKept(k.StateDir, d)
	return k, nil
}

// storeFile is the store in a state directory.
const storeFile = "store.bin"

// openKept opens it, and returns its key; nil if there is none.
func openKept(dir string, d Deps) (*store.Store, []byte, error) {
	file := filepath.Join(dir, storeFile)
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	key, err := keptKey(d.Getenv, d.Keys)
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(file, key, "reset")
	return st, key, err
}

// Reset removes a sandbox's containers, volumes, image and state directory:
// what was kept in marker form under a store key that is gone. The values that
// the agent put where no rule finds them stay, in a new store: only the old one
// knew them there, and the next sandbox would read them. So do the servers that a
// sandbox named, which the next launch would take for the user's. Reset returns how
// many values these are, none if they go too (forget) or the store can't be opened.
func Reset(ctx context.Context, workspace, stateDir string, forget bool, d Deps) (int, error) {
	k, err := WhatIsKept(workspace, stateDir, d)
	if err != nil {
		return 0, err
	}
	dc := docker{run: d.Run, project: projectOf(workspace)}
	if out, err := dc.takeDown(ctx, "-v", "-t", "5"); err != nil {
		return 0, d.dockerSaid("removing the sandbox", out, err)
	}
	// The image the launcher built is named after the state's container ID.
	if b, err := os.ReadFile(filepath.Join(k.StateDir, statedir.IDFile)); err == nil {
		if id := strings.TrimSpace(string(b)); idRE.MatchString(id) {
			out, err := d.Run(ctx, nil, nil, "docker", "image", "rm", sandboxTag(id))
			if err != nil && !strings.Contains(strings.ToLower(string(out)), "no such image") {
				return 0, d.dockerSaid("removing the sandbox's image", string(out), err)
			}
		}
	}
	if s, err := readSaved(k.StateDir); err == nil {
		d.dropTools(ctx, s.Tools, nil)
	}
	// Opened only now that the sandbox is down: it has all that the agent did.
	if old, key, err := openKept(k.StateDir, d); err == nil && old != nil && (old.Carried() > 0 || old.HostsInDoubt()) && !forget {
		return leaveMoved(k.StateDir, old, key)
	}
	return 0, os.RemoveAll(k.StateDir)
}

// leaveMoved empties the state directory dir, but for a store with what only old
// knows, and the file that says which folder it is for (workspaceOf). The new
// store takes the old one's place at the end: whatever stops this, one of them is
// there.
func leaveMoved(dir string, old *store.Store, key []byte) (int, error) {
	next := filepath.Join(dir, "store.next")
	if err := os.RemoveAll(next); err != nil {
		return 0, err
	}
	st, err := store.Open(next, key, "reset")
	if err != nil {
		return 0, err
	}
	n := st.Carry(old)
	if err := st.Flush(); err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		if slices.Contains([]string{storeFile, filepath.Base(next), composeFile}, e.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return 0, err
		}
	}
	return n, os.Rename(next, filepath.Join(dir, storeFile))
}

// dockerSaid is a failed docker command outside of a launch: there is no log
// to point at, what it said last stands for it.
func (d Deps) dockerSaid(step, out string, err error) error {
	if t := d.machine().explain(out); t != nil {
		return t
	}
	return fmt.Errorf("%s failed: %s", step, clean(lastLine(out, err)))
}
