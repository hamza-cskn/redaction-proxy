package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"redactproxy/internal/statedir"
)

var lstat = os.Lstat // a test's disk finds a name in any case

// OnDisk is dir, an absolute path, as the file system spells it. The disks of
// macOS and Windows find a folder by its name in any case, and an accent in
// either form: ~/code/shop and ~/Code/Shop are one folder, whose sandbox must
// be one. Links stay as they are typed, and so does what can't be read.
func OnDisk(dir string) string {
	parent, name := filepath.Dir(dir), filepath.Base(dir)
	if parent == dir {
		return dir
	}
	parent = OnDisk(parent)
	typed := filepath.Join(parent, name)
	entries, err := os.ReadDir(parent)
	if err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == name }) {
		return typed
	}
	fi, err := lstat(typed)
	if err != nil {
		return typed
	}
	for _, e := range entries {
		if is, err := e.Info(); err == nil && os.SameFile(is, fi) {
			return filepath.Join(parent, e.Name())
		}
	}
	return typed
}

// projectOf is the name of the workspace's project: projectName of its path,
// unless the folder has a project under another path to it already, typed in
// another case before OnDisk was asked, or by way of a link. That one keeps
// its name, and with it its settings, approvals and sessions.
func projectOf(workspace string) string {
	workspace = OnDisk(workspace)
	name := projectName(workspace)
	home, err := os.UserHomeDir()
	if err != nil {
		return name
	}
	all := filepath.Join(home, statedir.Home)
	if _, err := os.Stat(filepath.Join(all, name)); err == nil {
		return name
	}
	// The name but for the hash of the path.
	others, _ := filepath.Glob(filepath.Join(all, name[:strings.LastIndexByte(name, '-')]+"-??????"))
	for _, dir := range others {
		if ws := workspaceOf(dir); ws != "" && same(ws, workspace) {
			return filepath.Base(dir)
		}
	}
	return name
}

// workspaceOf is the workspace that the last launch with a state directory
// was for, "" if none got far enough to say.
func workspaceOf(stateDir string) string {
	b, err := os.ReadFile(filepath.Join(stateDir, composeFile))
	if err != nil {
		return ""
	}
	var c struct {
		Services struct {
			Proxy struct{ Volumes []mount }
		}
	}
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	for _, m := range c.Services.Proxy.Volumes {
		if m.Target == realMount {
			return strings.ReplaceAll(m.Source, "$$", "$") // as Compose reads it
		}
	}
	return ""
}
