package launch

import (
	"context"
	"path/filepath"
	"regexp"
	"slices"
)

// unseenRE is Docker Desktop on a Mac that can't find a folder which is
// there: it remembers that a folder was deleted, and when that is made again
// with another in it, the inner one can't be mounted. Trying again doesn't
// help, after three minutes neither.
var unseenRE = regexp.MustCompile(`(?i)(?:bind source path does not exist: |error while creating mount source path ')/host_mnt/`)

// showFolder has Docker Desktop look at dir anew, from the nearest folder
// above it that can be mounted down to it, which brings it back. The
// container only lists them, and nothing of that is kept.
func (d Deps) showFolder(ctx context.Context, image, dir string) bool {
	const at = "/look"
	below := []string{}
	for above := filepath.Dir(dir); above != filepath.Dir(above); above = filepath.Dir(above) {
		rel, err := filepath.Rel(above, dir)
		if err != nil {
			return false
		}
		for p := rel; p != "."; p = filepath.Dir(p) {
			below = append(below, at+"/"+filepath.ToSlash(p))
		}
		slices.Reverse(below)
		args := append([]string{"run", "--rm", "--network", "none", "--mount", bindMount(above, at, "readonly"), "--entrypoint", "/bin/ls", image, "-A", at}, below...)
		if _, err := d.Run.docker(ctx, args...); err == nil {
			return true
		}
		below = below[:0]
	}
	return false
}
