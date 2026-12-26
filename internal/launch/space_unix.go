//go:build linux || darwin

package launch

import (
	"path/filepath"
	"syscall"
)

// freeSpace is how many bytes this user can still write to the disk of dir,
// or of the nearest folder above it that may be looked at.
func freeSpace(dir string) (int64, bool) {
	for {
		var st syscall.Statfs_t
		if err := syscall.Statfs(dir, &st); err == nil {
			return int64(st.Bavail) * int64(st.Bsize), true
		}
		up := filepath.Dir(dir)
		if up == dir {
			return 0, false
		}
		dir = up
	}
}
