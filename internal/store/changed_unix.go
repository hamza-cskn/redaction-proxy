//go:build linux || darwin

package store

import (
	"io/fs"
	"syscall"
)

// ChangedOf are the times of a file.
func ChangedOf(fi fs.FileInfo) Changed {
	c := Changed{fi.ModTime(), fi.ModTime()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		c[1] = ctime(st)
	}
	return c
}
