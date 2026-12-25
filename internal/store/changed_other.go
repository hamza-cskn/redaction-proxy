//go:build !linux && !darwin

package store

import "io/fs"

// ChangedOf are the times of a file.
func ChangedOf(fi fs.FileInfo) Changed { return Changed{fi.ModTime(), fi.ModTime()} }
