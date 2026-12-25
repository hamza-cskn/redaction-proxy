package statedir

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Write writes a file of the state beside its place, and renames it. A full
// disk, or a computer that goes off, leaves the file that was there: one that
// is cut short is in the way of every later start.
func Write(file string, b []byte, mode fs.FileMode) error {
	return write(file, b, mode, os.Rename)
}

// WriteNew is Write for a file that is made once. Of two starts at a time one
// makes it; the other's error is fs.ErrExist, and it never sees half of it.
func WriteNew(file string, b []byte, mode fs.FileMode) error {
	return write(file, b, mode, func(tmp, file string) error {
		err := os.Link(tmp, file)
		if err == nil || errors.Is(err, fs.ErrExist) {
			return err
		}
		// A disk that has no hard links.
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		f.Close()
		return os.Rename(tmp, file)
	})
}

// put writes to the disk. For tests: a full one.
var put = (*os.File).Write

func write(file string, b []byte, mode fs.FileMode, place func(tmp, file string) error) error {
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(file)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // it is gone if it was renamed
	_, err = put(f, b)
	// The bytes are on the disk before the name says so.
	for _, step := range []func() error{func() error { return f.Chmod(mode) }, f.Sync} {
		if err == nil {
			err = step()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return place(tmp, file)
}
