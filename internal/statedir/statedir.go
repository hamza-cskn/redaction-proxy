// Package statedir recognises the proxy's own directories by what is in
// them. The sandbox must never get one: the store holds every value the
// projection hides, and the key that opens it lies beside it where the
// machine has no keychain. A name doesn't tell where they are: launch
// -state-dir puts one anywhere, each project has its own, a user renames or
// copies one, and a bind mount or a filesystem that folds case gives one a
// second name. The files the launcher writes into each of them do.
package statedir

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"syscall"

	"redactproxy/internal/anycase"
)

const (
	// Home is the directory in the user's home that holds each project's
	// state directory.
	Home = ".redactproxy"
	// KeyFile is the store key's file in it.
	KeyFile = "store-key"
	// IDFile names the sandbox. The launcher writes it into a new state
	// directory before anything that is worth hiding.
	IDFile = "container-id"
)

var (
	idRE  = regexp.MustCompile(`^rp-[0-9a-f]{12}\s*$`)
	keyRE = regexp.MustCompile(`^\s*[0-9a-fA-F]{64}\s*$`)
)

// marks are the files that tell a state directory, by how each reads: any
// of them does, so a copy of a part of one is told too.
var marks = map[string]func([]byte) bool{
	IDFile: idRE.Match,
	// Behind these letters stands the number of the format, which changes.
	"store.bin": func(b []byte) bool { return bytes.HasPrefix(b, []byte("RPSTORE")) },
	"ca.bin":    func(b []byte) bool { return bytes.HasPrefix(b, []byte("RPCA")) },
}

// longest is more than a mark or a key needs to be told.
const longest = 256

// Mark reports whether a file of this name and content makes the directory
// it lies in one of the proxy's own.
func Mark(name string, b []byte) bool {
	is := mark(name)
	return is != nil && is(b[:min(len(b), longest)])
}

// mark is that of marks which some disk finds by name.
func mark(name string) func(b []byte) bool {
	for n, is := range marks {
		if anycase.Is(name, n) {
			return is
		}
	}
	return nil
}

// Key reports whether it is the store key's file. That alone says nothing
// about the directory: a project may have a file of this name.
func Key(name string, b []byte) bool {
	return strings.EqualFold(name, KeyFile) && len(b) <= longest && keyRE.Match(b)
}

// Marked reports whether f, a file in fsys, makes the directory it lies in
// one of the proxy's own. Only a file with a mark's name is read.
func Marked(fsys fs.FS, f string) bool {
	name := path.Base(f)
	return mark(name) != nil && Mark(name, head(fsys, f))
}

// Named reports whether a directory of this name is the one in the user's
// home.
func Named(dir string) bool { return strings.EqualFold(dir, Home) }

// Is reports whether dir, a path in fsys, is one of the proxy's own
// directories.
func Is(fsys fs.FS, dir string) bool {
	if Named(path.Base(dir)) {
		return true
	}
	for name := range marks {
		if Marked(fsys, path.Join(dir, name)) {
			return true
		}
	}
	return false
}

// Holds returns the directory that f, a file or a directory in fsys, lies in
// if that is one of the proxy's own, or f itself if it is one or holds the
// store key; "" if there is none.
func Holds(fsys fs.FS, f string) string {
	for d := f; ; d = path.Dir(d) {
		if Is(fsys, d) {
			return d
		}
		if d == "." || d == "/" {
			break
		}
	}
	if strings.EqualFold(path.Base(f), KeyFile) && Key(KeyFile, head(fsys, f)) {
		return f
	}
	return ""
}

// Unread reports whether f, which Holds told, has a file that tells it and can't
// be read just now: too many files are open, say. It is what it was then.
func Unread(fsys fs.FS, f string) bool {
	unread := func(f string) bool {
		if fi, err := fs.Stat(fsys, f); err != nil || !fi.Mode().IsRegular() {
			return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR)
		}
		r, err := fsys.Open(f)
		if err == nil {
			r.Close()
		}
		return err != nil
	}
	for name := range marks {
		if unread(path.Join(f, name)) {
			return true
		}
	}
	return unread(f)
}

// head is the start of a regular file; nil for anything else. Stat first:
// opening a FIFO would block.
func head(fsys fs.FS, f string) []byte {
	fi, err := fs.Stat(fsys, f)
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	r, err := fsys.Open(f)
	if err != nil {
		return nil
	}
	defer r.Close()
	b, _ := io.ReadAll(io.LimitReader(r, longest+1))
	return b
}
