// Package linuxbuild is this program as the proxy's container runs it: built
// for Linux and this machine's architecture, with no library beside it,
// since the image is Alpine. A launcher that has it makes the proxy's image
// from Alpine and this one file, with no Go and no checkout.
//
// On Linux it is the file that runs. A release for another system carries it
// (tools/release): the build tag "release" embeds redactproxy-linux, which
// git ignores.
package linuxbuild

import (
	"debug/elf"
	"errors"
	"io"
)

// ErrNone says that this program can't give its Linux build: it was built
// from a checkout on another system, or linked to this machine's C library.
// The image is then built from the source (make images).
var ErrNone = errors.New("linuxbuild: this build of redactproxy doesn't carry the one for Linux")

// static reports whether an ELF program needs no dynamic linker. Go links
// one to the C library's where it finds a C compiler and CGO_ENABLED isn't
// 0, and such a program doesn't start in Alpine.
func static(r io.ReaderAt) (bool, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return false, err
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return false, nil
		}
	}
	return true, nil
}
