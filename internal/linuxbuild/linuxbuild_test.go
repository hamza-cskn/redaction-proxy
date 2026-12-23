package linuxbuild

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"testing"
)

// program is the smallest ELF file with one segment of type p.
func program(t *testing.T, p elf.ProgType) []byte {
	var b bytes.Buffer
	h := elf.Header64{Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1, Phoff: 64, Ehsize: 64, Phentsize: 56, Phnum: 1}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA], h.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1
	for _, v := range []any{h, elf.Prog64{Type: uint32(p)}} {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

// A program that asks for the host's C library doesn't start in the proxy's
// image, so it is not given out as one that does.
func TestStatic(t *testing.T) {
	for p, want := range map[elf.ProgType]bool{elf.PT_LOAD: true, elf.PT_INTERP: false} {
		if got, err := static(bytes.NewReader(program(t, p))); err != nil || got != want {
			t.Errorf("%v: %v %v, want %v", p, got, err, want)
		}
	}
	if _, err := static(bytes.NewReader([]byte("#!/bin/sh\n"))); err == nil {
		t.Error("a script passed for a program")
	}
}

func TestBinary(t *testing.T) {
	b, err := Binary()
	if runtime.GOOS != "linux" { // these tests are built without the tag "release"
		if !errors.Is(err, ErrNone) {
			t.Errorf("%d bytes, %v", len(b), err)
		}
		return
	}
	self, rerr := os.ReadFile("/proc/self/exe")
	if rerr != nil {
		t.Fatal(rerr)
	}
	switch ok, serr := static(bytes.NewReader(self)); {
	case serr != nil:
		t.Fatal(serr)
	case ok && (err != nil || !bytes.Equal(b, self)):
		t.Errorf("%d bytes, %v: want the %d of the file that runs", len(b), err, len(self))
	case !ok && !errors.Is(err, ErrNone):
		t.Errorf("%d bytes, %v: want ErrNone", len(b), err)
	}
}
