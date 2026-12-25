package statedir

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// full is a disk that takes half of what is written, for the test.
func full(t *testing.T) {
	was := put
	put = func(f *os.File, b []byte) (int, error) {
		n, _ := was(f, b[:len(b)/2])
		return n, &fs.PathError{Op: "write", Path: f.Name(), Err: syscall.ENOSPC}
	}
	t.Cleanup(func() { put = was })
}

// only checks that dir holds the file name with this content and nothing
// else: no half of another one.
func only(t *testing.T, dir, name, want string) {
	t.Helper()
	in, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range in {
		if e.Name() != name {
			t.Errorf("%s is left behind", e.Name())
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if want == "" && !errors.Is(err, fs.ErrNotExist) || want != "" && (err != nil || string(b) != want) {
		t.Errorf("%s holds %q (%v), want %q", name, b, err, want)
	}
}

// A write that fails leaves the file that was there.
func TestWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	file := filepath.Join(dir, "launch.json")
	for _, text := range []string{"first", "second"} {
		if err := Write(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		only(t, dir, "launch.json", text)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v (%v)", fi.Mode(), err)
	}
	full(t)
	if err := Write(file, []byte("third"), 0o600); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("on a full disk: %v", err)
	}
	only(t, dir, "launch.json", "second")
}

// One made once is there whole or not at all, and is never replaced.
func TestWriteNew(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "ca.bin")
	t.Run("full disk", func(t *testing.T) {
		full(t)
		if err := WriteNew(file, []byte("first"), 0o600); !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("%v", err)
		}
		only(t, dir, "ca.bin", "")
	})
	if err := WriteNew(file, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(file, []byte("second"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second one: %v", err)
	}
	only(t, dir, "ca.bin", "first")
}
