//go:build unix

package statedir

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// What has the name but is no file is not read: opening a FIFO waits for a
// writer.
func TestHoldsReadsFilesOnly(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, IDFile), 0o600); err != nil {
		t.Skip(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "store.bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := Holds(os.DirFS(dir), "x"); got != "" {
		t.Errorf("%q", got)
	}
}
