package testkit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// On the user's machine the workspace is a folder on their own disk. That of a
// Mac, and of Windows, takes readme.md and README.md for one file's names. The
// sandbox's copy of it is in a volume of Docker's, which is Linux and tells
// them apart. A test on a Mac has a temporary directory of the first kind for
// both, unless it asks for the second (Volume).

// AnyCase reports whether the disk that has the directory dir finds a file by its
// name in any case.
func AnyCase(t testing.TB, dir string) bool {
	t.Helper()
	is, err := anyCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	return is
}

func anyCase(dir string) (bool, error) {
	f, err := os.CreateTemp(dir, "case-*-a")
	if err != nil {
		return false, err
	}
	f.Close()
	defer os.Remove(f.Name())
	_, err = os.Lstat(f.Name()[:len(f.Name())-1] + "A")
	return err == nil, nil
}

// Volume returns a new directory on a disk that tells case apart, as Docker's
// volumes do, by its path without links.
func Volume(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if AnyCase(t, dir) {
		top, err := volume()
		if err != nil {
			t.Fatalf("no disk that tells case apart, as the sandbox has one: %v", err)
		}
		if dir, err = os.MkdirTemp(top, "volume-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

var volume = sync.OnceValues(func() (string, error) {
	if runtime.GOOS != "darwin" { // TMPDIR is a mounted folder of such a machine
		for _, dir := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
			if is, err := anyCase(dir); err == nil && !is {
				return dir, nil
			}
		}
		return "", errors.New("not in /tmp either")
	}
	// A disk image, for this process. The shell takes it away again: it reads
	// until the process is gone, however that ends.
	dir, err := os.MkdirTemp("", "redactproxy-disk-")
	if err != nil {
		return "", err
	}
	image, at := filepath.Join(dir, "disk.sparseimage"), filepath.Join(dir, "disk")
	for _, args := range [][]string{
		{"create", "-size", "8g", "-type", "SPARSE", "-fs", "Case-sensitive APFS", "-volname", "redactproxy-test", image},
		{"attach", "-nobrowse", "-noautoopen", "-mountpoint", at, image},
	} {
		var out []byte
		// macOS says "Resource busy" now and then, the more so where several of these
		// processes make a disk at once.
		for try := range 8 {
			if out, err = exec.Command("hdiutil", args...).CombinedOutput(); err == nil || !bytes.Contains(out, []byte("busy")) {
				break
			}
			if args[0] == "create" {
				os.Remove(image)
			}
			time.Sleep(time.Duration(try+1) * time.Second)
		}
		if err != nil {
			os.RemoveAll(dir)
			return "", fmt.Errorf("hdiutil %s: %w: %s", args[0], err, out)
		}
	}
	end := exec.Command("/bin/sh", "-c", `cat; hdiutil detach -quiet -force "$1"; rm -rf "$0"`, dir, at)
	if attached, err = end.StdinPipe(); err == nil {
		err = end.Start()
	}
	return at, err
})

// attached is open as long as the process needs its disk.
var attached interface{ Close() error }
