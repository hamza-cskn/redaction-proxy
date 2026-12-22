package linuxbuild

import (
	"io"
	"os"
)

// Binary returns the program's Linux build, or ErrNone. It reads the file
// that runs, also when an update has put another in its place meanwhile.
func Binary() ([]byte, error) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	switch ok, err := static(f); {
	case err != nil:
		return nil, err
	case !ok:
		return nil, ErrNone
	}
	return io.ReadAll(f)
}
