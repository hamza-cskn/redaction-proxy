//go:build !linux

package linuxbuild

// Binary returns the program's Linux build, or ErrNone.
func Binary() ([]byte, error) {
	if carried == "" {
		return nil, ErrNone
	}
	return []byte(carried), nil
}
