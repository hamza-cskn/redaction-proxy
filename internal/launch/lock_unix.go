//go:build unix

package launch

import (
	"os"
	"syscall"
)

// lock takes the lock file f for this process; false: another has it.
func lock(f *os.File) bool { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil }
