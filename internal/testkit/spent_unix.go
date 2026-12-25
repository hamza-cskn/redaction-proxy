//go:build unix

package testkit

import (
	"syscall"
	"time"
)

// Spent is how long this process has had a processor so far, all its threads
// together. What a piece of work adds to it is what the work costs. The clock on
// the wall counts the turns of others as well: on a busy machine, every limit in
// it is too short some day.
func Spent() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
