//go:build linux

package unpack

import (
	"runtime/debug"
	"syscall"
)

// limitProcess bounds the child: CPU time, and memory through the Go
// runtime's limit (an address-space rlimit breaks the runtime's
// reservations).
func limitProcess() {
	syscall.Setrlimit(syscall.RLIMIT_CPU, &syscall.Rlimit{Cur: 120, Max: 120})
	debug.SetMemoryLimit(2 << 30)
}
