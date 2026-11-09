//go:build !linux

package unpack

import "runtime/debug"

// limitProcess bounds the child's memory; CPU limits apply on Linux only.
func limitProcess() { debug.SetMemoryLimit(2 << 30) }
