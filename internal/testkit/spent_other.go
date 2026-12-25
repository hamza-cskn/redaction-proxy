//go:build !unix

package testkit

import "time"

var began = time.Now()

// Spent is the time since the start: this system doesn't say what the process
// had of it.
func Spent() time.Duration { return time.Since(began) }
