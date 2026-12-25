//go:build !unix

package launch

import "os"

// lock: the launcher runs on Linux and macOS alone.
func lock(*os.File) bool { return true }
