//go:build !unix

package window

import "os/exec"

func apart(*exec.Cmd) {}
