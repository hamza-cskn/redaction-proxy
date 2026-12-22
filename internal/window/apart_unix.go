//go:build unix

package window

import (
	"os/exec"
	"syscall"
)

// apart gives a program a session of its own, without this terminal.
func apart(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
