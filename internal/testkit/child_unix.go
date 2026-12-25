//go:build linux || darwin

package testkit

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

const childVar = "REDACTPROXY_TEST_CHILD"

// InChild runs the test in a process of its own, as it changes something for all of
// the process: its user, a limit. It reports whether this is that one.
func InChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(childVar) != "" {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), childVar+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	return false
}

// AsOrdinaryUser gives up root's right to read and write everything, for all of the
// process (InChild).
func AsOrdinaryUser(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		return
	}
	t.Setenv("HOME", "/nonexistent")
	if err := errors.Join(syscall.Setgid(65534), syscall.Setuid(65534)); err != nil {
		t.Skip(err)
	}
}
