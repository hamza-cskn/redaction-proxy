//go:build !linux

package acplink

import "errors"

// Bridge is the link's end in the sandbox; the sandbox is Linux.
func Bridge(listen, password string, one, agent []string) error {
	return errors.New("acplink: the bridge runs in the sandbox, on Linux")
}

// ServeOne serves one connection of the bridge's.
func ServeOne(agent []string) error {
	return errors.New("acplink: the bridge runs in the sandbox, on Linux")
}
