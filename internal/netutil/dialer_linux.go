//go:build linux

// Package netutil holds the proxy's network helpers.
package netutil

import (
	"net"
	"syscall"
	"time"
)

// Dialer returns a dialer whose connections carry the packet mark, so the
// gateway's iptables rules let the proxy's own traffic out (D-16). A mark
// of 0 sets nothing.
func Dialer(mark int) (*net.Dialer, error) {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if mark == 0 {
		return d, nil
	}
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); err != nil {
			return err
		}
		return serr
	}
	// Name lookups made while dialing carry the mark too: unmarked, they
	// would be redirected to the sinkhole and get synthetic addresses. The
	// copy dials the resolver's own address, an IP, so it needs no lookup.
	raw := *d
	d.Resolver = &net.Resolver{PreferGo: true, Dial: raw.DialContext}
	return d, nil
}
