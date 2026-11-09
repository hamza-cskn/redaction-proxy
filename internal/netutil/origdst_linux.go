//go:build linux

package netutil

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// OriginalDst returns the destination a redirected TCP connection had
// before iptables REDIRECT (§3.1).
func OriginalDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("netutil: not a TCP connection")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var out netip.AddrPort
	var serr error
	err = rc.Control(func(fd uintptr) {
		var buf [28]byte // sockaddr_in6, the larger of the two
		for _, level := range []int{syscall.SOL_IP, syscall.SOL_IPV6} {
			n := uint32(len(buf))
			_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(level), soOriginalDst,
				uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
			if e == 0 {
				out, serr = parseSockaddr(buf[:n])
				return
			}
			serr = e
		}
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	return out, serr
}
