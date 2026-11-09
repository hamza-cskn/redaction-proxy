//go:build !linux

package netutil

import (
	"errors"
	"net"
	"net/netip"
)

// OriginalDst is only available on Linux, where the proxy container runs.
func OriginalDst(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("netutil: original destination is only available on Linux")
}
