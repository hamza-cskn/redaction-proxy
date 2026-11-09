package netutil

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// soOriginalDst is SO_ORIGINAL_DST (IPv4) and IP6T_SO_ORIGINAL_DST (IPv6):
// the address a connection had before iptables redirected it.
const soOriginalDst = 80

const (
	afInet  = 2
	afInet6 = 10 // Linux
)

// parseSockaddr decodes the sockaddr_in or sockaddr_in6 that
// SO_ORIGINAL_DST returns. The family is in host byte order (little-endian
// on every platform the container runs on); port and address are in
// network byte order.
func parseSockaddr(b []byte) (netip.AddrPort, error) {
	if len(b) < 8 {
		return netip.AddrPort{}, errors.New("netutil: sockaddr too short")
	}
	port := binary.BigEndian.Uint16(b[2:4])
	switch binary.LittleEndian.Uint16(b[0:2]) {
	case afInet:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port), nil
	case afInet6:
		if len(b) < 24 {
			return netip.AddrPort{}, errors.New("netutil: sockaddr_in6 too short")
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port), nil
	}
	return netip.AddrPort{}, errors.New("netutil: unknown address family")
}
