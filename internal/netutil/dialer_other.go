//go:build !linux

package netutil

import (
	"errors"
	"net"
	"time"
)

// Dialer returns a plain dialer. Packet marks (SO_MARK) exist only on
// Linux, where the proxy container runs.
func Dialer(mark int) (*net.Dialer, error) {
	if mark != 0 {
		return nil, errors.New("netutil: SO_MARK is only supported on Linux")
	}
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}, nil
}
