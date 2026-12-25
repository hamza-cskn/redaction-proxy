package netutil

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"strings"
)

// Hashed is how a name that the sandbox chose or a file has appears in logs: it
// may be a secret (an internal host's) or carry data, so never in clear.
func Hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// NormHost is a host name as the policy, bindings and approvals compare it.
func NormHost(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }

// Join copies bytes both ways until both sides are done.
func Join(a, b net.Conn) {
	one := func(to, from net.Conn) {
		io.Copy(to, from)
		CloseWrite(to)
	}
	done := make(chan struct{})
	go func() {
		one(a, b)
		close(done)
	}()
	one(b, a)
	<-done
}

// CloseWrite ends c's outgoing side, where the connection can.
func CloseWrite(c net.Conn) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
