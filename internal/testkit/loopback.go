package testkit

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
)

// ShortDir is a directory for a Unix socket: its path has room for about 100 bytes, and on
// macOS t.TempDir's takes them all.
func ShortDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// SecondLoopback gives the sandbox's loopback a place on this computer, beside this one's:
// its result says where an address there with this port is. macOS has 127.0.0.1 alone, so
// the place is two other ports there.
func SecondLoopback(t testing.TB, port uint16) func(addr string) string {
	t.Helper()
	v4, v6 := fmt.Sprintf("127.0.0.2:%d", port), fmt.Sprintf("127.0.0.3:%d", port)
	if l, err := net.Listen("tcp", "127.0.0.2:0"); err == nil {
		l.Close()
	} else {
		for _, at := range []*string{&v4, &v6} {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			*at = l.Addr().String()
		}
	}
	return strings.NewReplacer(fmt.Sprintf("127.0.0.1:%d", port), v4, fmt.Sprintf("[::1]:%d", port), v6).Replace
}
