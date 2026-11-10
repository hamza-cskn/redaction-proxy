//go:build linux

package netutil

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
)

func markOf(t *testing.T, c net.Conn) int {
	t.Helper()
	raw, err := c.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mark int
	var gerr error
	raw.Control(func(fd uintptr) { mark, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK) })
	if gerr != nil {
		t.Fatal(gerr)
	}
	return mark
}

// Every socket the proxy opens carries the mark, the name lookups made while
// dialing included: unmarked, they would be redirected to the sinkhole and
// get synthetic addresses (§3.1). Setting a mark needs NET_ADMIN, which
// make test-linux grants to this package's run.
func TestDialerMarksConnectionsAndLookups(t *testing.T) {
	const mark = 0x2a7
	d, err := Dialer(mark)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	c, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if errors.Is(err, syscall.EPERM) {
		t.Skip("setting SO_MARK needs NET_ADMIN (make test-linux)")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := markOf(t, c); got != mark {
		t.Fatalf("connection mark %#x, want %#x", got, mark)
	}
	if d.Resolver == nil || d.Resolver.Dial == nil || !d.Resolver.PreferGo {
		t.Fatal("name lookups made while dialing use the default resolver, unmarked")
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dns, err := d.Resolver.Dial(context.Background(), "udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	if got := markOf(t, dns); got != mark {
		t.Fatalf("lookup socket mark %#x, want %#x", got, mark)
	}
}
