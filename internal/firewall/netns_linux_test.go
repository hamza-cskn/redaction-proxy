//go:build linux

package firewall

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"redactproxy/internal/netutil"
)

// The rules in a real network namespace: the test container's own. It
// needs root with NET_ADMIN and iptables (make test-linux runs it so);
// elsewhere it skips.
func TestRulesInNamespace(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root with NET_ADMIN in a throwaway container (make test-linux)")
	}
	if _, err := exec.LookPath("iptables-restore"); err != nil {
		t.Skip("iptables not installed")
	}
	gw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	dnsUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsUDP.Close()
	dnsPort := dnsUDP.LocalAddr().(*net.UDPAddr).Port
	dnsTCP, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer dnsTCP.Close()
	cfg := Config{Mark: 0x2a7, DNSPort: uint16(dnsPort), GatewayPort: uint16(gw.Addr().(*net.TCPAddr).Port)}
	run := func(stdin, name string, args ...string) ([]byte, error) {
		cmd := exec.Command(name, args...)
		cmd.Stdin = strings.NewReader(stdin)
		return cmd.CombinedOutput()
	}
	if err := Apply(cfg, run); err != nil {
		t.Fatal(err)
	}

	// The gateway and the sinkhole: report what arrives.
	accepted := make(chan netip.AddrPort, 8)
	go func() {
		for {
			c, err := gw.Accept()
			if err != nil {
				return
			}
			dst, err := netutil.OriginalDst(c)
			if err != nil {
				t.Errorf("SO_ORIGINAL_DST: %v", err)
			}
			accepted <- dst
			c.Close()
		}
	}()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := dnsUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			dnsUDP.WriteTo(append([]byte("sinkhole:"), buf[:n]...), from)
		}
	}()
	plain := &net.Dialer{Timeout: 2 * time.Second}
	marked, err := netutil.Dialer(int(cfg.Mark))
	if err != nil {
		t.Fatal(err)
	}
	marked.Timeout = 500 * time.Millisecond
	ctx := context.Background()

	t.Run("tcp goes to the gateway", func(t *testing.T) {
		c, err := plain.DialContext(ctx, "tcp", "192.0.2.10:443")
		if err != nil {
			t.Fatalf("redirected connection: %v", err)
		}
		c.Close()
		select {
		case dst := <-accepted:
			if dst != netip.MustParseAddrPort("192.0.2.10:443") {
				t.Fatalf("original destination %v", dst)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the gateway got nothing")
		}
	})

	t.Run("dns goes to the sinkhole", func(t *testing.T) {
		for _, server := range []string{"192.0.2.53:53", "127.0.0.11:53"} {
			c, err := plain.DialContext(ctx, "udp", server)
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			c.Write([]byte("query"))
			buf := make([]byte, 64)
			n, err := c.Read(buf)
			c.Close()
			if err != nil || string(buf[:n]) != "sinkhole:query" {
				t.Fatalf("DNS to %s: %q %v", server, buf[:n], err)
			}
		}
	})

	t.Run("other udp is rejected", func(t *testing.T) {
		c, err := plain.DialContext(ctx, "udp", "192.0.2.10:123")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		_, werr := c.Write([]byte("ntp"))
		_, rerr := c.Read(make([]byte, 8))
		if werr == nil && !errors.Is(rerr, syscall.ECONNREFUSED) && !errors.Is(rerr, syscall.EPERM) {
			t.Fatalf("UDP not rejected: write %v, read %v", werr, rerr)
		}
	})

	t.Run("marked traffic is not redirected", func(t *testing.T) {
		c, err := marked.DialContext(ctx, "tcp", "192.0.2.10:443")
		if err == nil {
			c.Close()
		}
		select {
		case dst := <-accepted:
			t.Fatalf("marked connection redirected to the gateway (%v)", dst)
		case <-time.After(300 * time.Millisecond):
		}
	})

	t.Run("ipv6 is rejected", func(t *testing.T) {
		if c, err := plain.DialContext(ctx, "tcp", "[2001:db8::10]:443"); err == nil {
			c.Close()
			t.Fatal("IPv6 connection made")
		}
	})

	t.Run("loopback stays local", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			if c, err := ln.Accept(); err == nil {
				c.Close()
			}
		}()
		c, err := plain.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		select {
		case dst := <-accepted:
			t.Fatalf("loopback connection redirected (%v)", dst)
		case <-time.After(200 * time.Millisecond):
		}
	})
}
