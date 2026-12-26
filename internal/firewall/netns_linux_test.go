//go:build linux

package firewall

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"redactproxy/internal/netutil"
)

func command(stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.CombinedOutput()
}

func must(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := command("", name, args...); err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
}

// namespace is a network namespace of its own: one thread, which runs what
// do is given. Sockets and commands made there belong to it.
type namespace struct {
	calls chan func()
	tid   int
}

func newNamespace(t *testing.T) *namespace {
	ns := &namespace{calls: make(chan func())}
	ready := make(chan error)
	go func() {
		runtime.LockOSThread() // for good: the thread ends with the goroutine
		err := syscall.Unshare(syscall.CLONE_NEWNET)
		ns.tid = syscall.Gettid()
		ready <- err
		for f := range ns.calls {
			f()
		}
	}()
	if err := <-ready; err != nil {
		t.Skipf("no new network namespace (needs SYS_ADMIN, make test-linux): %v", err)
	}
	t.Cleanup(func() { close(ns.calls) })
	return ns
}

func (ns *namespace) do(f func()) {
	done := make(chan struct{})
	ns.calls <- func() { defer close(done); f() }
	<-done
}

// link joins the namespace to the test's own with a veth pair: name and
// addr (a /30's first address) on this side, the second address on the
// other, whose routes are the agent's (Routes).
func (ns *namespace) link(t *testing.T, name string, addr netip.Addr) {
	t.Helper()
	before, _ := net.Interfaces()
	must(t, "ip", "link", "add", name, "type", "veth") // busybox ip names the peer itself
	t.Cleanup(func() { command("", "ip", "link", "del", name) })
	after, _ := net.Interfaces()
	peer := ""
	for _, a := range after {
		known := a.Name == name
		for _, b := range before {
			known = known || a.Name == b.Name
		}
		if !known {
			peer = a.Name
		}
	}
	if peer == "" {
		t.Fatal("no veth peer")
	}
	must(t, "ip", "link", "set", peer, "netns", strconv.Itoa(ns.tid))
	must(t, "ip", "addr", "add", addr.String()+"/30", "dev", name)
	must(t, "ip", "link", "set", name, "up")
	// Inside: its own address, and everything else through this side.
	var err error
	ns.do(func() {
		for _, args := range [][]string{{"link", "set", "lo", "up"}, {"addr", "add", addr.Next().String() + "/30", "dev", peer}, {"link", "set", peer, "up"}} {
			if out, cerr := command("", "ip", args...); cerr != nil && err == nil {
				err = fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), cerr, out)
			}
		}
		if err == nil {
			err = Routes(addr, command)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

// jumps counts what leads to the proxy's rules in the firewall of the
// namespace the test runs in.
func jumps() int {
	n := 0
	for _, tool := range []string{"iptables-save", "ip6tables-save"} {
		out, _ := command("", tool)
		n += strings.Count(string(out), " -j REDACTPROXY")
	}
	return n
}

// The rules and the routes in real network namespaces, all of the test's own:
// one is the proxy's, the others are the agent's and the proxy's other
// network. It needs root with NET_ADMIN and SYS_ADMIN, and iptables (make
// test-linux runs it so); elsewhere it skips.
//
// The rules drop what reaches a machine from outside and what Docker forwards,
// and nothing takes them away. So the test runs itself again in a namespace
// that goes with its process, and the machine's own rules stay as they were.
func TestRulesInNamespace(t *testing.T) {
	const inside = "REDACTPROXY_TEST_NETNS"
	if os.Getuid() != 0 {
		t.Skip("needs root with NET_ADMIN and SYS_ADMIN (make test-linux)")
	}
	if _, err := exec.LookPath("iptables-restore"); err != nil {
		t.Skip("iptables not installed")
	}
	if os.Getenv(inside) == "" {
		before := jumps()
		cmd := exec.Command(os.Args[0], "-test.run=^TestRulesInNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), inside+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		out, err := cmd.CombinedOutput()
		if after := jumps(); after != before {
			t.Errorf("this machine's own firewall has %d jumps to the proxy's rules, before the test %d", after, before)
		}
		if out := string(out); err != nil && !strings.Contains(out, "--- FAIL") || strings.Contains(out, "--- SKIP") {
			t.Skipf("no new network namespace (needs SYS_ADMIN, make test-linux): %v\n%s", err, out)
		} else if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	// Where nothing is forwarded, no rule can drop it. The namespace has the setting
	// that the machine has: on where Docker runs or ran, and off after a restart.
	const forwards = "/proc/sys/net/ipv4/ip_forward"
	if b, err := os.ReadFile(forwards); err != nil || strings.TrimSpace(string(b)) != "1" {
		if err := os.WriteFile(forwards, []byte("1"), 0o644); err != nil {
			t.Fatalf("the test's namespace doesn't forward: %v", err)
		}
	}
	must(t, "ip", "link", "set", "lo", "up")
	agent, outside := newNamespace(t), newNamespace(t)
	proxyAddr := netip.MustParseAddr("10.207.0.1")
	agent.link(t, "rpagent", proxyAddr)
	outsideAddr := netip.MustParseAddr("10.207.1.1")
	outside.link(t, "rpoutside", outsideAddr)

	// The proxy's listeners, on every address: what arrives is reported.
	type arrival struct {
		listener string
		dst      netip.AddrPort
	}
	arrivals := make(chan arrival, 8)
	listen := func(name string) uint16 {
		ln, err := net.Listen("tcp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				dst, _ := netutil.OriginalDst(c)
				arrivals <- arrival{name, dst}
				c.Close()
			}
		}()
		return uint16(ln.Addr().(*net.TCPAddr).Port)
	}
	llm, gw := listen("llm"), listen("gateway")
	dnsUDP, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsUDP.Close()
	dnsPort := uint16(dnsUDP.LocalAddr().(*net.UDPAddr).Port)
	dnsTCP, err := net.Listen("tcp4", ":"+strconv.Itoa(int(dnsPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer dnsTCP.Close()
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
	service := netip.MustParseAddr("192.0.2.1")
	cfg := Config{Interface: "rpagent", Service: service, Ports: []uint16{llm}, DNSPort: dnsPort, GatewayPort: gw}

	// The other network's far end is one hop past the proxy, and answers. It has to
	// without the rules: then it is they that keep its answer from the agent.
	const farEnd = "10.207.1.2:123"
	var far net.PacketConn
	outside.do(func() { far, err = net.ListenPacket("udp4", farEnd) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { far.Close() })
	go func() {
		buf := make([]byte, 8)
		for {
			n, from, err := far.ReadFrom(buf)
			if err != nil {
				return
			}
			far.WriteTo(buf[:n], from)
		}
	}()
	// How long an answer that has to come may take, and one that must not is waited for.
	const some, none = 20 * time.Second, 500 * time.Millisecond
	// ask returns how long the answer is that the agent gets from there.
	ask := func(wait time.Duration) (n int) {
		agent.do(func() {
			c, err := net.Dial("udp4", farEnd)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(wait))
			c.Write([]byte("ntp"))
			n, _ = c.Read(make([]byte, 8))
		})
		return n
	}
	if ask(some) == 0 {
		t.Fatal("without the rules nothing is forwarded either")
	}
	if err := Apply(cfg, command); err != nil {
		t.Fatal(err)
	}

	// dial connects from a namespace (nil: the proxy's own) and says which
	// listener took the connection, "" for none within the wait.
	dial := func(ns *namespace, addr string, wait time.Duration) (got arrival) {
		t.Helper()
		connect := func() {
			d := net.Dialer{Timeout: wait}
			if c, err := d.DialContext(context.Background(), "tcp4", addr); err == nil {
				c.Close()
			}
		}
		if ns == nil {
			connect()
		} else {
			ns.do(connect)
		}
		select {
		case got = <-arrivals:
		case <-time.After(wait):
		}
		return got
	}
	port := func(p uint16) string { return strconv.Itoa(int(p)) }

	t.Run("the agent's tcp goes to the gateway", func(t *testing.T) {
		for _, dst := range []string{"192.0.2.10:443", "10.207.1.2:22", service.String() + ":9", proxyAddr.String() + ":" + port(llm)} {
			if got := dial(agent, dst, some); got != (arrival{"gateway", netip.MustParseAddrPort(dst)}) {
				t.Errorf("%s arrived at %+v", dst, got)
			}
		}
	})

	t.Run("the reserved address is the proxy's own endpoint", func(t *testing.T) {
		dst := netip.AddrPortFrom(service, llm)
		if got := dial(agent, dst.String(), some); got != (arrival{"llm", dst}) {
			t.Fatalf("arrived at %+v", got)
		}
	})

	t.Run("dns goes to the sinkhole", func(t *testing.T) {
		for _, server := range []string{"192.0.2.53:53", service.String() + ":53"} {
			var reply string
			agent.do(func() {
				c, err := net.Dial("udp4", server)
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(some))
				c.Write([]byte("query"))
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				reply = string(buf[:n])
			})
			if reply != "sinkhole:query" {
				t.Errorf("DNS to %s: %q", server, reply)
			}
			var tcpErr error
			agent.do(func() {
				c, err := net.DialTimeout("tcp4", server, some)
				if tcpErr = err; err == nil {
					c.Close()
				}
			})
			if tcpErr != nil {
				t.Errorf("DNS over TCP to %s: %v", server, tcpErr)
			}
		}
	})

	t.Run("nothing is forwarded", func(t *testing.T) {
		reply := ask(none)
		out, err := command("", "iptables", "-nvxL", forward)
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		dropped := strings.Fields(lines[len(lines)-1])
		if reply != 0 || len(dropped) == 0 || dropped[0] == "0" {
			t.Fatalf("answer of %d bytes; forward chain:\n%s", reply, out)
		}
	})

	t.Run("the listeners take redirected connections only", func(t *testing.T) {
		for _, c := range []struct {
			from *namespace
			addr string
		}{
			{agent, proxyAddr.String() + ":" + port(gw)},     // the gateway itself: no original destination
			{outside, outsideAddr.String() + ":" + port(gw)}, // the proxy's other network
			{outside, outsideAddr.String() + ":" + port(llm)},
			{outside, service.String() + ":" + port(llm)},
		} {
			if got := dial(c.from, c.addr, none); got.listener != "" {
				t.Errorf("%s arrived at %+v", c.addr, got)
			}
		}
	})

	t.Run("the proxy's own traffic is not redirected", func(t *testing.T) {
		if got := dial(nil, "192.0.2.10:443", none); got.listener != "" {
			t.Fatalf("redirected to %+v", got)
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		c, err := net.DialTimeout("tcp4", ln.Addr().String(), some)
		if err != nil {
			t.Fatalf("loopback: %v", err)
		}
		c.Close()
	})
}
