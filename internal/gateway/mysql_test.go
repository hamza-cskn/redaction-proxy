package gateway

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

// greetingBytes is a packet that begins as a MySQL server's greeting does,
// as long as a real one.
var greetingBytes = append([]byte{74, 0, 0, 0, 10}, bytes.Repeat([]byte{'g'}, 73)...)

// A MySQL or MariaDB greeting is told from other servers' first bytes by
// its first five: a packet's length, sequence number 0, protocol version 10.
func TestMySQLFirstBytes(t *testing.T) {
	for _, c := range []struct {
		b    string
		want bool
		read int // how many bytes are read before the answer, one at a time
	}{
		{"\x4a\x00\x00\x00\x0a8.4.3\x00", true, 5},
		{"\x6d\x00\x00\x00\x0a11.4.2-MariaDB", true, 5},
		{"\x00\x01\x00\x00\x0a", true, 5},          // 256 bytes
		{"\x4a\x00\x00\x00\x09", false, 5},         // protocol version 9
		{"\x4a\x00\x00\x01\x0a", false, 4},         // not a connection's first packet
		{"\x4a\x00\x01\x00\x0a", false, 3},         // 64 KiB and more
		{"\x00\x02\x00\x00\x0a", false, 2},         // 512 bytes
		{"\x20\x00\x00\x00\x0a", false, 2},         // too short for a greeting
		{"\x17\x00\x00\x00\xff\x69\x04", false, 2}, // an error: host is blocked
		{"220 mail.test ESMTP\r\n", false, 2},
		{"SSH-2.0-OpenSSH_9.6\r\n", false, 2},
		{"+OK POP3 ready\r\n", false, 2},
		{"* OK IMAP4rev1\r\n", false, 2},
		{"\x4a\x00\x00", false, 3}, // the server is gone
		{"", false, 0},
	} {
		got, ok := mysqlGreeting(iotest.OneByteReader(bytes.NewReader([]byte(c.b))))
		if ok != c.want || string(got) != c.b[:c.read] {
			t.Errorf("%q: %v, read %q", c.b, ok, got)
		}
		// Read at once, as a server's first bytes mostly come.
		got, ok = mysqlGreeting(bytes.NewReader([]byte(c.b)))
		if ok != c.want || string(got) != c.b[:min(5, len(c.b))] {
			t.Errorf("%q at once: %v, read %q", c.b, ok, got)
		}
	}
}

// taken records what the MySQL handler was given.
type taken struct {
	calls   atomic.Int32
	refused atomic.Value
}

// handler answers as the MySQL handler: it passes the server's first
// packet on, and then echoes the client to itself.
func (k *taken) handler(c, up net.Conn, d Destination, refused string) {
	defer c.Close()
	k.calls.Add(1)
	k.refused.Store(refused)
	if up == nil {
		fmt.Fprintf(c, "refused: %s", refused)
		return
	}
	defer up.Close()
	b := make([]byte, len(greetingBytes))
	if _, err := io.ReadFull(up, b); err != nil {
		return
	}
	c.Write(append([]byte("handled:"), b...))
	io.Copy(c, c)
}

func mysqlServer(c net.Conn) {
	c.Write(greetingBytes)
	io.Copy(io.Discard, c)
}

// A connection on which the server greets first as MySQL does, toward a
// host of "uninspected", is the MySQL handler's, with the greeting unread.
func TestMySQLGreetingHandedOver(t *testing.T) {
	var k taken
	h := newGW(t, harnessOpts{mysql: k.handler, policy: PolicyConfig{Allow: []string{"db.test:*", "plain.test:*"}, Uninspected: []string{"db.test"}}})
	up := startUpstream(t, mysqlServer)
	h.realHost("db.test")
	h.realHost("plain.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "db.test"), up.port))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	want := append([]byte("handled:"), greetingBytes...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
	roundTrip(t, c, "the client is the handler's too", "the client is the handler's too")

	// A host that is not under "uninspected" is not watched: raw as before.
	c = h.connect(t, netip.AddrPortFrom(h.lookup(t, "plain.test"), up.port))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	got = make([]byte, len(greetingBytes))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, greetingBytes) || k.calls.Load() != 1 {
		t.Fatalf("an unwatched host: got %q, %v, %d calls", got, err, k.calls.Load())
	}
}

// Other protocols in which the server speaks first pass as before, with
// no byte lost: the watch for a greeting takes none of them.
func TestServerFirstIsNotMySQL(t *testing.T) {
	var k taken
	h := newGW(t, harnessOpts{mysql: k.handler, policy: PolicyConfig{Allow: []string{"mail.test:*"}, Uninspected: []string{"mail.test"}}})
	h.realHost("mail.test")
	for name, first := range map[string]string{
		"smtp":            "220 ready\r\n",
		"two bytes":       "OK",
		"nearly":          "\x4a\x00\x00\x00\x09 and more\n",
		"nearly, shorter": "\x4a\x00\x00",
	} {
		up := startUpstream(t, func(c net.Conn) {
			io.WriteString(c, first)
			line, _ := bufio.NewReader(c).ReadString('\n')
			io.WriteString(c, "got "+line)
		})
		c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "mail.test"), up.port))
		c.SetDeadline(time.Now().Add(5 * time.Second))
		got := make([]byte, len(first))
		// The three bytes that read as a greeting's are held until more
		// come: the client speaks without them.
		if name != "nearly, shorter" {
			if _, err := io.ReadFull(c, got); err != nil || string(got) != first {
				t.Fatalf("%s: the server's first bytes: %q, %v", name, got, err)
			}
			got = nil
		}
		io.WriteString(c, "HELO x\n")
		want := string(got) + "got HELO x\n"
		got = make([]byte, len(want))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != first[:len(want)-len("got HELO x\n")]+"got HELO x\n" {
			t.Fatalf("%s: the reply: %q, %v", name, got, err)
		}
	}
	if k.calls.Load() != 0 {
		t.Fatalf("the MySQL handler was called %d times", k.calls.Load())
	}
}

// A protocol in which the client speaks first, but late, and whose server
// waits for it: the watch for a greeting does not hold the client's bytes.
func TestSlowClientFirstProtocol(t *testing.T) {
	var k taken
	h := newGW(t, harnessOpts{mysql: k.handler, policy: PolicyConfig{Allow: []string{"echo.test:*"}, Uninspected: []string{"echo.test"}}})
	up := startUpstream(t, echo)
	h.realHost("echo.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "echo.test"), up.port))
	time.Sleep(300 * time.Millisecond) // three times the sniffer's wait
	roundTrip(t, c, "late\n", "late\n")
	roundTrip(t, c, "again\n", "again\n")
	if k.calls.Load() != 0 {
		t.Fatal("the MySQL handler was called")
	}
}

// A client that spoke before the server greeted is no MySQL client: the
// tunnel goes on, and both sides get every byte.
func TestClientSpokeBeforeTheGreeting(t *testing.T) {
	var k taken
	h := newGW(t, harnessOpts{mysql: k.handler, policy: PolicyConfig{Allow: []string{"odd.test:*"}, Uninspected: []string{"odd.test"}}})
	got := make(chan string, 1)
	up := startUpstream(t, func(c net.Conn) {
		b := make([]byte, 5)
		io.ReadFull(c, b)
		c.Write(greetingBytes)
		rest, _ := io.ReadAll(c)
		got <- string(b) + string(rest)
	})
	h.realHost("odd.test")
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "odd.test"), up.port))
	time.Sleep(200 * time.Millisecond)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "first")
	b := make([]byte, len(greetingBytes))
	if _, err := io.ReadFull(c, b); err != nil || !bytes.Equal(b, greetingBytes) {
		t.Fatalf("the server's bytes: %q, %v", b, err)
	}
	io.WriteString(c, ", then more")
	c.(*net.TCPConn).CloseWrite()
	if s := <-got; s != "first, then more" || k.calls.Load() != 0 {
		t.Fatalf("the server got %q, the handler %d calls", s, k.calls.Load())
	}
}

// On MySQL's port the client is not waited for: a connection does not pay
// the sniffer's wait. Outside "uninspected" strict mode refuses it, and
// the handler tells the client why, with nothing dialed.
func TestMySQLPort(t *testing.T) {
	var k taken
	var port atomic.Int32
	var dials atomic.Int32
	h := newGW(t, harnessOpts{mysql: k.handler, strict: true, sniff: 3 * time.Second,
		policy: PolicyConfig{Allow: []string{"db.test:*", "closed.test:*"}, Uninspected: []string{"db.test"}},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port.Load()))
		}})
	up := startUpstream(t, mysqlServer)
	port.Store(int32(up.port))
	// Strict mode dials no loopback address: the names lead elsewhere, and
	// the dial to the server.
	h.mu.Lock()
	h.hosts["db.test"], h.hosts["closed.test"] = netip.MustParseAddr("10.9.9.9"), netip.MustParseAddr("10.9.9.9")
	h.mu.Unlock()
	start := time.Now()
	c := h.connect(t, netip.AddrPortFrom(h.lookup(t, "db.test"), 3306))
	c.SetDeadline(time.Now().Add(10 * time.Second))
	want := append([]byte("handled:"), greetingBytes...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the greeting took %v: the client was waited for", d)
	}

	c = h.connect(t, netip.AddrPortFrom(h.lookup(t, "closed.test"), 3306))
	c.SetDeadline(time.Now().Add(10 * time.Second))
	b, _ := io.ReadAll(c)
	if string(b) != `refused: the policy does not list this host under "uninspected", which a database connection needs` {
		t.Fatalf("outside uninspected: %q", b)
	}
	if dials.Load() != 1 {
		t.Fatalf("%d dials: the refused connection was dialed", dials.Load())
	}
	// Another port's refusal is silent, as it was.
	c = h.connect(t, netip.AddrPortFrom(h.lookup(t, "closed.test"), 3307))
	closedWithoutData(t, c)
	if k.calls.Load() != 2 {
		t.Fatalf("%d calls", k.calls.Load())
	}
}
