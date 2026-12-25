package sinkhole

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/dns"
	"redactproxy/internal/testkit"
)

// answerAddrs returns the A records of a response built by dns.Response.
func answerAddrs(t *testing.T, resp []byte) []netip.Addr {
	t.Helper()
	_, n := header(t, resp)
	var out []netip.Addr
	for i := 0; i < n; i++ {
		rec := resp[len(resp)-16*(n-i):]
		out = append(out, netip.AddrFrom4([4]byte(rec[12:16])))
	}
	return out
}

// Every query type gets either a synthetic address or no data: no type is
// forwarded, and none carries an answer the agent could read data from.
func TestBehaviorQueryTypes(t *testing.T) {
	h := start(t, Config{})
	for _, c := range []struct {
		name    string
		qtype   uint16
		answers int
	}{
		{"A", dns.TypeA, 1}, {"ANY", dns.TypeANY, 1},
		{"AAAA", dns.TypeAAAA, 0}, {"NS", 2, 0}, {"CNAME", 5, 0}, {"SOA", 6, 0}, {"NULL", 10, 0}, {"PTR", 12, 0},
		{"MX", 15, 0}, {"TXT", 16, 0}, {"SRV", 33, 0}, {"NAPTR", 35, 0}, {"OPT", 41, 0}, {"DNSKEY", 48, 0},
		{"SVCB", 64, 0}, {"HTTPS", 65, 0}, {"IXFR", 251, 0}, {"AXFR", 252, 0}, {"CAA", 257, 0}, {"type 0", 0, 0}, {"type 65535", 65535, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkt := rawQuery(77, c.qtype, dns.ClassIN, 1<<8, "host.example.com")
			resp := h.srv.Answer(pkt)
			rc, an := header(t, resp)
			if rc != dns.RcodeSuccess || an != c.answers {
				t.Fatalf("rcode %d, %d answers, want NOERROR and %d", rc, an, c.answers)
			}
			for _, a := range answerAddrs(t, resp) {
				if !pool.Contains(a) {
					t.Fatalf("answer %s is not synthetic", a)
				}
			}
			if len(resp) != len(pkt)+16*c.answers {
				t.Fatalf("response of %d bytes for a query of %d", len(resp), len(pkt))
			}
		})
	}
	for _, class := range []uint16{0, 2, 3, 4, 254, 255} {
		if rc, an := header(t, h.srv.Answer(rawQuery(1, dns.TypeA, class, 0, "host.example.com"))); rc != dns.RcodeRefused || an != 0 {
			t.Errorf("class %d: rcode %d, %d answers, want REFUSED", class, rc, an)
		}
	}
	for op := 1; op < 16; op++ {
		if rc, an := header(t, h.srv.Answer(rawQuery(1, dns.TypeA, dns.ClassIN, uint16(op)<<11, "host.example.com"))); rc != dns.RcodeNotImp || an != 0 {
			t.Errorf("opcode %d: rcode %d, %d answers, want NOTIMP", op, rc, an)
		}
	}
}

// A DNS tunnel puts data in the labels and reads data from the answers.
// Here the answer depends on nothing outside the proxy: one synthetic
// address or none, the same on every ask, and the labels reach no log.
func TestBehaviorTunnelShapedQueries(t *testing.T) {
	h := start(t, Config{})
	secret := testkit.GitHub(41)
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(secret)))
	var names []string
	for i := 0; i+16 <= len(enc); i += 16 {
		names = append(names, fmt.Sprintf("%s.%d.t.tunnel.example.com", enc[i:i+16], i/16))
	}
	names = append(names, enc[:60]+"."+enc[:60]+"."+enc[:60]+".x.tunnel.example.com", "dnscat."+enc[:40]+".example.com")
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, 16, 10, 5, 15} {
		for i, name := range names {
			pkt := rawQuery(uint16(i), qtype, dns.ClassIN, 1<<8, name)
			first, second := h.srv.Answer(pkt), h.srv.Answer(pkt)
			if string(first) != string(second) {
				t.Fatalf("type %d %s: the answer changes between asks", qtype, name)
			}
			rc, an := header(t, first)
			if rc != dns.RcodeSuccess || (qtype == dns.TypeA) != (an == 1) || len(first) != len(pkt)+16*an {
				t.Fatalf("type %d %s: rcode %d, %d answers, %d bytes", qtype, name, rc, an, len(first))
			}
			for _, a := range answerAddrs(t, first) {
				if !pool.Contains(a) {
					t.Fatalf("answer %s is not synthetic", a)
				}
			}
		}
	}
	// Over the sockets too, with a stub resolver: TXT has nothing to say.
	if txt, err := h.resolver("udp").LookupTXT(t.Context(), names[0]+"."); err == nil && len(txt) > 0 {
		t.Fatalf("TXT answer %q", txt)
	}
	logged := h.logs.String()
	if !strings.Contains(logged, "dns query") {
		t.Fatal("queries are not logged at all")
	}
	testkit.AssertNoLeak(t, logged, "the sinkhole's log", enc, secret)
	// The gateway learns the full name, to decide on it.
	addrs := answerAddrs(t, h.srv.Answer(rawQuery(1, dns.TypeA, dns.ClassIN, 0, names[0])))
	if got, ok := h.srv.Lookup(addrs[0]); !ok || got.Name != names[0] || got.Marker {
		t.Fatalf("Lookup(%s) = %+v %v", addrs[0], got, ok)
	}
}

// Names differ only by case or not at all: one address. Addresses outside
// the pool, unassigned ones and IPv6 ones stand for nothing.
func TestBehaviorLookup(t *testing.T) {
	h := start(t, Config{})
	lower := answerAddrs(t, h.srv.Answer(rawQuery(1, dns.TypeA, dns.ClassIN, 0, "api.example.com")))[0]
	upper := answerAddrs(t, h.srv.Answer(rawQuery(2, dns.TypeANY, dns.ClassIN, 0, "API.Example.COM")))[0]
	if lower != upper {
		t.Fatalf("case changes the address: %s and %s", lower, upper)
	}
	if got, ok := h.srv.Lookup(lower); !ok || got.Name != "api.example.com" {
		t.Fatalf("Lookup = %+v %v", got, ok)
	}
	// AAAA and TXT queries assign nothing: asking is not a reason to connect.
	h.srv.Answer(rawQuery(3, dns.TypeAAAA, dns.ClassIN, 0, "never-a.example.com"))
	h.srv.Answer(rawQuery(3, 16, dns.ClassIN, 0, "never-a.example.com"))
	h.srv.mu.Lock()
	_, assigned := h.srv.names["never-a.example.com"]
	h.srv.mu.Unlock()
	if assigned {
		t.Error("a query without an A answer took an address")
	}
	for name, a := range map[string]string{
		"outside the pool":     "198.20.0.1",
		"a real address":       "93.184.215.14",
		"unassigned":           lower.Next().Next().String(),
		"IPv6":                 "2001:db8::1",
		"loopback":             "127.0.0.1",
		"the reserved address": "192.0.2.1",
	} {
		if got, ok := h.srv.Lookup(netip.MustParseAddr(a)); ok {
			t.Errorf("%s (%s) stands for %+v", name, a, got)
		}
	}
}

// tcpExchange writes raw bytes to the sinkhole's TCP port, half-closes if
// asked, and returns everything the server sends until it closes.
func tcpExchange(t *testing.T, addr string, halfClose bool, writes ...[]byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	for _, w := range writes {
		if _, err := c.Write(w); err != nil {
			break // the server already closed
		}
	}
	if halfClose {
		c.(*net.TCPConn).CloseWrite()
	}
	out, err := io.ReadAll(c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the server kept the connection open; read %x so far", out)
	}
	return out
}

func framed(pkt []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(pkt))), pkt...)
}

// frames splits a TCP stream into its length-prefixed messages.
func frames(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(binary.BigEndian.Uint16(b)) {
			t.Fatalf("broken framing: %x", b)
		}
		n := int(binary.BigEndian.Uint16(b))
		out = append(out, b[2:2+n])
		b = b[2+n:]
	}
	return out
}

// DNS over TCP: length-prefixed messages, several per connection. A frame
// the server can't use ends the connection without an answer, and the
// server keeps serving others.
func TestBehaviorTCPFraming(t *testing.T) {
	h := start(t, Config{})
	q := func(id uint16, name string) []byte { return rawQuery(id, dns.TypeA, dns.ClassIN, 0, name) }
	pointerLoop := append(q(5, "a")[:12], 0xc0, 0x0c, 0, 1, 0, 1)
	bytewise := func(b []byte) [][]byte {
		var out [][]byte
		for i := range b {
			out = append(out, b[i:i+1])
		}
		return out
	}
	for _, c := range []struct {
		name      string
		halfClose bool // the client ends its side; otherwise the server must end the connection
		writes    [][]byte
		wantIDs   []uint16
		wantRcode int
	}{
		{"one query", true, [][]byte{framed(q(1, "a.example.com"))}, []uint16{1}, dns.RcodeSuccess},
		{"three queries in one write", true, [][]byte{append(append(framed(q(1, "a.example")), framed(q(2, "b.example"))...), framed(q(3, "c.example"))...)}, []uint16{1, 2, 3}, dns.RcodeSuccess},
		{"a query sent byte by byte", true, bytewise(framed(q(4, "slow.example.com"))), []uint16{4}, dns.RcodeSuccess},
		{"a malformed query gets FORMERR", true, [][]byte{framed(pointerLoop)}, []uint16{5}, dns.RcodeFormatError},
		{"an empty frame ends the connection", false, [][]byte{{0, 0}}, nil, 0},
		{"a frame over 4096 bytes ends the connection", false, [][]byte{{0x10, 0x01}}, nil, 0},
		{"the largest length ends the connection", false, [][]byte{{0xff, 0xff}, make([]byte, 600)}, nil, 0},
		{"a frame that is no query ends the connection", false, [][]byte{framed([]byte{1, 2, 3})}, nil, 0},
		{"a response sent as a query ends the connection", false, [][]byte{framed(rawQuery(6, dns.TypeA, dns.ClassIN, 1<<15, "a"))}, nil, 0},
		{"a frame cut short, then the client's end", true, [][]byte{framed(q(7, "cut.example.com"))[:12]}, nil, 0},
		{"half a length prefix, then the client's end", true, [][]byte{{0}}, nil, 0},
		{"nothing, then the client's end", true, nil, nil, 0},
		{"a good query, then junk: the first is answered", false, [][]byte{append(framed(q(8, "ok.example")), framed([]byte{9})...)}, []uint16{8}, dns.RcodeSuccess},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := frames(t, tcpExchange(t, h.tcp, c.halfClose, c.writes...))
			if len(got) != len(c.wantIDs) {
				t.Fatalf("%d answers, want %d: %x", len(got), len(c.wantIDs), got)
			}
			for i, resp := range got {
				rc, _ := header(t, resp)
				if binary.BigEndian.Uint16(resp) != c.wantIDs[i] || rc != c.wantRcode {
					t.Errorf("answer %d: id %d rcode %d", i, binary.BigEndian.Uint16(resp), rc)
				}
			}
		})
	}
	if _, err := lookup(t, h.resolver("tcp"), "ip4", "still.alive."); err != nil {
		t.Fatalf("the server stopped: %v", err)
	}
}

// UDP: junk and oversized datagrams get no answer or a small one, and the
// server keeps serving. A datagram is answered to its sender only.
func TestBehaviorUDPDatagrams(t *testing.T) {
	h := start(t, Config{})
	conn, err := net.Dial("udp", h.udp)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	big := append(rawQuery(21, dns.TypeA, dns.ClassIN, 0, "big.example.com"), make([]byte, 8000)...)
	for _, junk := range [][]byte{{0}, make([]byte, 11), rawQuery(20, dns.TypeA, dns.ClassIN, 1<<15, "a"), big} {
		if _, err := conn.Write(junk); err != nil {
			t.Fatal(err)
		}
	}
	// The next real query is answered, and the first answer read is either
	// the oversized query's (its question fits the buffer) or this one's.
	if _, err := conn.Write(rawQuery(22, dns.TypeA, dns.ClassIN, 0, "after.example.com")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("no answer after junk: %v", err)
		}
		if n > 512 {
			t.Fatalf("an answer of %d bytes", n)
		}
		id := binary.BigEndian.Uint16(buf)
		if id == 20 {
			t.Fatal("a response packet was answered (reflection loop)")
		}
		if id == 22 {
			break
		}
	}
}
