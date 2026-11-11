package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// rawName is a query whose name section is given byte for byte, for names
// the label builder can't express (pointers, reserved label types).
func rawName(name []byte, tail ...byte) []byte {
	b := []byte{0, 9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	b = append(b, name...)
	if tail == nil {
		tail = []byte{0, 1, 0, 1}
	}
	return append(b, tail...)
}

// nameOfLength returns labels whose dotted form is exactly n bytes long.
func nameOfLength(n int) []string {
	var labels []string
	for n > 0 {
		l := min(n, 63)
		if n-l == 1 { // a lone dot can't end the name
			l--
		}
		labels = append(labels, strings.Repeat("a", l))
		n -= l + 1
	}
	return labels
}

// What the parser accepts and refuses, one wire-level property per case.
// The sinkhole answers whatever parses, so the parser is the gate.
func TestBehaviorParseQuery(t *testing.T) {
	for _, c := range []struct {
		name   string
		pkt    []byte
		accept bool
		gap    testkit.Gap
	}{
		{"a 63-byte label, the longest", query(1, 0, TypeA, ClassIN, strings.Repeat("a", 63), "com"), true, testkit.Works},
		{"a 64-byte label is a reserved label type", rawName(append(append([]byte{64}, bytes.Repeat([]byte{'a'}, 64)...), 0)), false, testkit.Works},
		{"the root name", query(1, 0, TypeA, ClassIN), true, testkit.Works},
		{"a name of 253 bytes, the longest on the wire", query(1, 0, TypeA, ClassIN, nameOfLength(253)...), true, testkit.Works},
		// RFC 1035 limits a name to 255 bytes on the wire: 253 as dotted text.
		{"a name of 254 bytes", query(1, 0, TypeA, ClassIN, nameOfLength(254)...), false, testkit.Wrong},
		{"a name of 255 bytes", query(1, 0, TypeA, ClassIN, nameOfLength(255)...), false, testkit.Wrong},
		{"a name of 256 bytes", query(1, 0, TypeA, ClassIN, nameOfLength(256)...), false, testkit.Works},
		{"a pointer to itself (loop)", rawName([]byte{0xc0, 0x0c}), false, testkit.Works},
		{"a pointer after a label, back to the name (loop)", rawName([]byte{1, 'a', 0xc0, 0x0c}), false, testkit.Works},
		{"a pointer past the packet", rawName([]byte{0xc0, 0xff}), false, testkit.Works},
		{"a pointer into the header", rawName([]byte{0xc0, 0x00}), false, testkit.Works},
		{"a pointer cut in half", rawName([]byte{0xc0}, []byte{}...)[:13], false, testkit.Works},
		{"an extended label type (0x41)", rawName([]byte{0x41, 1, 0}), false, testkit.Works},
		{"a label type 0x80", rawName([]byte{0x80, 'a', 0}), false, testkit.Works},
		{"a label longer than the packet", rawName([]byte{40, 'a', 'b'}, []byte{}...)[:15], false, testkit.Works},
		{"a name without its end", rawName([]byte{1, 'a'}, []byte{}...)[:14], false, testkit.Works},
		{"type and class cut short", rawName([]byte{1, 'a', 0}, 0, 1, 0), false, testkit.Works},
		{"an underscore label (_dmarc)", query(1, 0, 16, ClassIN, "_dmarc", "example", "com"), true, testkit.Works},
		{"a punycode label", query(1, 0, TypeA, ClassIN, "xn--bcher-kva", "example"), true, testkit.Works},
		{"raw UTF-8 in a label", query(1, 0, TypeA, ClassIN, "b\xc3\xbccher", "example"), false, testkit.Works},
		{"a DEL byte in a label", query(1, 0, TypeA, ClassIN, "a\x7fb"), false, testkit.Works},
		{"a tab in a label", query(1, 0, TypeA, ClassIN, "a\tb"), false, testkit.Works},
		{"a newline in a label (log injection)", query(1, 0, TypeA, ClassIN, "a\nb"), false, testkit.Works},
		{"an EDNS record after the question", append(query(1, 0, TypeA, ClassIN, "example", "com"), 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0), true, testkit.Works},
		{"65535 questions announced, one sent", func() []byte { b := query(1, 0, TypeA, ClassIN, "a"); b[4], b[5] = 0xff, 0xff; return b }(), false, testkit.Works},
		{"a response (QR set)", query(1, flagQR, TypeA, ClassIN, "a"), false, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			q, err := ParseQuery(c.pkt)
			testkit.Check(t, c.gap, (err == nil) == c.accept, "accepted=%v (err %v, name of %d bytes), want accepted=%v", err == nil, err, len(q.Question.Name), c.accept)
		})
	}
}

// A malformed query whose header can be read is answered by ID (FORMERR);
// a packet that is no query at all gets nothing.
func TestBehaviorParseErrorsCarryTheID(t *testing.T) {
	for _, c := range []struct {
		name   string
		pkt    []byte
		wantID bool
	}{
		{"pointer loop", rawName([]byte{0xc0, 0x0c}), true},
		{"two questions", func() []byte { b := query(9, 0, TypeA, ClassIN, "a"); b[5] = 2; return b }(), true},
		{"truncated name", rawName([]byte{5, 'a'}, []byte{}...)[:14], true},
		{"eleven bytes", make([]byte, 11), false},
		{"a response", query(9, flagQR, TypeA, ClassIN, "a"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseQuery(c.pkt)
			var fe *FormatError
			if errors.As(err, &fe) != c.wantID {
				t.Fatalf("FormatError=%v, want %v (%v)", !c.wantID, c.wantID, err)
			}
			if c.wantID && (fe.ID != 9 || !strings.Contains(fe.Error(), "malformed")) {
				t.Fatalf("FormatError %+v", fe)
			}
		})
	}
}

// No prefix of a valid query and no single corrupted byte makes the parser
// panic or read past the packet; whatever still parses is answered with a
// well-formed response for the same ID.
func TestBehaviorParseSurvivesCutsAndFlips(t *testing.T) {
	valid := query(0x1111, flagRD, TypeA, ClassIN, "data-"+strings.ToLower(testkit.Entropy(40, 3)), "tunnel", "example", "com")
	for n := 0; n < len(valid); n++ {
		if _, err := ParseQuery(valid[:n]); err == nil {
			t.Fatalf("a query cut to %d of %d bytes parsed", n, len(valid))
		}
	}
	for i := range valid {
		for _, v := range []byte{0x00, 0x3f, 0x40, 0x80, 0xc0, 0xff} {
			b := bytes.Clone(valid)
			b[i] = v
			q, err := ParseQuery(b)
			if err != nil {
				continue
			}
			resp := Response(q, RcodeSuccess, []netip.Addr{netip.MustParseAddr("198.18.0.1")}, 1)
			if binary.BigEndian.Uint16(resp) != q.ID || len(resp) > len(b)+16 {
				t.Fatalf("byte %d=%#x: response %x", i, v, resp)
			}
		}
	}
}

// The response says only what the sinkhole decided: the query's ID, opcode
// and question come back as sent (mixed case included), and each answer is
// an A record of 16 bytes. Nothing else of the query is echoed, so a
// response is never more than 16 bytes per address longer than its query.
func TestBehaviorResponseShape(t *testing.T) {
	addr := netip.MustParseAddr("198.18.3.4")
	for _, c := range []struct {
		name    string
		pkt     []byte
		rcode   int
		answers []netip.Addr
	}{
		{"mixed case is echoed as sent", query(0xbeef, flagRD, TypeA, ClassIN, "ExAmPlE", "CoM"), RcodeSuccess, []netip.Addr{addr}},
		{"no recursion desired", query(0xbeef, 0, TypeA, ClassIN, "example", "com"), RcodeSuccess, []netip.Addr{addr}},
		{"NXDOMAIN", query(0xbeef, flagRD, TypeA, ClassIN, "example", "com"), RcodeNameError, nil},
		{"the longest name", query(0xbeef, flagRD, TypeA, ClassIN, nameOfLength(253)...), RcodeSuccess, []netip.Addr{addr}},
		{"a non-QUERY opcode", query(0xbeef, 2<<11, TypeA, ClassIN, "a"), RcodeNotImp, nil},
		{"an EDNS record is not echoed", append(query(0xbeef, 0, TypeA, ClassIN, "example", "com"), 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0), RcodeSuccess, []netip.Addr{addr}},
	} {
		t.Run(c.name, func(t *testing.T) {
			q, err := ParseQuery(c.pkt)
			if err != nil {
				t.Fatal(err)
			}
			resp := Response(q, c.rcode, c.answers, 1)
			id, flags, addrs, _ := parseAnswers(t, resp)
			sent := binary.BigEndian.Uint16(c.pkt[2:])
			if id != 0xbeef || flags&flagQR == 0 || flags&0xf != uint16(c.rcode) || flags&flagRD != sent&flagRD || flags&(0xf<<11) != sent&(0xf<<11) {
				t.Fatalf("header: id %x flags %016b (query flags %016b)", id, flags, sent)
			}
			if flags&(1<<9) != 0 {
				t.Fatal("truncation bit set: the client would retry elsewhere")
			}
			if len(addrs) != len(c.answers) || (len(addrs) == 1 && addrs[0] != addr) {
				t.Fatalf("answers %v", addrs)
			}
			question := c.pkt[headerLen : headerLen+len(q.raw)]
			if !bytes.Equal(resp[headerLen:headerLen+len(q.raw)], question) {
				t.Fatalf("question not echoed as sent")
			}
			if len(resp) != headerLen+len(q.raw)+16*len(c.answers) || len(resp) > 512 {
				t.Fatalf("response of %d bytes for a query of %d", len(resp), len(c.pkt))
			}
			if ar := binary.BigEndian.Uint16(resp[10:]); ar != 0 {
				t.Fatalf("%d additional records", ar)
			}
		})
	}
	if e := ErrorResponse(7, RcodeFormatError); len(e) != headerLen || e[2]&0x80 == 0 || e[3]&0xf != RcodeFormatError {
		t.Fatalf("error response %x", e)
	}
}
