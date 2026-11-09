package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

// query builds a DNS query packet by hand, independently of the code under test.
func query(id uint16, flags uint16, qtype, qclass uint16, labels ...string) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = append(b, 0, 1, 0, 0, 0, 0, 0, 0) // one question
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, qclass)
}

func TestParseQuery(t *testing.T) {
	q, err := ParseQuery(query(0xbeef, flagRD, TypeA, ClassIN, "WWW", "Example", "com"))
	if err != nil {
		t.Fatal(err)
	}
	if q.ID != 0xbeef || !q.RD || q.Question.Name != "www.example.com" || q.Question.Type != TypeA || q.Question.Class != ClassIN {
		t.Fatalf("got %+v", q)
	}
	// The root name.
	if q, err = ParseQuery(query(1, 0, TypeA, ClassIN)); err != nil || q.Question.Name != "" {
		t.Fatalf("root: %+v %v", q, err)
	}
}

func TestParseQueryRejectsMalformed(t *testing.T) {
	long := make([]string, 0)
	for range 5 {
		long = append(long, string(bytes.Repeat([]byte{'a'}, 63)))
	}
	ok := query(7, 0, TypeA, ClassIN, "a", "b")
	withCount := func(n byte) []byte { b := bytes.Clone(ok); b[5] = n; return b }
	pointer := append(bytes.Clone(ok[:12]), 0xc0, 0x0c, 0, 1, 0, 1)
	for name, pkt := range map[string][]byte{
		"empty":                 nil,
		"short header":          ok[:11],
		"truncated question":    ok[:len(ok)-1],
		"no question":           withCount(0),
		"two questions":         withCount(2),
		"name over 255 bytes":   query(7, 0, TypeA, ClassIN, long...),
		"compression pointer":   pointer,
		"label with a dot":      query(7, 0, TypeA, ClassIN, "a.b", "c"),
		"label with a space":    query(7, 0, TypeA, ClassIN, "a b"),
		"label with a NUL byte": query(7, 0, TypeA, ClassIN, "a\x00b"),
		"a response, not query": query(7, flagQR, TypeA, ClassIN, "a"),
	} {
		_, err := ParseQuery(pkt)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		var fe *FormatError
		if len(pkt) >= 12 && name != "a response, not query" && !errors.As(err, &fe) {
			t.Errorf("%s: want a FormatError carrying the ID, got %v", name, err)
		}
	}
}

// parseAnswers decodes a response independently of the code under test.
func parseAnswers(t *testing.T, b []byte) (id uint16, flags uint16, addrs []netip.Addr, ttl uint32) {
	t.Helper()
	if len(b) < 12 {
		t.Fatalf("response too short: %x", b)
	}
	id, flags = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
	qd, an := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:])
	off := 12
	for range qd {
		for b[off] != 0 {
			off += int(b[off]) + 1
		}
		off += 5
	}
	for range an {
		if b[off]&0xc0 != 0xc0 {
			t.Fatalf("answer name is not a pointer")
		}
		off += 2
		typ := binary.BigEndian.Uint16(b[off:])
		ttl = binary.BigEndian.Uint32(b[off+4:])
		n := int(binary.BigEndian.Uint16(b[off+8:]))
		off += 10
		if typ == TypeA && n == 4 {
			addrs = append(addrs, netip.AddrFrom4([4]byte(b[off:off+4])))
		}
		off += n
	}
	if off != len(b) {
		t.Fatalf("trailing bytes in response")
	}
	return id, flags, addrs, ttl
}

func TestResponse(t *testing.T) {
	q, err := ParseQuery(query(0x1234, flagRD, TypeA, ClassIN, "example", "com"))
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("198.18.0.7")
	id, flags, addrs, ttl := parseAnswers(t, Response(q, RcodeSuccess, []netip.Addr{addr}, 1))
	if id != 0x1234 || flags&flagQR == 0 || flags&flagRD == 0 || flags&flagRA == 0 || flags&0xf != RcodeSuccess {
		t.Fatalf("header wrong: id %x flags %016b", id, flags)
	}
	if len(addrs) != 1 || addrs[0] != addr || ttl != 1 {
		t.Fatalf("answers %v ttl %d", addrs, ttl)
	}
	// NODATA and NXDOMAIN carry no answers.
	for _, rc := range []int{RcodeSuccess, RcodeNameError, RcodeRefused} {
		_, flags, addrs, _ := parseAnswers(t, Response(q, rc, nil, 1))
		if flags&0xf != uint16(rc) || len(addrs) != 0 {
			t.Fatalf("rcode %d: flags %016b answers %v", rc, flags, addrs)
		}
	}
	// A FORMERR reply needs only the ID.
	id, flags, _, _ = parseAnswers(t, ErrorResponse(0x4321, RcodeFormatError))
	if id != 0x4321 || flags&0xf != RcodeFormatError || flags&flagQR == 0 {
		t.Fatalf("error response: %x %016b", id, flags)
	}
}

func FuzzParseQuery(f *testing.F) {
	f.Add(query(1, flagRD, TypeA, ClassIN, "example", "com"))
	f.Add(query(2, 0, TypeAAAA, ClassIN, "__redacted_ip_0123456789abcdef0123456789abcdef__"))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c})
	f.Fuzz(func(t *testing.T, b []byte) {
		q, err := ParseQuery(b)
		if err != nil {
			return
		}
		// Whatever parses must produce a well-formed response.
		resp := Response(q, RcodeSuccess, []netip.Addr{netip.MustParseAddr("198.18.0.1")}, 1)
		if again, err := ParseQuery(query(q.ID, 0, q.Question.Type, q.Question.Class, splitLabels(q.Question.Name)...)); err != nil || again.Question != q.Question {
			t.Fatalf("round trip of %+v: %+v %v", q, again, err)
		}
		if len(resp) < 12 || binary.BigEndian.Uint16(resp) != q.ID {
			t.Fatalf("bad response %x", resp)
		}
	})
}

func splitLabels(name string) []string {
	if name == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return out
}
