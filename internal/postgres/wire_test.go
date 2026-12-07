package postgres

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"testing/iotest"
)

func startupPacket(version uint32, kv ...string) []byte {
	var body []byte
	for _, s := range kv {
		body = append(append(body, s...), 0)
	}
	body = append(body, 0)
	return append(binary.BigEndian.AppendUint32(be32(8+len(body)), version), body...)
}

func TestFrames(t *testing.T) {
	pkt := startupPacket(196608, "user", "app", "database", "db")
	rest := []byte("NEXT")
	// One byte at a time, and nothing read past the packet.
	r := bytes.NewReader(append(bytes.Clone(pkt), rest...))
	code, got, err := readStartup(iotest.OneByteReader(r))
	if err != nil || code != 196608 || !bytes.Equal(got, pkt) || r.Len() != len(rest) {
		t.Fatalf("startup: %d %q %v, %d left", code, got, err, r.Len())
	}
	msg := message('p', []byte("secret"), []byte{0})
	r = bytes.NewReader(append(bytes.Clone(msg), rest...))
	typ, body, err := readMessage(iotest.OneByteReader(r), maxPassword)
	if err != nil || typ != 'p' || string(body) != "secret\x00" || r.Len() != len(rest) {
		t.Fatalf("message: %c %q %v, %d left", typ, body, err, r.Len())
	}
	// Lengths out of bounds are refused before anything is allocated or read.
	for _, n := range []uint32{0, 7, maxStartup + 1, 1 << 31, 0xffffffff} {
		if _, _, err := readStartup(bytes.NewReader(binary.BigEndian.AppendUint32(be32(int(n)), 196608))); err != errFrame {
			t.Errorf("startup of length %d: %v", n, err)
		}
	}
	for _, n := range []uint32{0, 3, 4 + maxPassword + 1, 1 << 31, 0xffffffff} {
		if _, _, err := readMessage(bytes.NewReader(append([]byte{'p'}, be32(int(n))...)), maxPassword); err != errFrame {
			t.Errorf("message of length %d: %v", n, err)
		}
	}
	if _, _, err := readMessage(bytes.NewReader(msg[:len(msg)-1]), maxPassword); err != io.ErrUnexpectedEOF {
		t.Errorf("a cut message: %v", err)
	}
}

func TestStartupUser(t *testing.T) {
	for _, c := range []struct {
		pkt  []byte
		user string
		ok   bool
	}{
		{startupPacket(196608, "user", "app", "database", "db"), "app", true},
		{startupPacket(196610, "database", "db", "_pq_.x", "1", "user", "u2"), "u2", true},
		{startupPacket(196608, "database", "db"), "", false},
		{startupPacket(196608, "user", ""), "", false},
		{startupPacket(196608), "", false},
		{append(be32(8), 0, 3, 0, 0), "", false},                                       // no terminator
		{append(startupPacket(196608, "user", "app"), 'x'), "", false},                 // bytes after the terminator
		{startupPacket(196608, "user"), "", false},                                     // a name without a value
		{startupPacket(196608, "database", "db", "", "", "user", "late"), "", false},   // the server stops at the empty name
		{bytes.TrimSuffix(startupPacket(196608, "user", "app"), []byte{0}), "", false}, // the list's own zero byte is missing
		{startupPacket(196608, "user", "first", "user", "second"), "first", true},
	} {
		if u, ok := startupUser(c.pkt); u != c.user || ok != c.ok {
			t.Errorf("%q: %q %v", c.pkt[8:], u, ok)
		}
	}
}

func TestErrorResponse(t *testing.T) {
	typ, body, err := readMessage(bytes.NewReader(errorResponse("28000", "why")), maxServer)
	if err != nil || typ != 'E' || string(body) != "SFATAL\x00VFATAL\x00C28000\x00Mredaction proxy: why\x00\x00" {
		t.Fatalf("%c %q %v", typ, body, err)
	}
}

// The frame readers take any bytes without a panic, never return more
// than their bounds and never read past the frame they return.
func FuzzFrames(f *testing.F) {
	f.Add(startupPacket(196608, "user", "app"))
	f.Add(message('R', be32(authSASL), []byte("SCRAM-SHA-256\x00\x00")))
	f.Add([]byte{0, 0, 0, 8, 4, 210, 22, 47})
	f.Add([]byte{'p', 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		if _, pkt, err := readStartup(r); err == nil {
			if len(pkt) < 8 || len(pkt) > maxStartup || len(b)-r.Len() != len(pkt) || !bytes.Equal(pkt, b[:len(pkt)]) {
				t.Fatalf("startup packet of %d bytes from %d, %d left", len(pkt), len(b), r.Len())
			}
			startupUser(pkt)
		}
		r = bytes.NewReader(b)
		if _, body, err := readMessage(r, maxPassword); err == nil {
			if len(body) > maxPassword || len(b)-r.Len() != 5+len(body) {
				t.Fatalf("message body of %d bytes from %d, %d left", len(body), len(b), r.Len())
			}
		}
	})
}
