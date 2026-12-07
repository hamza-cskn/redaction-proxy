package mysql

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
)

// A packet is read to its last byte and no further, however it comes.
func TestReadPacket(t *testing.T) {
	stream := append(packet(3, []byte("hello")), "the next bytes"...)
	for _, r := range []io.Reader{bytes.NewReader(stream), iotest.OneByteReader(bytes.NewReader(stream))} {
		seq, p, err := readPacket(r, 5)
		if err != nil || seq != 3 || string(p) != "hello" {
			t.Fatalf("%d %q %v", seq, p, err)
		}
		if rest, _ := io.ReadAll(r); string(rest) != "the next bytes" {
			t.Fatalf("read ahead: %q is left", rest)
		}
	}
	if seq, _, err := readPacket(bytes.NewReader(packet(7, make([]byte, 6))), 5); err != errFrame || seq != 7 {
		t.Fatalf("a packet over the bound: %d %v", seq, err)
	}
	if _, _, err := readPacket(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0}), 1<<16); err != errFrame {
		t.Fatalf("the longest packet: %v", err)
	}
	if _, _, err := readPacket(bytes.NewReader(packet(0, []byte("cut"))[:6]), 5); err != io.ErrUnexpectedEOF {
		t.Fatalf("a packet cut short: %v", err)
	}
	if _, p, err := readPacket(bytes.NewReader(packet(0)), 5); err != nil || len(p) != 0 {
		t.Fatalf("an empty packet: %q %v", p, err)
	}
}

func TestParseGreeting(t *testing.T) {
	nonce := []byte("0123456789abcdefghij")
	const caps = capProtocol41 | capSecureConnection | capPluginAuth | capSSL | capMultiFactor
	p := greetingPacket(caps, nonce, cachingSHA2, false)
	g, ok := parseGreeting(p)
	if !ok || g.caps != caps || string(g.nonce) != string(nonce) || g.plugin != cachingSHA2 {
		t.Fatalf("%+v %v", g, ok)
	}
	g.putCaps(p, caps&^capMultiFactor)
	if again, ok := parseGreeting(p); !ok || again.caps != caps&^capMultiFactor || again.plugin != cachingSHA2 || string(again.nonce) != string(nonce) {
		t.Fatalf("after the capabilities were written: %+v %v", again, ok)
	}
	// A plugin name that no zero byte ends, as old servers sent it.
	if g, ok := parseGreeting(p[:len(p)-1]); !ok || g.plugin != cachingSHA2 {
		t.Fatalf("a name without its end: %+v %v", g, ok)
	}
	for name, bad := range map[string][]byte{
		"empty":                       nil,
		"protocol 9":                  append([]byte{9}, p[1:]...),
		"a version without an end":    {10, '8', '.', '0'},
		"cut in the fixed part":       p[:40],
		"cut in the nonce":            p[:len(p)-len(cachingSHA2)-5],
		"without pluggable auth":      greetingPacket(caps&^capPluginAuth, nonce, "", false),
		"before protocol 4.1":         greetingPacket(caps&^capProtocol41, nonce, "", false),
		"without the 4.1 nonce":       greetingPacket(caps&^capSecureConnection, nonce, "", false),
		"an error in place of one":    {0xff, 0x69, 0x04, 'n', 'o'},
		"a length of data never sent": append(bytes.Clone(p[:len("8.4.3-rig")+2+20]), append([]byte{255}, p[len("8.4.3-rig")+2+21:]...)...),
	} {
		if g, ok := parseGreeting(bad); ok {
			t.Errorf("%s: %+v", name, g)
		}
	}
}

func TestParseResponse(t *testing.T) {
	auth := bytes.Repeat([]byte{0xab}, 32)
	for name, caps := range map[string]uint32{
		"a length-encoded answer": clientCaps,
		"a length in one byte":    clientCaps &^ capLenencAuth,
		"no database":             clientCaps &^ capConnectWithDB,
		"no attributes":           clientCaps &^ capConnectAttrs,
	} {
		p := responsePacket(caps, auth, cachingSHA2)
		if caps&capConnectWithDB == 0 {
			p = bytes.Replace(p, []byte("appdb\x00"), nil, 1)
		}
		r, ok := parseResponse(p)
		if !ok || r.caps != caps || !bytes.Equal(r.auth, auth) || r.plugin != cachingSHA2 {
			t.Errorf("%s: %+v %v", name, r, ok)
		}
		// The answer is the packet's own bytes: written, it is changed there.
		copy(r.auth, bytes.Repeat([]byte{0xcd}, 32))
		if !bytes.Contains(p, bytes.Repeat([]byte{0xcd}, 32)) || bytes.Contains(p, []byte{0xab}) {
			t.Errorf("%s: the answer is not in the packet", name)
		}
	}
	// A long answer, its length in two bytes.
	long := bytes.Repeat([]byte{1}, 300)
	if r, ok := parseResponse(responsePacket(clientCaps, long, clearPassword)); !ok || !bytes.Equal(r.auth, long) || r.plugin != clearPassword {
		t.Errorf("a long answer: %v", ok)
	}
	// A client from before pluggable authentication: the answer ends in a
	// zero byte, or has its length in a byte, and the plugin is the old one.
	old := uint32(clientCaps &^ (capPluginAuth | capLenencAuth | capConnectAttrs))
	if r, ok := parseResponse(responsePacket(old, auth[:20], "")); !ok || !bytes.Equal(r.auth, auth[:20]) || r.plugin != nativePassword {
		t.Errorf("without pluggable authentication: %+v %v", r, ok)
	}
	if r, ok := parseResponse(responsePacket(old&^capSecureConnection, []byte("abc"), "")); !ok || string(r.auth) != "abc" || r.plugin != nativePassword {
		t.Errorf("an answer a zero byte ends: %+v %v", r, ok)
	}
	// No answer, and a plugin's name that nothing ends.
	p := responsePacket(clientCaps&^capConnectAttrs, nil, nativePassword)
	if r, ok := parseResponse(p[:len(p)-1]); !ok || len(r.auth) != 0 || r.plugin != nativePassword {
		t.Errorf("no answer: %+v %v", r, ok)
	}
	good := responsePacket(clientCaps, auth, cachingSHA2)
	for name, bad := range map[string][]byte{
		"empty":                    nil,
		"a request for TLS":        good[:responseHead],
		"a user without an end":    good[:responseHead+3],
		"no answer at all":         good[:responseHead+4],
		"an answer cut short":      good[:responseHead+4+1+31],
		"before protocol 4.1":      responsePacket(clientCaps&^capProtocol41, auth, cachingSHA2),
		"a length of eight bytes":  bytes.Replace(good, []byte("app\x00\x20"), []byte("app\x00\xfe"), 1),
		"a length that is NULL":    bytes.Replace(good, []byte("app\x00\x20"), []byte("app\x00\xfb"), 1),
		"a length of three bytes":  bytes.Replace(good, []byte("app\x00\x20"), []byte("app\x00\xfd"), 1),
		"two bytes of length, cut": append(bytes.Clone(good[:responseHead+4]), 0xfc, 1),
	} {
		if r, ok := parseResponse(bad); ok {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestSwitchRequest(t *testing.T) {
	nonce := []byte("0123456789abcdefghij")
	for _, c := range []struct {
		p      string
		plugin string
		nonce  string
	}{
		{"\xfemysql_native_password\x000123456789abcdefghij\x00", nativePassword, string(nonce)},
		{"\xfecaching_sha2_password\x000123456789abcdefghij", cachingSHA2, string(nonce)},
		{"\xfemysql_clear_password\x00", clearPassword, ""},
		{"\xfemysql_clear_password", clearPassword, ""},
		{"\xfemysql_native_password\x000123456789abcdefghijk", nativePassword, "0123456789abcdefghijk"},
		{"\xfe", "", ""},
	} {
		if plugin, nonce := switchRequest([]byte(c.p)); plugin != c.plugin || string(nonce) != c.nonce {
			t.Errorf("%q: %q %q", c.p, plugin, nonce)
		}
	}
	if !bytes.Equal(switchPacket(nativePassword, nonce), []byte("\xfemysql_native_password\x000123456789abcdefghij\x00")) {
		t.Error("the rig's request is not a server's")
	}
}

// Whatever a server or a client sends: the parsers do not panic, an
// answer they return lies in the packet, and a nonce has its length.
func FuzzPackets(f *testing.F) {
	nonce := []byte("0123456789abcdefghij")
	f.Add(greetingPacket(clientCaps|capSSL, nonce, cachingSHA2, false))
	f.Add(greetingPacket(clientCaps, nonce, nativePassword, true))
	f.Add(responsePacket(clientCaps, bytes.Repeat([]byte{7}, 32), cachingSHA2))
	f.Add(responsePacket(clientCaps&^(capPluginAuth|capLenencAuth), bytes.Repeat([]byte{7}, 20), ""))
	f.Add(responsePacket(clientCaps&^(capPluginAuth|capLenencAuth|capSecureConnection), []byte("abc"), ""))
	f.Add(responsePacket(clientCaps, bytes.Repeat([]byte{7}, 300), clearPassword))
	f.Add(switchPacket(nativePassword, nonce))
	f.Add(packet(1, []byte{moreData, fullAuth}))
	f.Add([]byte{0xfe})
	f.Fuzz(func(t *testing.T, p []byte) {
		if g, ok := parseGreeting(p); ok {
			if len(g.nonce) != nonceLen || g.lo+2 > len(p) || g.hi+2 > len(p) {
				t.Fatalf("greeting: %+v", g)
			}
			g.putCaps(bytes.Clone(p), 0)
		}
		if r, ok := parseResponse(p); ok && len(r.auth) > 0 {
			// The answer is a part of p, after its head.
			start := cap(p) - cap(r.auth)
			if start < responseHead || start+len(r.auth) > len(p) || &p[start] != &r.auth[0] {
				t.Fatalf("response: the answer is not in the packet")
			}
		}
		if len(p) > 0 {
			switchRequest(p)
		}
		if seq, body, err := readPacket(bytes.NewReader(p), 64); err == nil {
			if len(body) > 64 || len(p) < 4+len(body) || seq != p[3] {
				t.Fatalf("packet: %d bytes", len(body))
			}
		}
		for _, plugin := range []string{nativePassword, cachingSHA2, string(p)} {
			scramble(plugin, string(p), p)
		}
	})
}
