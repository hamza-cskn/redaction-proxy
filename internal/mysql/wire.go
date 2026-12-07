package mysql

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// Capability flags, as the greeting and the client's answer carry them
// (protocol "Capabilities Flags").
const (
	capConnectWithDB    = 1 << 3
	capProtocol41       = 1 << 9
	capSSL              = 1 << 11
	capSecureConnection = 1 << 15
	capPluginAuth       = 1 << 19
	capLenencAuth       = 1 << 21 // the answer's length is a length-encoded integer
	capMultiFactor      = 1 << 28
)

// The authentication plugins the proxy knows by name. It logs a marker in
// with the first two.
const (
	nativePassword = "mysql_native_password"
	cachingSHA2    = "caching_sha2_password"
	clearPassword  = "mysql_clear_password"
	sha256Password = "sha256_password"
)

// The first byte of what a server sends during a login, and what
// caching_sha2_password says after it has the client's scramble.
const (
	okPacket     = 0x00
	moreData     = 0x01
	authSwitch   = 0xfe
	errPacket    = 0xff
	fastAuthDone = 0x03 // the password was in the server's cache: OK follows
	fullAuth     = 0x04 // the server wants the password itself
)

// Every packet before the login is done is bounded: a greeting (the
// gateway hands over none longer), a client's answer (its connection
// attributes may fill 64 KiB), and what a server says before it has let
// anyone in.
const (
	maxGreeting = 511
	maxResponse = 1 << 17
	maxServer   = 1 << 16
	nonceLen    = 20
)

var errFrame = errors.New("mysql: a packet's length is out of bounds")

// readPacket reads one packet of at most max bytes of payload: three bytes
// of length, a sequence number, the payload. It reads the packet's bytes
// and no more: nothing after it is buffered, so what follows a request for
// TLS in clear is the TLS handshake's to refuse.
func readPacket(r io.Reader, max int) (seq byte, payload []byte, err error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if n > max {
		return h[3], nil, errFrame
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return h[3], payload, nil
}

// packet builds a packet from the parts of its payload.
func packet(seq byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := append(make([]byte, 0, 4+n), byte(n), byte(n>>8), byte(n>>16), seq)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// errorPacket is an ERR packet. A client that has not read a greeting
// yet takes no SQLSTATE: state is empty then.
func errorPacket(seq byte, code uint16, state, msg string) []byte {
	if state != "" {
		state = "#" + state
	}
	return packet(seq, []byte{errPacket, byte(code), byte(code >> 8)}, []byte(state), []byte("redaction proxy: "+msg))
}

// greeting is what the proxy reads in a server's first packet.
type greeting struct {
	caps   uint32
	nonce  []byte // the first 20 bytes of the plugin's data
	plugin string
	lo, hi int // where the two halves of caps are in the packet
}

// parseGreeting reads a version 10 greeting of a server that speaks
// protocol 4.1 with pluggable authentication (MySQL and MariaDB since 5.5).
func parseGreeting(p []byte) (greeting, bool) {
	var g greeting
	if len(p) == 0 || p[0] != 10 {
		return g, false
	}
	i := bytes.IndexByte(p, 0) // the end of the server's version
	// The connection ID, the first eight bytes of the nonce and a zero
	// byte, capabilities, the character set, the status, capabilities,
	// the length of the plugin's data, ten bytes reserved (MariaDB has
	// more capabilities in the last four).
	const fixed = 4 + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
	if i < 0 || len(p) < i+1+fixed {
		return g, false
	}
	i++
	g.lo, g.hi = i+13, i+18
	g.caps = uint32(binary.LittleEndian.Uint16(p[g.lo:])) | uint32(binary.LittleEndian.Uint16(p[g.hi:]))<<16
	if g.caps&capProtocol41 == 0 || g.caps&capSecureConnection == 0 || g.caps&capPluginAuth == 0 {
		return g, false
	}
	rest := p[i+fixed:]
	n := max(13, int(p[i+20])-8) // the rest of the plugin's data
	if len(rest) < n {
		return g, false
	}
	g.nonce = append(bytes.Clone(p[i+4:i+12]), rest[:nonceLen-8]...)
	name := rest[n:]
	if j := bytes.IndexByte(name, 0); j >= 0 {
		name = name[:j]
	}
	g.plugin = string(name)
	return g, true
}

// putCaps writes the capabilities a greeting carries.
func (g greeting) putCaps(p []byte, caps uint32) {
	binary.LittleEndian.PutUint16(p[g.lo:], uint16(caps))
	binary.LittleEndian.PutUint16(p[g.hi:], uint16(caps>>16))
}

// response is what the proxy reads in a client's answer to the greeting
// (HandshakeResponse41).
type response struct {
	caps   uint32
	auth   []byte // the plugin's answer, in the packet
	plugin string
}

// The first 32 bytes of a client's answer: capabilities, the largest
// packet, the character set and a filler (in which MariaDB has more
// capabilities). A request for TLS is these and no more.
const responseHead = 32

// parseResponse reads a client's answer as a server does, by the
// capabilities the client states in it.
func parseResponse(p []byte) (response, bool) {
	var r response
	if len(p) < responseHead {
		return r, false
	}
	r.caps = binary.LittleEndian.Uint32(p)
	if r.caps&capProtocol41 == 0 {
		return r, false
	}
	// cstring takes a string that a zero byte ends.
	rest := p[responseHead:]
	cstring := func() ([]byte, bool) {
		i := bytes.IndexByte(rest, 0)
		if i < 0 {
			return nil, false
		}
		s := rest[:i]
		rest = rest[i+1:]
		return s, true
	}
	if _, ok := cstring(); !ok { // the user
		return r, false
	}
	switch {
	case r.caps&(capLenencAuth|capSecureConnection) != 0:
		if len(rest) == 0 {
			return r, false
		}
		n := int(rest[0])
		rest = rest[1:]
		if r.caps&capLenencAuth != 0 && n >= 0xfb {
			// A length-encoded integer of more than one byte: 0xfc and two
			// bytes. A longer answer than that is none.
			if n != 0xfc || len(rest) < 2 {
				return r, false
			}
			n = int(binary.LittleEndian.Uint16(rest))
			rest = rest[2:]
		}
		if len(rest) < n {
			return r, false
		}
		r.auth, rest = rest[:n], rest[n:]
	default:
		var ok bool
		if r.auth, ok = cstring(); !ok {
			return r, false
		}
	}
	if r.caps&capConnectWithDB != 0 {
		if _, ok := cstring(); !ok {
			rest = nil
		}
	}
	// A client without pluggable authentication answers as
	// mysql_native_password asks.
	r.plugin = nativePassword
	if r.caps&capPluginAuth != 0 {
		name := rest
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		r.plugin = string(name)
	}
	return r, true
}

// scramble is what a client answers a nonce with in place of its password
// ("Authentication Methods"): for mysql_native_password
// SHA1(password) XOR SHA1(nonce, SHA1(SHA1(password))), for
// caching_sha2_password
// SHA256(password) XOR SHA256(SHA256(SHA256(password)), nonce). Another
// plugin has none.
func scramble(plugin, password string, nonce []byte) []byte {
	var out, mask []byte
	switch plugin {
	case nativePassword:
		h1 := sha1.Sum([]byte(password))
		h2 := sha1.Sum(h1[:])
		h := sha1.New()
		h.Write(nonce)
		h.Write(h2[:])
		out, mask = h1[:], h.Sum(nil)
	case cachingSHA2:
		h1 := sha256.Sum256([]byte(password))
		h2 := sha256.Sum256(h1[:])
		h := sha256.New()
		h.Write(h2[:])
		h.Write(nonce)
		out, mask = h1[:], h.Sum(nil)
	}
	for i := range out {
		out[i] ^= mask[i]
	}
	return out
}

// switchRequest reads a server's request to answer another plugin: the
// plugin's name and its nonce, which a zero byte may end.
func switchRequest(p []byte) (plugin string, nonce []byte) {
	name, data, _ := bytes.Cut(p[1:], []byte{0})
	if len(data) == nonceLen+1 && data[nonceLen] == 0 {
		data = data[:nonceLen]
	}
	return string(name), data
}
