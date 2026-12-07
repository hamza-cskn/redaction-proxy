package postgres

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// The codes a client's first packet carries where a protocol version
// would be, and the authentication requests a server sends (protocol
// "Message Formats").
const (
	sslRequest    = 80877103
	gssEncRequest = 80877104
	cancelRequest = 80877102

	authOk           = 0
	authKerberosV5   = 2
	authCleartext    = 3
	authMD5          = 5
	authGSS          = 7
	authSSPI         = 9
	authSASL         = 10
	authSASLContinue = 11
	authSASLFinal    = 12
)

// Every message before the login is done is bounded: a startup packet as
// the server bounds it, a password, and what a server says before it has
// let anyone in.
const (
	maxStartup  = 10000
	maxPassword = 4096
	maxServer   = 1 << 16
)

var errFrame = errors.New("postgres: a message's length is out of bounds")

// readStartup reads a packet that has no type byte, a client's first: its
// length, a code, and the rest. It returns the code and the whole packet.
func readStartup(r io.Reader) (uint32, []byte, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n < 8 || n > maxStartup {
		return 0, nil, errFrame
	}
	pkt := make([]byte, n)
	copy(pkt, h[:])
	if _, err := io.ReadFull(r, pkt[8:]); err != nil {
		return 0, nil, err
	}
	return binary.BigEndian.Uint32(h[4:]), pkt, nil
}

// readMessage reads one typed message of at most max bytes of body. It
// reads the message's bytes and no more: nothing after it is buffered.
func readMessage(r io.Reader, max int) (typ byte, body []byte, err error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n < 4 || n-4 > uint32(max) {
		return 0, nil, errFrame
	}
	body = make([]byte, n-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return h[0], body, nil
}

// message builds a typed message from the parts of its body.
func message(typ byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	out := append(make([]byte, 0, 5+len(body)), typ, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(out[1:], uint32(4+len(body)))
	return append(out, body...)
}

func be32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

// errorResponse is a fatal ErrorResponse with an SQLSTATE code and a message.
func errorResponse(code, msg string) []byte {
	return message('E', []byte("SFATAL\x00VFATAL\x00C"+code+"\x00Mredaction proxy: "+msg+"\x00\x00"))
}

// startupUser returns the user a startup packet names: its parameters are
// name and value pairs, each ended by a zero byte, and a zero byte ends
// the list.
func startupUser(pkt []byte) (string, bool) {
	fields := bytes.Split(pkt[8:], []byte{0})
	// The list's end leaves two empty fields: after the last value's zero
	// byte, and after the list's own.
	if n := len(fields); n < 2 || n%2 != 0 || len(fields[n-1]) != 0 || len(fields[n-2]) != 0 {
		return "", false
	}
	for i := 0; i+1 < len(fields)-2; i += 2 {
		if len(fields[i]) == 0 {
			break // the server reads no further
		}
		if string(fields[i]) == "user" {
			return string(fields[i+1]), len(fields[i+1]) > 0
		}
	}
	return "", false
}
