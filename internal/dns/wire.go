// Package dns is the minimal DNS wire format the sinkhole needs (RFC 1035):
// parse a query with one question, build a response with A records.
// Everything else is rejected, so the parser stays small.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	TypeA    uint16 = 1
	TypeAAAA uint16 = 28
	TypeANY  uint16 = 255
	ClassIN  uint16 = 1

	RcodeSuccess     = 0
	RcodeFormatError = 1
	RcodeNameError   = 3 // NXDOMAIN
	RcodeNotImp      = 4
	RcodeRefused     = 5

	flagQR uint16 = 1 << 15
	flagAA uint16 = 1 << 10
	flagRD uint16 = 1 << 8
	flagRA uint16 = 1 << 7

	headerLen  = 12
	maxNameLen = 255
)

// Question is the single question of a query. Name is lowercase ASCII,
// without the trailing dot; the root name is "".
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// Query is a parsed query.
type Query struct {
	ID       uint16
	RD       bool // recursion desired, echoed in the response
	Opcode   int
	Question Question
	raw      []byte // the question section, echoed in the response
}

// FormatError is a malformed query whose header could be read: it can be
// answered with FORMERR.
type FormatError struct {
	ID     uint16
	Reason string
}

func (e *FormatError) Error() string { return "dns: malformed query: " + e.Reason }

var errNotQuery = errors.New("dns: not a query")

// ParseQuery parses a query with exactly one question. Compression
// pointers, which queries never need, are rejected, and so are labels with
// bytes that don't belong in a hostname-like name.
func ParseQuery(b []byte) (Query, error) {
	if len(b) < headerLen {
		return Query{}, errors.New("dns: packet shorter than a header")
	}
	id := binary.BigEndian.Uint16(b)
	flags := binary.BigEndian.Uint16(b[2:])
	if flags&flagQR != 0 {
		return Query{}, errNotQuery
	}
	bad := func(format string, a ...any) (Query, error) {
		return Query{}, &FormatError{ID: id, Reason: fmt.Sprintf(format, a...)}
	}
	if qd := binary.BigEndian.Uint16(b[4:]); qd != 1 {
		return bad("%d questions", qd)
	}
	off := headerLen
	var name strings.Builder
	for {
		if off >= len(b) {
			return bad("name runs past the packet")
		}
		n := int(b[off])
		off++
		if n == 0 {
			break
		}
		if n&0xc0 != 0 {
			return bad("compression pointer or reserved label type")
		}
		if off+n > len(b) {
			return bad("label runs past the packet")
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		for _, c := range b[off : off+n] {
			if c <= ' ' || c == '.' || c >= 0x7f {
				return bad("label byte %#x", c)
			}
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			name.WriteByte(c)
		}
		if name.Len() > maxNameLen {
			return bad("name longer than %d bytes", maxNameLen)
		}
		off += n
	}
	if off+4 > len(b) {
		return bad("question truncated")
	}
	q := Query{
		ID:     id,
		RD:     flags&flagRD != 0,
		Opcode: int(flags>>11) & 0xf,
		Question: Question{
			Name:  name.String(),
			Type:  binary.BigEndian.Uint16(b[off:]),
			Class: binary.BigEndian.Uint16(b[off+2:]),
		},
		raw: b[headerLen : off+4],
	}
	return q, nil
}

// Response answers q with rcode and an A record for each address. The
// question is echoed, and answers point to its name.
func Response(q Query, rcode int, addrs []netip.Addr, ttl uint32) []byte {
	flags := flagQR | flagAA | flagRA | uint16(q.Opcode&0xf)<<11 | uint16(rcode&0xf)
	if q.RD {
		flags |= flagRD
	}
	b := make([]byte, 0, headerLen+len(q.raw)+16*len(addrs))
	b = binary.BigEndian.AppendUint16(b, q.ID)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = append(b, 0, 1)
	b = binary.BigEndian.AppendUint16(b, uint16(len(addrs)))
	b = append(b, 0, 0, 0, 0)
	b = append(b, q.raw...)
	for _, a := range addrs {
		v4 := a.As4()
		b = append(b, 0xc0, headerLen) // pointer to the question name
		b = binary.BigEndian.AppendUint16(b, TypeA)
		b = binary.BigEndian.AppendUint16(b, ClassIN)
		b = binary.BigEndian.AppendUint32(b, ttl)
		b = binary.BigEndian.AppendUint16(b, 4)
		b = append(b, v4[:]...)
	}
	return b
}

// ErrorResponse answers a query that couldn't be parsed, by ID alone.
func ErrorResponse(id uint16, rcode int) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = binary.BigEndian.AppendUint16(b, flagQR|flagRA|uint16(rcode&0xf))
	return append(b, 0, 0, 0, 0, 0, 0, 0, 0)
}
