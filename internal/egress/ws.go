package egress

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

// WebSocket frames (RFC 6455), as much as relaying them needs: no
// extension is negotiated (the handshake takes the offer out), so a frame's
// payload is its message's bytes.

const (
	wsContinuation = 0x0
	wsText         = 0x1
	wsBinary       = 0x2
	wsClose        = 0x8
	wsPing         = 0x9
	wsPong         = 0xA
)

var (
	errWSFrame = errors.New("egress: a WebSocket frame that can't be read")
	errWSLarge = errors.New("egress: a WebSocket message too large to check")
)

// wsReader reads one side's messages.
type wsReader struct {
	r     *bufio.Reader
	limit int    // longest message
	op    byte   // the message being put together, 0 for none
	buf   []byte // its frames so far
}

// next returns the next message whole, its frames put together, or the
// next control frame, which may come between a message's frames.
func (m *wsReader) next() (op byte, payload []byte, err error) {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(m.r, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin, op := hdr[0]&0x80 != 0, hdr[0]&0x0f
		if hdr[0]&0x70 != 0 {
			return 0, nil, errWSFrame // an extension's bit, and none was agreed
		}
		n := uint64(hdr[1] & 0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(m.r, b[:]); err != nil {
				return 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(m.r, b[:]); err != nil {
				return 0, nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		control := op >= wsClose
		if n > uint64(m.limit) || (!control && uint64(len(m.buf))+n > uint64(m.limit)) {
			return 0, nil, errWSLarge
		}
		var key [4]byte
		masked := hdr[1]&0x80 != 0
		if masked {
			if _, err := io.ReadFull(m.r, key[:]); err != nil {
				return 0, nil, err
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(m.r, p); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range p {
				p[i] ^= key[i&3]
			}
		}
		switch {
		case control:
			if !fin || n > 125 {
				return 0, nil, errWSFrame
			}
			return op, p, nil
		case op == wsContinuation && m.op == 0, op != wsContinuation && m.op != 0, op != wsContinuation && op != wsText && op != wsBinary:
			return 0, nil, errWSFrame
		case op != wsContinuation:
			m.op = op
		}
		m.buf = append(m.buf, p...)
		if fin {
			op, payload = m.op, m.buf
			m.op, m.buf = 0, nil
			return op, payload, nil
		}
	}
}

// wsWrite writes payload as one frame, masked as a client's are if mask.
func wsWrite(w io.Writer, op byte, payload []byte, mask bool) error {
	b := make([]byte, 0, len(payload)+14)
	b = append(b, 0x80|op)
	var m byte
	if mask {
		m = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		b = append(b, m|byte(n))
	case n < 1<<16:
		b = append(b, m|126, byte(n>>8), byte(n))
	default:
		b = append(b, m|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if !mask {
		_, err := w.Write(append(b, payload...))
		return err
	}
	var key [4]byte
	rand.Read(key[:])
	b = append(b, key[:]...)
	at := len(b)
	b = append(b, payload...)
	for i := range payload {
		b[at+i] ^= key[i&3]
	}
	_, err := w.Write(b)
	return err
}
