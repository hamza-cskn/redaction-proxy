// Package gitpack reads git packfiles, so the gateway can scan what a push
// sends (design §3.3, D-36, D-37). Deltas are resolved; a delta against an
// object outside the pack (a thin pack) yields the bytes it inserts. Packs
// come from the sandbox, so every size is bounded.
package gitpack

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
)

// Object is one object of a pack, with its content resolved.
type Object struct {
	Type    string // commit, tree, blob or tag
	Data    []byte
	Partial bool // a delta against a base outside the pack: Data holds only the inserted bytes
}

// Limits bound the work a pack may cause; zero fields take the defaults.
type Limits struct {
	Objects int   // default 1,000,000
	Total   int64 // decompressed bytes over all objects; default 1 GiB
	Object  int64 // bytes in one object; default 256 MiB
}

func (l *Limits) defaults() {
	if l.Objects <= 0 {
		l.Objects = 1_000_000
	}
	if l.Total <= 0 {
		l.Total = 1 << 30
	}
	if l.Object <= 0 {
		l.Object = 256 << 20
	}
}

var (
	ErrLimit  = errors.New("gitpack: pack exceeds a limit")
	errFormat = errors.New("gitpack: malformed pack")
)

const (
	typeCommit   = 1
	typeTree     = 2
	typeBlob     = 3
	typeTag      = 4
	typeOfsDelta = 6
	typeRefDelta = 7
)

var typeNames = map[int]string{typeCommit: "commit", typeTree: "tree", typeBlob: "blob", typeTag: "tag"}

// counter reads through a bufio.Reader (which zlib needs, so it doesn't
// read past a stream's end), counting bytes and hashing them for the
// trailing checksum.
type counter struct {
	r *bufio.Reader
	n int64
	h hash.Hash
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.h.Write(p[:n])
	return n, err
}

func (c *counter) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
		c.h.Write([]byte{b})
	}
	return b, err
}

type resolved struct {
	typ  int
	data []byte
}

// Scan reads a pack and calls fn for each object, deltas resolved.
func Scan(r io.Reader, lim Limits, fn func(Object) error) error {
	lim.defaults()
	c := &counter{r: bufio.NewReaderSize(r, 64<<10), h: sha1.New()}
	var hdr [12]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || string(hdr[:4]) != "PACK" {
		return errFormat
	}
	if v := binary.BigEndian.Uint32(hdr[4:]); v != 2 && v != 3 {
		return fmt.Errorf("gitpack: unsupported version %d", v)
	}
	count := int(binary.BigEndian.Uint32(hdr[8:]))
	if count > lim.Objects {
		return ErrLimit
	}
	byOffset := map[int64]resolved{}
	byID := map[[20]byte]resolved{}
	var total int64
	for range count {
		off := c.n
		typ, size, err := readHeader(c)
		if err != nil {
			return err
		}
		if size > lim.Object {
			return ErrLimit
		}
		var base *resolved
		missing := false
		switch typ {
		case typeOfsDelta:
			d, err := readOffset(c)
			if err != nil || d <= 0 || d > off {
				return errFormat
			}
			b, ok := byOffset[off-d]
			if !ok {
				return errFormat
			}
			base = &b
		case typeRefDelta:
			var id [20]byte
			if _, err := io.ReadFull(c, id[:]); err != nil {
				return errFormat
			}
			if b, ok := byID[id]; ok {
				base = &b
			} else {
				missing = true
			}
		case typeCommit, typeTree, typeBlob, typeTag:
		default:
			return errFormat
		}
		data, err := inflate(c, size, lim.Object)
		if err != nil {
			return err
		}
		obj := resolved{typ: typ, data: data}
		switch {
		case base != nil:
			if obj.data, err = applyDelta(base.data, data, lim.Object); err != nil {
				return err
			}
			obj.typ = base.typ
		case missing:
			ins, err := deltaInserts(data)
			if err != nil {
				return err
			}
			// The base isn't here, so neither is the type: blob is the
			// common case and the content is scanned either way.
			if err := fn(Object{Type: "blob", Data: ins, Partial: true}); err != nil {
				return err
			}
			if total += int64(len(ins)); total > lim.Total {
				return ErrLimit
			}
			continue
		}
		if total += int64(len(obj.data)); total > lim.Total {
			return ErrLimit
		}
		byOffset[off] = obj
		byID[objectID(obj)] = obj
		if err := fn(Object{Type: typeNames[obj.typ], Data: obj.data}); err != nil {
			return err
		}
	}
	sum := c.h.Sum(nil)
	var trailer [20]byte
	if _, err := io.ReadFull(c.r, trailer[:]); err != nil || !bytes.Equal(trailer[:], sum) {
		return errors.New("gitpack: bad pack checksum")
	}
	return nil
}

func objectID(o resolved) [20]byte {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", typeNames[o.typ], len(o.data))
	h.Write(o.data)
	return [20]byte(h.Sum(nil))
}

func readHeader(c *counter) (typ int, size int64, err error) {
	b, err := c.ReadByte()
	if err != nil {
		return 0, 0, errFormat
	}
	typ = int(b>>4) & 7
	size = int64(b & 0x0f)
	shift := uint(4)
	for b&0x80 != 0 {
		if b, err = c.ReadByte(); err != nil || shift > 56 {
			return 0, 0, errFormat
		}
		size |= int64(b&0x7f) << shift
		shift += 7
	}
	return typ, size, nil
}

func readOffset(c *counter) (int64, error) {
	b, err := c.ReadByte()
	if err != nil {
		return 0, errFormat
	}
	ofs := int64(b & 0x7f)
	for i := 0; b&0x80 != 0; i++ {
		if b, err = c.ReadByte(); err != nil || i > 8 {
			return 0, errFormat
		}
		ofs = ((ofs + 1) << 7) | int64(b&0x7f)
	}
	return ofs, nil
}

func inflate(c *counter, size, limit int64) ([]byte, error) {
	zr, err := zlib.NewReader(c)
	if err != nil {
		return nil, errFormat
	}
	data, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, errFormat
	}
	if int64(len(data)) > limit {
		return nil, ErrLimit
	}
	if int64(len(data)) != size {
		return nil, errFormat
	}
	// Read the stream to its end (the checksum), so the next object starts
	// at the right byte.
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return nil, errFormat
	}
	return data, nil
}

func deltaVarint(d []byte) (int64, []byte, error) {
	var v int64
	for shift := uint(0); ; shift += 7 {
		if len(d) == 0 || shift > 56 {
			return 0, nil, errFormat
		}
		b := d[0]
		d = d[1:]
		v |= int64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v, d, nil
		}
	}
}

// applyDelta rebuilds an object from its base and a delta.
func applyDelta(base, delta []byte, limit int64) ([]byte, error) {
	srcSize, d, err := deltaVarint(delta)
	if err != nil || srcSize != int64(len(base)) {
		return nil, errFormat
	}
	dstSize, d, err := deltaVarint(d)
	if err != nil {
		return nil, errFormat
	}
	if dstSize > limit {
		return nil, ErrLimit
	}
	out := make([]byte, 0, dstSize)
	for len(d) > 0 {
		op := d[0]
		d = d[1:]
		switch {
		case op&0x80 != 0:
			var off, n int64
			for i := range 4 {
				if op&(1<<i) != 0 {
					if len(d) == 0 {
						return nil, errFormat
					}
					off |= int64(d[0]) << (8 * i)
					d = d[1:]
				}
			}
			for i := range 3 {
				if op&(0x10<<i) != 0 {
					if len(d) == 0 {
						return nil, errFormat
					}
					n |= int64(d[0]) << (8 * i)
					d = d[1:]
				}
			}
			if n == 0 {
				n = 0x10000
			}
			if off+n > int64(len(base)) || int64(len(out))+n > dstSize {
				return nil, errFormat
			}
			out = append(out, base[off:off+n]...)
		case op != 0:
			n := int(op)
			if n > len(d) || int64(len(out)+n) > dstSize {
				return nil, errFormat
			}
			out = append(out, d[:n]...)
			d = d[n:]
		default:
			return nil, errFormat
		}
	}
	if int64(len(out)) != dstSize {
		return nil, errFormat
	}
	return out, nil
}

// deltaInserts returns the literal bytes a delta inserts, each run
// separated by a newline so runs don't join into text that isn't there.
func deltaInserts(delta []byte) ([]byte, error) {
	_, d, err := deltaVarint(delta)
	if err != nil {
		return nil, err
	}
	if _, d, err = deltaVarint(d); err != nil {
		return nil, err
	}
	var out []byte
	for len(d) > 0 {
		op := d[0]
		d = d[1:]
		switch {
		case op&0x80 != 0:
			for i := range 7 {
				if op&(1<<i) != 0 {
					if len(d) == 0 {
						return nil, errFormat
					}
					d = d[1:]
				}
			}
		case op != 0:
			n := int(op)
			if n > len(d) {
				return nil, errFormat
			}
			out = append(append(out, d[:n]...), '\n')
			d = d[n:]
		default:
			return nil, errFormat
		}
	}
	return out, nil
}

// ReceivePackData returns the pack a smart-HTTP push request body carries:
// the body is pkt-line commands up to a flush packet, then the pack (empty
// for a push that only deletes refs).
func ReceivePackData(body []byte) ([]byte, error) {
	for {
		if len(body) < 4 {
			return nil, errFormat
		}
		var n int
		if _, err := fmt.Sscanf(string(body[:4]), "%04x", &n); err != nil {
			return nil, errFormat
		}
		if n == 0 {
			return body[4:], nil
		}
		if n < 4 || n > len(body) {
			return nil, errFormat
		}
		body = body[n:]
	}
}
