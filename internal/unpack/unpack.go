// Package unpack decodes the untrusted containers the gateway must look
// inside — git packs, gzip streams, zip archives — optionally in a separate
// process (design N3, D-48). The child holds no keys and runs under
// resource limits; it only turns bytes into decompressed content, and the
// proxy does the scanning.
package unpack

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"redactproxy/internal/gitpack"
)

// Kinds of input.
const (
	KindPack = "gitpack"
	KindGzip = "gzip"
	KindZip  = "zip"
)

// Limits bound decoding.
type Limits struct {
	Inflate int64 // decompressed bytes in total; default 1 GiB
	Pack    gitpack.Limits
}

// ErrLimit: the input decodes past a limit.
var ErrLimit = errors.New("unpack: input exceeds a limit")

// Chunk is part of one member's content (a pack object, an archive file,
// a gzip stream), in order. Members arrive one after another.
type Chunk struct {
	Member  int
	Data    []byte
	Partial bool // a thin-pack delta whose base is elsewhere: inserted bytes only
}

const chunkSize = 256 << 10

// Each decodes input in this process, calling fn for each chunk.
func Each(kind string, input []byte, lim Limits, fn func(Chunk) error) error {
	if lim.Inflate <= 0 {
		lim.Inflate = 1 << 30
	}
	budget := lim.Inflate
	emit := func(member int, r io.Reader, partial bool) error {
		buf := make([]byte, chunkSize)
		for {
			n, err := io.ReadFull(r, buf)
			if n > 0 {
				if budget -= int64(n); budget < 0 {
					return ErrLimit
				}
				if err := fn(Chunk{Member: member, Data: bytes.Clone(buf[:n]), Partial: partial}); err != nil {
					return err
				}
			}
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			if err != nil {
				return err
			}
		}
	}
	switch kind {
	case KindGzip:
		zr, err := gzip.NewReader(bytes.NewReader(input))
		if err != nil {
			return err
		}
		return emit(0, zr, false)
	case KindZip:
		zr, err := zip.NewReader(bytes.NewReader(input), int64(len(input)))
		if err != nil {
			return err
		}
		for i, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			err = emit(i, rc, false)
			rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	case KindPack:
		i := 0
		err := gitpack.Scan(bytes.NewReader(input), lim.Pack, func(o gitpack.Object) error {
			err := emit(i, bytes.NewReader(o.Data), o.Partial)
			i++
			return err
		})
		if errors.Is(err, gitpack.ErrLimit) {
			return ErrLimit
		}
		return err
	}
	return fmt.Errorf("unpack: unknown kind %q", kind)
}

// Frames on the child's stdout: member (uint32), flags (byte), length
// (uint32), data. A frame with member 0xFFFFFFFF ends the stream.
const endMember = 0xFFFFFFFF

func writeFrame(w io.Writer, member int, data []byte, partial bool) error {
	var hdr [9]byte
	binary.BigEndian.PutUint32(hdr[0:], uint32(member))
	if partial {
		hdr[4] = 1
	}
	binary.BigEndian.PutUint32(hdr[5:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func writeEnd(w io.Writer) error {
	var hdr [9]byte
	binary.BigEndian.PutUint32(hdr[0:], endMember)
	_, err := w.Write(hdr[:])
	return err
}

var errFrames = errors.New("unpack: malformed output from the child process")

// readFrames reads frames until the end frame.
func readFrames(r io.Reader, fn func(Chunk) error) error {
	var hdr [9]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return errFrames
		}
		member := binary.BigEndian.Uint32(hdr[0:])
		if member == endMember {
			return nil
		}
		n := binary.BigEndian.Uint32(hdr[5:])
		if n > chunkSize || hdr[4] > 1 {
			return errFrames
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return errFrames
		}
		if err := fn(Chunk{Member: int(member), Data: data, Partial: hdr[4] == 1}); err != nil {
			return err
		}
	}
}

// Child is the separate process: it decodes input from r and writes frames
// to w. Exit status 3 means a limit was hit.
func Child(kind string, r io.Reader, w io.Writer, lim Limits) error {
	limitProcess()
	input, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 64<<10)
	err = Each(kind, input, lim, func(c Chunk) error { return writeFrame(bw, c.Member, c.Data, c.Partial) })
	if err != nil {
		return err
	}
	if err := writeEnd(bw); err != nil {
		return err
	}
	return bw.Flush()
}

// Process decodes in a separate process.
type Process struct {
	// Command returns the child for kind: in the proxy, its own binary run
	// as "redactproxy unpack <kind>".
	Command func(ctx context.Context, kind string) *exec.Cmd
	Timeout time.Duration // default 2 minutes
}

// Each decodes input in a child process, calling fn for each chunk. Any
// failure of the child is an error for this input only.
func (p *Process) Each(ctx context.Context, kind string, input []byte, fn func(Chunk) error) error {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := p.Command(ctx, kind)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, n: 4096}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	ferr := readFrames(out, fn)
	if ferr != nil {
		cancel() // stop the child; its output is no longer wanted
	}
	werr := cmd.Wait()
	switch {
	case ferr != nil && !errors.Is(ferr, errFrames):
		return ferr // the caller stopped
	case strings.Contains(stderr.String(), ErrLimit.Error()):
		return ErrLimit
	case ctx.Err() != nil:
		return fmt.Errorf("unpack: child process timed out")
	case werr != nil:
		return fmt.Errorf("unpack: child process failed: %v", werr)
	}
	return ferr
}

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}
