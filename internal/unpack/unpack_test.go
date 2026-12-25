package unpack

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The tests re-run this test binary as the child process, the way the
// proxy re-runs itself as "redactproxy unpack".
func TestMain(m *testing.M) {
	switch os.Getenv("UNPACK_CHILD") {
	case "":
		os.Exit(m.Run())
	case "panic":
		panic("a parser bug")
	case "hang":
		time.Sleep(time.Hour)
	default:
		if err := Child(os.Getenv("UNPACK_CHILD"), os.Stdin, os.Stdout, Limits{Inflate: 1 << 20}); err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(2)
		}
		os.Exit(0)
	}
}

func child(mode string) *Process {
	return &Process{Timeout: 20 * time.Second, Command: func(ctx context.Context, kind string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0])
		m := mode
		if m == "" {
			m = kind
		}
		cmd.Env = append(os.Environ(), "UNPACK_CHILD="+m)
		return cmd
	}}
}

// members collects decoded members by index.
func members(t *testing.T, each func(fn func(Chunk) error) error) (map[int]string, map[int]bool, error) {
	t.Helper()
	got, partial := map[int]string{}, map[int]bool{}
	err := each(func(c Chunk) error {
		got[c.Member] += string(c.Data)
		partial[c.Member] = c.Partial
		return nil
	})
	return got, partial, err
}

func gz(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

func zipOf(files ...string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i, f := range files {
		w, _ := zw.Create(string(rune('a' + i)))
		w.Write([]byte(f))
	}
	zw.Close()
	return b.Bytes()
}

func packOf(blobs ...string) []byte {
	var b bytes.Buffer
	b.WriteString("PACK")
	binary.Write(&b, binary.BigEndian, uint32(2))
	binary.Write(&b, binary.BigEndian, uint32(len(blobs)))
	for _, d := range blobs {
		size := len(d)
		c := byte(3<<4) | byte(size&0x0f)
		for size >>= 4; size > 0; size >>= 7 {
			b.WriteByte(c | 0x80)
			c = byte(size & 0x7f)
		}
		b.WriteByte(c)
		zw := zlib.NewWriter(&b)
		zw.Write([]byte(d))
		zw.Close()
	}
	sum := sha1.Sum(b.Bytes())
	b.Write(sum[:])
	return b.Bytes()
}

// The separate process yields exactly what decoding in-process yields.
func TestProcessMatchesInProcess(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 20000) // several frames
	for _, c := range []struct {
		kind  string
		input []byte
		want  map[int]string
	}{
		{KindGzip, gz(big), map[int]string{0: big}},
		{KindZip, zipOf("first file", big, ""), map[int]string{0: "first file", 1: big}},
		{KindPack, packOf("blob one", big), map[int]string{0: "blob one", 1: big}},
	} {
		in, _, err := members(t, func(fn func(Chunk) error) error { return Each(c.kind, c.input, Limits{Inflate: 1 << 20}, fn) })
		if err != nil {
			t.Fatalf("%s in-process: %v", c.kind, err)
		}
		out, _, err := members(t, func(fn func(Chunk) error) error {
			return child("").Each(context.Background(), c.kind, c.input, fn)
		})
		if err != nil {
			t.Fatalf("%s subprocess: %v", c.kind, err)
		}
		for i, want := range c.want {
			if in[i] != want || out[i] != want {
				t.Errorf("%s member %d: in-process %d bytes, subprocess %d bytes, want %d", c.kind, i, len(in[i]), len(out[i]), len(want))
			}
		}
	}
}

// A child that crashes, hangs or exceeds a limit is an error for that input
// alone: the proxy process is untouched (D-48).
func TestChildFailures(t *testing.T) {
	ctx := context.Background()
	noop := func(Chunk) error { return nil }
	if err := child("panic").Each(ctx, KindGzip, gz("x"), noop); err == nil {
		t.Error("a crashed child reported success")
	}
	p := child("hang")
	p.Timeout = 300 * time.Millisecond
	start := time.Now()
	if err := p.Each(ctx, KindGzip, gz("x"), noop); err == nil || time.Since(start) > 30*time.Second {
		t.Errorf("a hung child: %v after %v", err, time.Since(start))
	}
	bomb := gz(string(make([]byte, 4<<20))) // inflates past the child's 1 MiB limit
	err := child("").Each(ctx, KindGzip, bomb, noop)
	if !errors.Is(err, ErrLimit) {
		t.Errorf("decompression bomb: %v, want ErrLimit", err)
	}
	if err := child("").Each(ctx, KindZip, []byte("not a zip"), noop); err == nil {
		t.Error("garbage accepted")
	}
	// The callback can stop early; the child is cleaned up.
	stop := errors.New("stop")
	if err := child("").Each(ctx, KindZip, zipOf("a", "b"), func(Chunk) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("early stop: %v", err)
	}
}

func FuzzFrames(f *testing.F) {
	var b bytes.Buffer
	writeFrame(&b, 0, []byte("abc"), false)
	writeFrame(&b, 1, nil, true)
	writeEnd(&b)
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		readFrames(bytes.NewReader(data), func(Chunk) error { return nil })
	})
}
