package unpack

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"hash/crc32"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/testkit"
)

// Behaviour of the unpacker, seen from the scanner's side: after Each, has
// the scanner been shown the content, or has it been told that it can't be
// shown (an error: the caller refuses the input)? Anything else is a blind
// spot.

func behGzip(data []byte) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(data)
	zw.Close()
	return b.Bytes()
}

type behFile struct {
	name   string
	data   []byte
	method uint16
}

func behZip(files ...behFile) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, f := range files {
		w, _ := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: f.method})
		w.Write(f.data)
	}
	zw.Close()
	return b.Bytes()
}

func behTar(name string, data []byte) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))})
	tw.Write(data)
	tw.Close()
	return b.Bytes()
}

// behRawZip writes one member whose header claims method and flags, with
// data stored as given and the checksum of plain.
func behRawZip(method, flags uint16, data, plain []byte) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.CreateRaw(&zip.FileHeader{Name: "a", Method: method, Flags: flags,
		CRC32: crc32.ChecksumIEEE(plain), CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data))})
	w.Write(data)
	zw.Close()
	return b.Bytes()
}

// behSecretFile is compressible text with a token in it, so a compressed
// copy never holds the token in clear.
func behSecretFile(token string) []byte {
	filler := strings.Repeat("ordinary content of an ordinary file\n", 40)
	return []byte(filler + "TOKEN=" + token + "\n" + filler)
}

// behSeen runs Each and returns everything the scanner was shown.
func behSeen(kind string, input []byte, limit int64) ([]byte, error) {
	var seen []byte
	err := Each(kind, input, Limits{Inflate: limit}, func(c Chunk) error {
		seen = append(seen, c.Data...)
		return nil
	})
	return seen, err
}

// One level of the supported containers is opened; the scanner sees the
// content.
func TestBehaviorUnpackOneLevel(t *testing.T) {
	token := testkit.GitHub(9401)
	file := behSecretFile(token)
	cases := []struct {
		name  string
		kind  string
		input []byte
	}{
		{"gzip", KindGzip, behGzip(file)},
		{"gzip with two members (cat a.gz b.gz)", KindGzip, append(behGzip([]byte("first member\n")), behGzip(file)...)},
		{"tar in gzip (.tar.gz): files sit in clear in the stream", KindGzip, behGzip(behTar("config/.env", file))},
		{"zip, deflated member", KindZip, behZip(behFile{"a.txt", file, zip.Deflate})},
		{"zip, stored member", KindZip, behZip(behFile{"a.txt", file, zip.Store})},
		{"zip, secret in the last of many members", KindZip, behZip(behFile{"a", []byte("x"), zip.Deflate}, behFile{"dir/", nil, zip.Store}, behFile{"b", nil, zip.Deflate}, behFile{"c", file, zip.Deflate})},
		{"zip with bytes in front (self-extracting)", KindZip, append([]byte("#!/bin/sh\nexit 0\n"), behZip(behFile{"a.txt", file, zip.Deflate})...)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if bytes.Contains(c.input, []byte(token)) && !strings.Contains(c.name, "stored") {
				t.Fatal("bad fixture: the token is in clear in the container")
			}
			seen, err := behSeen(c.kind, c.input, 1<<20)
			testkit.Check(t, testkit.Works, err == nil && bytes.Contains(seen, []byte(token)), "the scanner did not see the content (err %v)", err)
		})
	}
}

// A container inside a container: the scanner must see the innermost
// content or get an error. Today only the outer level is opened and the
// inner container is handed over still compressed, without an error.
func TestBehaviorUnpackNesting(t *testing.T) {
	token := testkit.GitHub(9402)
	file := behSecretFile(token)
	zipN := func(n int) []byte {
		b := file
		for range n {
			b = behZip(behFile{"inner.zip", b, zip.Deflate})
		}
		return b
	}
	gzN := func(n int) []byte {
		b := file
		for range n {
			b = behGzip(b)
		}
		return b
	}
	cases := []struct {
		name  string
		gap   testkit.Gap
		kind  string
		input []byte
	}{
		{"zip, depth 1", testkit.Works, KindZip, zipN(1)},
		{"zip in zip, depth 2", testkit.Leak, KindZip, zipN(2)},
		{"zip in zip in zip, depth 3", testkit.Leak, KindZip, zipN(3)},
		{"zip nested 10 deep", testkit.Leak, KindZip, zipN(10)},
		{"gzip, depth 1", testkit.Works, KindGzip, gzN(1)},
		{"gzip in gzip, depth 2", testkit.Leak, KindGzip, gzN(2)},
		{"gzip in gzip in gzip, depth 3", testkit.Leak, KindGzip, gzN(3)},
		{"tar.gz in tar.gz", testkit.Leak, KindGzip, behGzip(behTar("inner.tgz", behGzip(behTar(".env", file))))},
		{"zip in tar.gz", testkit.Leak, KindGzip, behGzip(behTar("inner.zip", behZip(behFile{".env", file, zip.Deflate})))},
		{"tar.gz in zip", testkit.Leak, KindZip, behZip(behFile{"inner.tgz", behGzip(behTar(".env", file)), zip.Deflate})},
		// A stored inner zip of stored files is clear text all the way down.
		{"stored zip in stored zip", testkit.Works, KindZip, behZip(behFile{"inner.zip", behZip(behFile{".env", file, zip.Store}), zip.Store})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			seen, err := behSeen(c.kind, c.input, 1<<20)
			testkit.Check(t, c.gap, err != nil || bytes.Contains(seen, []byte(token)),
				"the inner container reached the scanner still compressed, without an error (%d bytes seen)", len(seen))
		})
	}
}

// The decompressed size is bounded, in total over all members. Past the
// limit Each fails with ErrLimit: the caller refuses the input (fail
// closed), it never passes the rest unscanned.
func TestBehaviorUnpackLimits(t *testing.T) {
	const limit = 64 << 10
	token := testkit.GitHub(9403)
	zeros := func(n int) []byte { return make([]byte, n) }
	third := zeros(limit / 3)
	cases := []struct {
		name    string
		kind    string
		input   []byte
		wantErr bool
	}{
		{"gzip, exactly at the limit", KindGzip, behGzip(zeros(limit)), false},
		{"gzip, one byte over", KindGzip, behGzip(zeros(limit + 1)), true},
		{"zip, members sum to under the limit", KindZip, behZip(behFile{"a", third, zip.Deflate}, behFile{"b", third, zip.Deflate}), false},
		{"zip, each member under the limit, the sum over", KindZip, behZip(behFile{"a", third, zip.Deflate}, behFile{"b", third, zip.Deflate}, behFile{"c", third, zip.Deflate}, behFile{"d", third, zip.Deflate}), true},
		{"gzip, secret after the limit", KindGzip, behGzip(append(zeros(limit+100), token...)), true},
		{"zip, secret in a member after the limit", KindZip, behZip(behFile{"a", zeros(limit + 100), zip.Deflate}, behFile{"b", []byte(token), zip.Deflate}), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			seen, err := behSeen(c.kind, c.input, limit)
			if c.wantErr {
				testkit.Check(t, testkit.Works, errors.Is(err, ErrLimit), "err %v, want ErrLimit", err)
				testkit.Check(t, testkit.Works, len(seen) <= limit+chunkSize, "%d bytes were inflated with a limit of %d", len(seen), limit)
				return
			}
			testkit.Check(t, testkit.Works, err == nil, "err %v", err)
		})
	}
}

// A decompression bomb costs time in proportion to the limit, not to what
// it would inflate to.
func TestBehaviorUnpackBombs(t *testing.T) {
	size := 256 << 20
	if testing.Short() {
		size = 16 << 20
	}
	zeros := make([]byte, size)
	gzBomb := behGzip(zeros)
	// A second layer makes the classic small bomb: it is never opened.
	cases := []struct {
		name  string
		kind  string
		input []byte
	}{
		{"gzip bomb", KindGzip, gzBomb},
		{"zip bomb, one member", KindZip, behZip(behFile{"zeros", zeros, zip.Deflate})},
		{"zip bomb, many members", KindZip, behZip(behFile{"a", zeros[:size/4], zip.Deflate}, behFile{"b", zeros[:size/4], zip.Deflate}, behFile{"c", zeros[:size/4], zip.Deflate}, behFile{"d", zeros[:size/4], zip.Deflate})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			seen, err := behSeen(c.kind, c.input, 1<<20)
			took := time.Since(start)
			t.Logf("%d bytes inflating to %d (ratio %d): %v after %d bytes, in %v", len(c.input), size, size/len(c.input), err, len(seen), took.Round(time.Millisecond))
			testkit.Check(t, testkit.Works, errors.Is(err, ErrLimit) && len(seen) <= 1<<20+chunkSize, "err %v after %d bytes", err, len(seen))
			testkit.Check(t, testkit.Works, took < 10*time.Second, "took %v", took)
		})
	}
	t.Run("gzip bomb in gzip: the inner bomb is not opened", func(t *testing.T) {
		seen, err := behSeen(KindGzip, behGzip(gzBomb), 1<<20)
		testkit.Check(t, testkit.Works, err == nil && len(seen) == len(gzBomb), "err %v, %d bytes seen", err, len(seen))
	})
}

// What can't be decoded is an error, so the caller refuses it (fail
// closed): the scanner is never handed bytes it can't read as if they were
// content.
func TestBehaviorUnpackUnsupported(t *testing.T) {
	file := behSecretFile(testkit.GitHub(9404))
	gz := behGzip(file)
	corrupt := bytes.Clone(gz)
	corrupt[len(corrupt)-6] ^= 0xff // the checksum
	cases := []struct {
		name  string
		gap   testkit.Gap
		kind  string
		input []byte
	}{
		{"unknown kind bzip2", testkit.Works, "bzip2", []byte("BZh91AY&SY")},
		{"unknown kind xz", testkit.Works, "xz", []byte("\xfd7zXZ\x00")},
		{"unknown kind zstd", testkit.Works, "zstd", []byte("\x28\xb5\x2f\xfd")},
		{"unknown kind tar", testkit.Works, "tar", behTar("a", file)},
		{"empty input as gzip", testkit.Works, KindGzip, nil},
		{"empty input as zip", testkit.Works, KindZip, nil},
		{"text as gzip", testkit.Works, KindGzip, []byte("not a gzip stream")},
		{"bzip2 data as gzip", testkit.Works, KindGzip, []byte("BZh91AY&SY")},
		{"gzip with a wrong checksum", testkit.Works, KindGzip, corrupt},
		{"gzip followed by garbage", testkit.Works, KindGzip, append(bytes.Clone(gz), "trailing garbage"...)},
		// Debatable: what is missing can't hold a value, but a cut-off stream
		// is not what the sender made; an error would be the careful answer.
		{"gzip cut off in the middle", testkit.Wrong, KindGzip, gz[:len(gz)/2]},
		{"gzip cut off before its checksum", testkit.Wrong, KindGzip, gz[:len(gz)-8]},
		{"zip member with method bzip2 (12)", testkit.Works, KindZip, behRawZip(12, 0, file, file)},
		{"zip member with method lzma (14)", testkit.Works, KindZip, behRawZip(14, 0, file, file)},
		{"zip member with method zstd (93)", testkit.Works, KindZip, behRawZip(93, 0, file, file)},
		{"zip member with method AES (99)", testkit.Works, KindZip, behRawZip(99, 1, file, file)},
		// Go's reader ignores the flag and reads the ciphertext as content;
		// the checksum, taken over the plain text, then fails.
		{"zip member encrypted with ZipCrypto", testkit.Works, KindZip, behRawZip(zip.Store, 1, []byte(testkit.Entropy(len(file), 9406)), file)},
		{"zip cut off (no central directory)", testkit.Works, KindZip, behZip(behFile{"a", file, zip.Deflate})[:60]},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := behSeen(c.kind, c.input, 1<<20)
			testkit.Check(t, c.gap, err != nil, "no error: the input counts as scanned")
		})
	}
}

// Content the zip format lets a file carry outside its member list.
func TestBehaviorUnpackHiddenContent(t *testing.T) {
	token := testkit.GitHub(9405)
	file := behSecretFile(token)
	clean := behZip(behFile{"readme", []byte("nothing here"), zip.Deflate})
	// Two archives glued together: readers use the last central directory,
	// so the first archive's members are never listed. Its data is still in
	// the file for anyone who cuts it out.
	t.Run("a second archive in front of the listed one", func(t *testing.T) {
		seen, err := behSeen(KindZip, append(behZip(behFile{".env", file, zip.Deflate}), clean...), 1<<20)
		testkit.Check(t, testkit.Leak, err != nil || bytes.Contains(seen, []byte(token)), "the unlisted archive was not shown to the scanner (%d bytes seen)", len(seen))
	})
	t.Run("compressed data after the end of a gzip stream is an error", func(t *testing.T) {
		_, err := behSeen(KindGzip, append(behGzip([]byte("clean")), behZip(behFile{".env", file, zip.Deflate})...), 1<<20)
		testkit.Check(t, testkit.Works, err != nil, "trailing data counts as scanned")
	})
}
