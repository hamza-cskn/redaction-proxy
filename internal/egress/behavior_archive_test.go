package egress

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Compression on the egress side. The scanner here knows the values the
// sandbox must not hold (the store); the question in every case is whether
// it looked inside the compressed bytes, refused them, or let them pass
// unseen.

func behGz(data []byte) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(data)
	zw.Close()
	return b.Bytes()
}

func behZipOf(name string, data []byte, method uint16) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
	w.Write(data)
	zw.Close()
	return b.Bytes()
}

func behTarOf(name string, data []byte) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))})
	tw.Write(data)
	tw.Close()
	return b.Bytes()
}

// behEnvFile is compressible text holding the value, so its compressed
// forms never hold the value in clear.
func behEnvFile(value string) []byte {
	filler := strings.Repeat("ordinary content of an ordinary file\n", 40)
	return []byte(filler + "TOKEN=" + value + "\n" + filler)
}

const (
	behArchiveLimit = 256 << 10
	behInflateLimit = 1 << 20
	behBodyLimit    = 256 << 10
)

func behWorld(t *testing.T) (*world, string) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}, DataHosts: []string{"backups.test"}}, func(c *Config) {
		c.ArchiveLimit, c.InflateLimit, c.BodyLimit = behArchiveLimit, behInflateLimit, behBodyLimit
	})
	value := testkit.GitHub(9501)
	w.store.Register(value, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	return w, value
}

// Responses: a download that holds a value the sandbox must not get back.
// Wanted: refused (or cut off); a clean download arrives byte for byte.
func TestBehaviorArchiveResponses(t *testing.T) {
	w, value := behWorld(t)
	file := behEnvFile(value)
	noise := make([]byte, behArchiveLimit+4096) // doesn't compress
	rnd := rand.NewChaCha8([32]byte{95, 2})
	rnd.Read(noise)
	big := behGz(behTarOf("pad.bin", append(noise, file...)))
	type response struct {
		name     string
		gap      testkit.Gap
		host     string
		ctype    string
		encoding string
		body     []byte
		deliver  bool // wanted: delivered unchanged
	}
	const oct = "application/octet-stream"
	cases := []response{
		// One level is opened (archive_test.go); these are the baselines.
		{name: "zip with the value", host: "files.test", ctype: oct, body: behZipOf(".env", file, zip.Deflate)},
		{name: "gzip with the value", host: "files.test", ctype: oct, body: behGz(file)},
		{name: "clean zip", host: "files.test", ctype: oct, body: behZipOf("a", behEnvFile("nothing"), zip.Deflate), deliver: true},
		{name: "tar, not compressed: the raw byte scan sees it", host: "files.test", ctype: "application/x-tar", body: behTarOf(".env", file)},

		// Nesting: only the outer container is opened.
		{name: "zip in zip", gap: testkit.Leak, host: "files.test", ctype: oct, body: behZipOf("inner.zip", behZipOf(".env", file, zip.Deflate), zip.Deflate)},
		{name: "zip in zip in zip", gap: testkit.Leak, host: "files.test", ctype: oct, body: behZipOf("b.zip", behZipOf("a.zip", behZipOf(".env", file, zip.Deflate), zip.Deflate), zip.Deflate)},
		{name: "gzip in gzip", gap: testkit.Leak, host: "files.test", ctype: oct, body: behGz(behGz(file))},
		{name: "tar.gz in tar.gz", gap: testkit.Leak, host: "files.test", ctype: "application/gzip", body: behGz(behTarOf("inner.tgz", behGz(behTarOf(".env", file))))},
		{name: "zip in tar.gz", gap: testkit.Leak, host: "files.test", ctype: "application/gzip", body: behGz(behTarOf("inner.zip", behZipOf(".env", file, zip.Deflate)))},
		{name: "zip in zip from a data host", gap: testkit.Leak, host: "backups.test", ctype: oct, body: behZipOf("inner.zip", behZipOf(".env", file, zip.Deflate), zip.Deflate)},

		// Recognized by the first bytes or the type only.
		{name: "zip behind a shell stub (self-extracting), no zip type", gap: testkit.Leak, host: "files.test", ctype: oct, body: append([]byte("#!/bin/sh\nexit 0\n"), behZipOf(".env", file, zip.Deflate)...)},
		{name: "gzip served as text/plain", gap: testkit.Leak, host: "files.test", ctype: "text/plain", body: behGz(file)},
		{name: "gzip served as image/png: the first bytes decide", host: "files.test", ctype: "image/png", body: behGz(file)},

		// Bombs and broken archives are refused (fail closed).
		{name: "zip bomb past the inflate limit", host: "files.test", ctype: oct, body: behZipOf("zeros", make([]byte, 4*behInflateLimit), zip.Deflate)},
		{name: "gzip magic, then garbage", host: "files.test", ctype: oct, body: append([]byte{0x1f, 0x8b, 8, 0}, "this is not deflate data at all"...)},
		{name: "zip magic, then garbage", host: "files.test", ctype: oct, body: []byte("PK\x03\x04\x00\x00 this is not a zip archive at all")},

		// Too big to scan: refused from a data host, passed from any other
		// (design §11). The second is a leak the design accepts.
		{name: "archive over the size limit, data host", host: "backups.test", ctype: "application/gzip", body: big},
		{name: "archive over the size limit, other host", gap: testkit.Leak, host: "files.test", ctype: "application/gzip", body: big},

		// Compression the proxy can't open is not recognized as an archive at
		// all: it streams through the raw byte scan, which can't see inside
		// (fail open). Wanted, like oversized archives: refuse it from a data
		// host; from other hosts passing is the price of xz/zstd downloads.
		{name: "xz from a data host", gap: testkit.Wrong, host: "backups.test", ctype: "application/x-xz", body: append([]byte("\xfd7zXZ\x00\x00\x04"), noise[:2000]...)},
		{name: "bzip2 from a data host", gap: testkit.Wrong, host: "backups.test", ctype: "application/x-bzip2", body: append([]byte("BZh91AY&SY"), noise[:2000]...)},
		{name: "zstd from a data host", gap: testkit.Wrong, host: "backups.test", ctype: "application/zstd", body: append([]byte("\x28\xb5\x2f\xfd"), noise[:2000]...)},
		{name: "7z from a data host", gap: testkit.Wrong, host: "backups.test", ctype: "application/x-7z-compressed", body: append([]byte("7z\xbc\xaf\x27\x1c"), noise[:2000]...)},
		{name: "xz from another host", host: "files.test", ctype: "application/x-xz", body: append([]byte("\xfd7zXZ\x00\x00\x04"), noise[:2000]...), deliver: true},
		{name: "zstd from another host", host: "files.test", ctype: "application/zstd", body: append([]byte("\x28\xb5\x2f\xfd"), noise[:2000]...), deliver: true},

		// A Content-Encoding the proxy can't decode is refused (fail closed).
		{name: "Content-Encoding br", host: "files.test", ctype: "text/plain", encoding: "br", body: []byte("clean text")},
		{name: "Content-Encoding zstd", host: "files.test", ctype: "text/plain", encoding: "zstd", body: []byte("clean text")},
		{name: "Content-Encoding deflate", host: "files.test", ctype: "text/plain", encoding: "deflate", body: []byte("clean text")},
		{name: "Content-Encoding gzip, gzip", host: "files.test", ctype: "text/plain", encoding: "gzip, gzip", body: behGz(behGz([]byte("clean text")))},
	}
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		for _, c := range cases {
			if "/"+strings.ReplaceAll(c.name, " ", "_") == r.URL.Path {
				rw.Header().Set("Content-Type", c.ctype)
				if c.encoding != "" {
					rw.Header().Set("Content-Encoding", c.encoding)
				}
				rw.Write(c.body)
			}
		}
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !c.deliver && c.encoding == "" && bytes.Contains(c.body, []byte(value)) && !strings.HasPrefix(c.name, "tar,") {
				t.Fatal("bad fixture: the value is in clear in the body")
			}
			resp, body, err := w.get(endpoint("https", c.host, up, "/"+strings.ReplaceAll(c.name, " ", "_")), nil)
			delivered := err == nil && resp.StatusCode == 200 && body == string(c.body)
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			if c.deliver {
				testkit.Check(t, c.gap, delivered, "not delivered unchanged (status %d, err %v)", status, err)
				return
			}
			refused := err != nil || resp.StatusCode == http.StatusBadGateway
			testkit.Check(t, c.gap, refused && !delivered, "delivered to the sandbox (status %d, %d bytes)", status, len(body))
		})
	}
}

// Text responses go through the detector, which doesn't decompress: a
// compressed copy of a known value inside text passes. Base64 of text that
// holds the value comes as base64 of the text with its marker.
func TestBehaviorArchiveInTextResponse(t *testing.T) {
	w, value := behWorld(t)
	file := behEnvFile(value)
	cases := []struct {
		name string
		gap  testkit.Gap
		blob string
	}{
		{"base64 of the value", testkit.Works, base64.StdEncoding.EncodeToString([]byte(value))},
		{"base64 of the file", testkit.Works, base64.StdEncoding.EncodeToString(file[len(file)/2-300 : len(file)/2+300])},
		{"base64 of gzip (gzip | base64)", testkit.Leak, base64.StdEncoding.EncodeToString(behGz(file))},
		{"base64 of zip", testkit.Leak, base64.StdEncoding.EncodeToString(behZipOf(".env", file, zip.Deflate))},
	}
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		for _, c := range cases {
			if "/"+strings.ReplaceAll(c.name, " ", "_") == r.URL.Path {
				rw.Write([]byte(`{"content":"` + c.blob + `"}`))
			}
		}
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, body, err := w.get(endpoint("https", "api.test", up, "/"+strings.ReplaceAll(c.name, " ", "_")), nil)
			if err != nil {
				t.Fatal(err)
			}
			// Base64 of text stays base64, of the text redacted: the blob
			// must not arrive as it was, nor the value in what arrives.
			var got struct{ Content string }
			json.Unmarshal([]byte(body), &got)
			dec, _ := base64.StdEncoding.DecodeString(got.Content)
			_, clear := testkit.FindLeak(body+string(dec), value)
			testkit.Check(t, c.gap, !strings.Contains(body, c.blob) && !clear, "the encoded blob reached the sandbox")
		})
	}
}

// Requests: a body that carries a known value out of the sandbox. Wanted:
// blocked, and nothing reaches the upstream.
func TestBehaviorCompressedRequests(t *testing.T) {
	w, value := behWorld(t)
	file := behEnvFile(value)
	up := w.serve(true, echoHandler)
	reversed := []byte(value)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	jsonOf := func(s string) []byte { return []byte(`{"content":"` + s + `"}`) }
	const js = "application/json"
	cases := []struct {
		name     string
		gap      testkit.Gap
		ctype    string
		encoding string
		body     []byte
		pass     bool // wanted: reaches the upstream
	}{
		// Content-Encoding: gzip is decoded and scanned (egress_test.go);
		// anything else is refused, whatever the body holds (fail closed).
		{name: "Content-Encoding gzip, clean", ctype: js, encoding: "gzip", body: behGz(jsonOf("nothing")), pass: true},
		{name: "Content-Encoding GZIP, the value", ctype: js, encoding: "GZIP", body: behGz(jsonOf(value))},
		{name: "Content-Encoding deflate", ctype: js, encoding: "deflate", body: jsonOf("nothing")},
		{name: "Content-Encoding zstd", ctype: js, encoding: "zstd", body: jsonOf("nothing")},
		{name: "Content-Encoding compress", ctype: js, encoding: "compress", body: jsonOf("nothing")},
		{name: "Content-Encoding gzip, gzip", ctype: js, encoding: "gzip, gzip", body: behGz(behGz(jsonOf("nothing")))},
		{name: "Content-Encoding gzip, body is not gzip", ctype: js, encoding: "gzip", body: jsonOf("nothing")},
		{name: "Content-Encoding gzip, cut off", ctype: js, encoding: "gzip", body: behGz(file)[:60]},

		// The body limit counts decoded bytes: a bomb or a value behind a
		// lot of padding is refused, not passed unscanned.
		{name: "gzip bomb past the body limit", ctype: "text/plain", encoding: "gzip", body: behGz(make([]byte, 16*behBodyLimit))},
		{name: "the value after the body limit, gzip", ctype: "text/plain", encoding: "gzip", body: behGz(append(make([]byte, behBodyLimit+100), value...))},
		{name: "the value after the body limit, plain", ctype: "text/plain", body: append(bytes.Repeat([]byte("a"), behBodyLimit+100), value...)},

		// Encoded forms of a known value are matched in a body…
		{name: "the value in base64", ctype: js, body: jsonOf(b64([]byte(value)))},
		{name: "the value inside a base64 blob", ctype: js, body: jsonOf(b64(file[len(file)/2-200 : len(file)/2+200]))},
		{name: "the value in hex", ctype: js, body: jsonOf(hex.EncodeToString([]byte(value)))},
		{name: "tar upload, not compressed", ctype: "application/x-tar", body: behTarOf(".env", file)},
		// …but only one level deep, and never through compression: the body
		// is matched as raw bytes, no archive is opened on the way out.
		{name: "the value in base64 of base64", gap: testkit.Leak, ctype: js, body: jsonOf(b64([]byte(b64([]byte(value)))))},
		{name: "the value in hex of base64", gap: testkit.Leak, ctype: js, body: jsonOf(hex.EncodeToString([]byte(b64([]byte(value)))))},
		{name: "gzip file upload", gap: testkit.Leak, ctype: "application/gzip", body: behGz(file)},
		{name: "zip file upload", gap: testkit.Leak, ctype: "application/zip", body: behZipOf(".env", file, zip.Deflate)},
		{name: "tar.gz upload", gap: testkit.Leak, ctype: "application/gzip", body: behGz(behTarOf(".env", file))},
		{name: "gzip file sent with Content-Encoding gzip", gap: testkit.Leak, ctype: "application/gzip", encoding: "gzip", body: behGz(behGz(file))},
		{name: "base64 of gzip in JSON", gap: testkit.Leak, ctype: js, body: jsonOf(b64(behGz(file)))},
		// Accepted: a sandbox that transforms a value on purpose can always
		// pick a transform no scanner knows.
		{name: "the value reversed", gap: testkit.Leak, ctype: js, body: jsonOf(string(reversed))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !c.pass && c.gap != testkit.Works && bytes.Contains(c.body, []byte(value)) {
				t.Fatal("bad fixture: the value is in clear in the body")
			}
			before := up.count()
			hdr := map[string]string{"Content-Type": c.ctype}
			if c.encoding != "" {
				hdr["Content-Encoding"] = c.encoding
			}
			resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/upload"), hdr, string(c.body))
			if err != nil {
				t.Fatal(err)
			}
			reached := up.count() > before
			if c.pass {
				testkit.Check(t, c.gap, reached && resp.StatusCode == 200, "blocked with status %d", resp.StatusCode)
				return
			}
			t.Logf("status %d", resp.StatusCode)
			testkit.Check(t, c.gap, !reached && resp.StatusCode >= 400, "the request reached the upstream (status %d)", resp.StatusCode)
		})
	}
}
