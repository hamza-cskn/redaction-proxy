package egress

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func tarGz(files map[string]string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for name, content := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))})
		tw.Write([]byte(content))
	}
	tw.Close()
	zw.Close()
	return b.Bytes()
}

func zipOf(files map[string]string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, content := range files {
		f, _ := zw.Create(name) // deflated
		f.Write([]byte(content))
	}
	zw.Close()
	return b.Bytes()
}

// Archives are decompressed and scanned before they are passed on (§11):
// one holding a value the sandbox must not get back is refused whole.
func TestArchiveResponses(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*", "registry.npmjs.org:*"}}, nil)
	scrubbed := testkit.GitHub(70)
	w.store.Register(scrubbed, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	filler := strings.Repeat("ordinary content\n", 500)
	archives := map[string][]byte{
		"/clean.tgz": tarGz(map[string]string{"a.txt": filler}),
		"/dirty.tgz": tarGz(map[string]string{"a.txt": filler, "config/.env": "TOKEN=" + scrubbed + "\n"}),
		"/clean.zip": zipOf(map[string]string{"a.txt": filler}),
		"/dirty.zip": zipOf(map[string]string{"a.txt": filler, "secret.txt": "token " + scrubbed}),
	}
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/octet-stream")
		rw.Write(archives[r.URL.Path])
	})
	for path, data := range archives {
		resp, body, err := w.get(endpoint("https", "files.test", up, path), nil)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if strings.HasPrefix(path, "/clean") {
			if resp.StatusCode != 200 || body != string(data) {
				t.Errorf("%s: clean archive changed or refused (%d)", path, resp.StatusCode)
			}
			continue
		}
		if resp.StatusCode != http.StatusBadGateway || len(body) > 200 {
			t.Errorf("%s: archive holding a scrubbed secret delivered (%d, %d bytes)", path, resp.StatusCode, len(body))
		}
	}
	// Public registries pass through unscanned (§11).
	resp, body, err := w.get(endpoint("https", "registry.npmjs.org", up, "/dirty.tgz"), nil)
	if err != nil || resp.StatusCode != 200 || body != string(archives["/dirty.tgz"]) {
		t.Fatalf("registry archive: %v %v", resp, err)
	}
}

// An archive too big to scan: refused from a host that holds your data,
// streamed (with the raw byte scan) from any other (§11).
func TestOversizedArchives(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}, DataHosts: []string{"backups.test"}},
		func(c *Config) { c.ArchiveLimit = 4 << 10 })
	big := tarGz(map[string]string{"a.bin": testkit.Entropy(20<<10, 71)})
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/gzip")
		rw.Write(big)
	})
	resp, _, err := w.get(endpoint("https", "backups.test", up, "/x.tgz"), nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("data host: %v %v", resp, err)
	}
	resp, body, err := w.get(endpoint("https", "downloads.test", up, "/x.tgz"), nil)
	if err != nil || resp.StatusCode != 200 || body != string(big) {
		t.Fatalf("other host: %v %v", resp, err)
	}
}

// Decompression is bounded: an archive that inflates past the limit is
// refused, not scanned forever (fail closed).
func TestArchiveBomb(t *testing.T) {
	w := newWorld(t, allowAll, func(c *Config) { c.ArchiveLimit = 1 << 20; c.InflateLimit = 1 << 20 })
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(make([]byte, 8<<20)) // 8 MiB of zeros, a few KiB compressed
	zw.Close()
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/gzip")
		rw.Write(b.Bytes())
	})
	resp, _, err := w.get(endpoint("https", "files.test", up, "/bomb.gz"), nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("%v %v", resp, err)
	}
}

// A public registry's metadata is public: it is passed on as it is, its
// maintainers' e-mails too, with known values masked only (live-projects:
// npm install crawled; composer's metadata holds authors' e-mails that
// composer.lock in the workspace made known).
func TestRegistryMetadata(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*", "registry.npmjs.org:*"}}, nil)
	scrubbed := testkit.GitHub(72)
	w.store.Register(scrubbed, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	docs := map[string]string{
		"/clean": `{"name":"body-parser","maintainers":[{"name":"dougwilson","email":"doug@somethingdoug.com"}],"dist":{"integrity":"sha512-` + testkit.Entropy(86, 73) + `"}}`,
		"/dirty": `{"name":"x","readme":"token ` + scrubbed + `"}`,
		// A search's answer repeats what was searched for, d="M<address>" too.
		"/drawn": `{"name":"x","readme":"<path d=\"M23.94.71.18\"/>"}`,
	}
	w.store.Register("23.94.71.18", marker.IP, store.Origin{Source: store.SourceFile, Ref: "hosts.txt"})
	cookie := "__cf_bm=" + testkit.Entropy(43, 74) + "; HttpOnly; Secure; Path=/"
	etag := `"` + testkit.Entropy(32, 75) + `"`
	digest := `sha-256="Ec2FrY1rmMkOPtes1khWvKbZTGvPpSWlKibTYRzpwu0="`
	backend := "fastlyshield--shield_ssl_cache_bfi_kbfi7400100_BFI 167.82.142.100:443" // rubygems.org's, another on each answer
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Set-Cookie", cookie)
		rw.Header().Set("ETag", etag)
		rw.Header().Set("Repr-Digest", digest)
		rw.Header().Set("X-Backend", backend)
		io.WriteString(rw, docs[r.URL.Path])
	})
	before := len(w.store.Entries())
	resp, body, err := w.get(endpoint("https", "registry.npmjs.org", up, "/clean"), nil)
	if err != nil || resp.StatusCode != 200 || body != docs["/clean"] {
		t.Fatalf("registry metadata changed: %v %v\n%s", resp, err, body)
	}
	// Its CDN's cookie, digests and backend's address are no secrets of the user's, and no new values in the store.
	if resp.Header.Get("Set-Cookie") != cookie || resp.Header.Get("ETag") != etag || resp.Header.Get("Repr-Digest") != digest || resp.Header.Get("X-Backend") != backend || len(w.store.Entries()) != before {
		t.Fatalf("a registry's headers became markers: %v, %d values, %d before", resp.Header, len(w.store.Entries()), before)
	}
	if _, body, _ := w.get(endpoint("https", "registry.npmjs.org", up, "/dirty"), nil); strings.Contains(body, scrubbed) || !strings.Contains(body, "token __redacted_") {
		t.Fatalf("a known value from a registry isn't masked: %s", body)
	}
	if _, body, _ := w.get(endpoint("https", "registry.npmjs.org", up, "/drawn"), nil); strings.Contains(body, "23.94.71.18") || !strings.Contains(body, `d=\"M__redacted_`) {
		t.Fatalf("a known address from a registry isn't masked in what looks like a drawing: %s", body)
	}
	// Any other host's JSON and cookie are redacted as before.
	resp, body, err = w.get(endpoint("https", "api.test", up, "/clean"), nil)
	if err != nil || strings.Contains(body, "doug@somethingdoug.com") || strings.Contains(resp.Header.Get("Set-Cookie"), cookie[:20]) {
		t.Fatalf("another host's e-mail or cookie passed: %v\n%s", err, body)
	}
}
