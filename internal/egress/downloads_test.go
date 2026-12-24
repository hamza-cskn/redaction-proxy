package egress

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
)

// The hosts of fonts and libraries that the default policy opens for downloads: what a build
// fetches there comes in byte for byte, and nothing goes there but the question for it.
func TestDownloadsHosts(t *testing.T) {
	c, err := gateway.ReadPolicyConfig("../../deploy/default-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var packed bytes.Buffer
	gz := gzip.NewWriter(&packed)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "package/index.js", Mode: 0o644, Size: 1})
	tw.Write([]byte("1"))
	tw.Close()
	gz.Close()
	tgz := packed.String()
	npm := map[string]string{"User-Agent": "npm/10.9.2 node/v22.12.0 linux x64 workspaces/false", "Accept": "*/*", "Npm-Command": "ci", "Pacote-Version": "20.0.0",
		"Pacote-Req-Type": "tarball", "Pacote-Pkg-Id": "remote:xlsx@0.20.3", "Pacote-Integrity": "sha512-x"}
	for _, x := range []struct {
		url, typ, content string
		hdr               map[string]string
	}{
		{"fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap", "text/css; charset=utf-8", "@font-face { font-family: 'Inter'; }", nil},
		{"fonts.bunny.net/instrument-sans/files/instrument-sans-latin-400-normal.woff2", "font/woff2", font, nil},
		{"cdn.jsdelivr.net/npm/lato-font@3.0.0/fonts/lato-hairline/lato-hairline.woff2", "font/woff2", font, nil},
		{"cdn.jsdelivr.net/npm/x@1.0.0/dist/x.zip", "application/zip", string(zipOf(map[string]string{"x.js": "1"})), nil},
		{"api.cdnjs.com/libraries/jquery/3.6.3", "application/json", `{"name":"jquery","version":"3.6.3"}`, nil},
		{"cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz", "application/gzip", tgz, npm},
		{"registry.npmjs.com/is-odd/-/is-odd-3.0.1.tgz", "application/octet-stream", tgz, npm},
		{"packagist.org/packages.json", "application/json", `{"packages":[]}`, nil},
	} {
		n := newInternet(t, c, nil, noText(x.typ, x.content))
		if resp, body, err := n.get("https://"+x.url, x.hdr); err != nil || resp.StatusCode != http.StatusOK || body != x.content {
			t.Errorf("%s: %v %v: %.200q", x.url, resp, err, body)
		}
		if n.asked() == nil || len(n.told) != 0 {
			t.Errorf("%s: the console was told %+v", x.url, n.told)
		}
		for _, r := range []struct {
			method, body string
			hdr          map[string]string
		}{{http.MethodPost, "x=1", nil}, {http.MethodPut, "{}", nil}, {http.MethodDelete, "", nil}, {http.MethodGet, "a body", nil},
			{http.MethodGet, "", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-Websocket-Version": "13", "Sec-Websocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}}} {
			resp, body, err := n.do(r.method, "https://"+x.url, r.hdr, r.body)
			if err != nil || resp.StatusCode != http.StatusForbidden || !strings.Contains(body, gateway.OnlyReads) {
				t.Errorf("%s %s: %v %v: %.200q", r.method, x.url, resp, err, body)
			}
		}
		if got := n.asked(); len(got) != 0 {
			t.Errorf("%s: a request that is no download went to %q", x.url, got)
		}
		host, _, _ := strings.Cut(x.url, "/")
		if len(n.told) == 0 || !strings.Contains(n.told[0].Kind, gateway.OnlyReads) || n.told[0].Detail != "to allow everything there, type: allow "+host {
			t.Errorf("%s: the console was told %+v", x.url, n.told)
		}
	}
	// Where everybody can put files, and a name that only looks like one of these.
	n := newInternet(t, c, nil, noText("font/woff2", font))
	for _, host := range []string{"storage.googleapis.com", "cdn.jsdelivr.net.evil.example"} {
		if resp, _, err := n.get("https://"+host+"/x.woff2", nil); err == nil && resp.StatusCode != http.StatusForbidden || len(n.asked()) != 0 {
			t.Errorf("%s is open", host)
		}
	}
}
