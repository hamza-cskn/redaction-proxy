package egress

import (
	"cmp"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// noText answers any request with content, as a server of files does: with a
// cookie of the network that delivers it, and what a cache asks by the next time.
func noText(contentType, content string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", contentType)
		rw.Header().Set("ETag", etag)
		rw.Header().Set("Set-Cookie", "__cf_bm="+testkit.Entropy(43, 9701)+"; path=/; HttpOnly; Secure")
		if r.Header.Get("Range") != "" {
			rw.WriteHeader(http.StatusPartialContent)
		}
		io.WriteString(rw, content)
	}
}

var etag = `W/"` + testkit.Entropy(27, 9702) + `"`

const font = "wOF2\x00\x01\x00\x00\x00\x00\xff\xfe"

// What the build of a real project fetches, once the user has typed "allow" for the
// host: it needs no login, so it is what everybody gets there, and it comes in
// byte for byte.
func TestPublicFileFromAnAllowedHost(t *testing.T) {
	jar := string(zipOf(map[string]string{"compositeContent.xml": "<repository name='Mars'/>"}))
	node := map[string]string{"Accept": "*/*", "Accept-Language": "*", "Sec-Fetch-Mode": "cors", "User-Agent": "node", "Accept-Encoding": "gzip, deflate"}
	for _, c := range []struct {
		project, url, typ, content string
		hdr                        map[string]string
	}{
		{"nuxt-ui-templates/atidone", "fonts.gstatic.com/s/spacegrotesk/v22/V8mDoQDjQSkFtoMM3T6r8E7mPb54C_k3HqUtEw.woff2", "font/woff2", font, node},
		{"laravel/laravel", "fonts.bunny.net/instrument-sans/files/instrument-sans-latin-400-normal.woff2", "font/woff2", font, node},
		{"symfony/demo", "cdn.jsdelivr.net/npm/lato-font@3.0.0/fonts/lato-hairline/lato-hairline.woff2", "font/woff2", font,
			map[string]string{"Accept": "*/*", "User-Agent": "Symfony HttpClient (Curl)", "Accept-Encoding": "gzip"}},
		{"adonisjs/adocasts", "storage.googleapis.com/chrome-for-testing-public/139.0.7258.154/linux64/chrome-headless-shell-linux64.zip", "application/zip",
			string(zipOf(map[string]string{"chrome-headless-shell-linux64/LICENSE": "Copyright"})), nil},
		{"google/google-java-format", "download.eclipse.org/releases/mars/compositeContent.jar", "application/java-archive", jar,
			map[string]string{"User-Agent": "Java/21.0.5", "Accept": "*/*", "Cache-Control": "no-cache", "Pragma": "no-cache"}},
		{"google/google-java-format, when it asks again", "download.eclipse.org/releases/mars/compositeContent.jar", "application/java-archive", jar,
			map[string]string{"If-Modified-Since": "Wed, 24 Jun 2015 12:00:00 GMT", "If-None-Match": etag}},
	} {
		host, _, _ := strings.Cut(c.url, "/")
		n := newInternet(t, gateway.PolicyConfig{Allow: []string{host}}, nil, noText(c.typ, c.content))
		for range 2 {
			known := len(n.store.Entries())
			resp, body, err := n.get("https://"+c.url, c.hdr)
			if err != nil || resp.StatusCode != http.StatusOK || body != c.content || resp.Header.Get("ETag") != etag {
				t.Errorf("%s: %v %v, %d bytes of %d: %.200q", c.project, resp, err, len(body), len(c.content), body)
				break
			}
			// With the cookie, the client's next request would have a login.
			if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
				t.Errorf("%s: cookies %q", c.project, got)
			}
			// A file's ETag is no secret of the user's.
			if got := len(n.store.Entries()); got != known {
				t.Errorf("%s: %d more values in the store", c.project, got-known)
			}
		}
		if len(n.told) != 0 || n.asked() == nil {
			t.Errorf("%s: the console was told %+v", c.project, n.told)
		}
	}
}

// Anything in the request that could be a login, and the file may be one that only
// the user gets: it stays out, and the console says so. The request went, as ever.
func TestFileThatNotEverybodyGets(t *testing.T) {
	const host = "files.example.com"
	secret := testkit.GitHub(9703)
	for _, c := range []struct {
		name, method, url string
		hdr               map[string]string
		addr              string
	}{
		{name: "a login", hdr: map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("anonymous:"))}},
		{name: "a token", hdr: map[string]string{"Authorization": "Bearer none"}},
		{name: "a cookie", hdr: map[string]string{"Cookie": "lang=en"}},
		{name: "Artifactory's key", hdr: map[string]string{"X-Jfrog-Art-Api": "none"}},
		{name: "GitLab's token", hdr: map[string]string{"Private-Token": "none"}},
		{name: "a header that nobody knows", hdr: map[string]string{"X-Tenant": "42"}},
		{name: "a signed address", url: "/backup.zip?X-Amz-Expires=300&X-Amz-Signature=0a1b2c"},
		{name: "a token in the address", url: "/backup.zip?token=none"},
		{name: "an empty query", url: "/backup.zip?"},
		{name: "a way up", url: "/public/%2e%2e/backup.zip"},
		{name: "a way up that is escaped twice", url: "/public/%252e%252e/backup.zip"},
		{name: "a POST", method: http.MethodPost},
		{name: "a PUT", method: http.MethodPut},
		{name: "a part of a file, which nobody can open", hdr: map[string]string{"Range": "bytes=0-"}},
		{name: "a private address", addr: "10.1.2.3"},
		{name: "a home network's address", addr: "192.168.1.20"},
		{name: "a VPN's address", addr: "100.64.3.2"},
		{name: "a unique local address", addr: "fd12:3456::1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var addrs map[string]string
			if c.addr != "" {
				addrs = map[string]string{host: c.addr}
			}
			n := newInternet(t, gateway.PolicyConfig{Allow: []string{host}}, addrs, noText("application/octet-stream", "\x00\x01"+secret))
			resp, body, err := n.do(cmp.Or(c.method, http.MethodGet), "https://"+host+cmp.Or(c.url, "/backup.zip"), c.hdr, "")
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusBadGateway || len(n.told) != 1 || !strings.Contains(n.told[0].Kind, "held back") {
				t.Errorf("%s, and the console was told %+v", resp.Status, n.told)
			}
			testkit.AssertNoLeak(t, body, "the answer", secret)
			if n.asked() == nil {
				t.Error("the host wasn't asked")
			}
		})
	}
}

// The same request, as everybody makes it, to a host that isn't the public's or
// didn't prove whose it is.
func TestHostThatIsNotThePublics(t *testing.T) {
	secret := testkit.GitHub(9704)
	answer := noText("application/octet-stream", "\x00\x01"+secret)
	held := func(t *testing.T, n *internet, url string) {
		t.Helper()
		resp, body, err := n.get(url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusBadGateway || len(n.told) != 1 {
			t.Errorf("%s: %s, and the console was told %+v", url, resp.Status, n.told)
		}
		testkit.AssertNoLeak(t, body, "the answer", secret)
	}
	t.Run("data_hosts", func(t *testing.T) {
		held(t, newInternet(t, gateway.PolicyConfig{Allow: []string{"*.example.com"}, DataHosts: []string{"files.example.com"}}, nil, answer), "https://files.example.com/backup.zip")
	})
	t.Run("another port", func(t *testing.T) {
		held(t, newInternet(t, gateway.PolicyConfig{Allow: []string{"files.example.com:*"}}, nil, answer), "https://files.example.com:8443/backup.zip")
	})
	for _, at := range []string{"files.example.com", "files.example.com:443"} {
		t.Run("in clear, "+at, func(t *testing.T) {
			n := newInternet(t, gateway.PolicyConfig{Allow: []string{"files.example.com"}}, nil, answer)
			n.up = n.serve(false, answer) // who is on the way can answer for it
			held(t, n, "http://"+at+"/backup.zip")
		})
	}
	t.Run("a name that is hidden", func(t *testing.T) {
		n := newInternet(t, gateway.PolicyConfig{Allow: []string{"files.corp.example"}}, nil, answer)
		mk, err := n.store.Register("files.corp.example", marker.Hostname, store.Origin{Source: store.SourceFile, Ref: ".env"})
		if err != nil {
			t.Fatal(err)
		}
		shown, ok := standin.For(n.store, marker.FindAll(mk)[0].ID, marker.Hostname, "files.corp.example", nil)
		if !ok {
			t.Fatal("no stand-in")
		}
		held(t, n, "https://"+shown+"/backup.zip")
	})
	// What no request over the wire gets to in a test.
	public := func(context.Context, gateway.Destination) bool { return true }
	pol, err := gateway.ParsePolicy(gateway.PolicyConfig{Allow: []string{"files.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, allowAll, nil)
	known := testkit.Entropy(24, 9708)
	mk, err := w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	whole := func() (*handler, *http.Response) {
		cfg := w.limited
		cfg.Policy, cfg.Public = pol, public
		return &handler{e: &Egress{cfg: cfg}, scheme: "https", d: gateway.Destination{Host: "files.example.com", Port: 443, Asked: "files.example.com"}},
			&http.Response{StatusCode: http.StatusOK, Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/backup.zip"}, Header: http.Header{}}}
	}
	if h, resp := whole(); h.publicFile(resp) != "" {
		t.Fatalf("the plain case: %s", h.publicFile(resp))
	}
	for name, change := range map[string]func(*handler, *http.Response){
		"a client certificate":        func(h *handler, _ *http.Response) { h.standin = &store.Standin{} },
		"a value that a rule let in":  func(h *handler, _ *http.Response) { h.valued = true },
		"a value put back":            func(h *handler, _ *http.Response) { h.resolved = []resolvedValue{{"v", "m"}} },
		"a Kubernetes API":            func(h *handler, _ *http.Response) { h.e.cfg.KubeAPI = func(string) bool { return true } },
		"an address, public as it is": func(h *handler, _ *http.Response) { h.d = gateway.Destination{Host: "172.217.16.155", Port: 443} },
		"a name without a dot":        func(h *handler, _ *http.Response) { h.d.Host = "files" },
		"nobody knows the address":    func(h *handler, _ *http.Response) { h.e.cfg.Public = nil },
		"a login before the host":     func(_ *handler, r *http.Response) { r.Request.URL.User = url.User("me") },
		"a body":                      func(_ *handler, r *http.Response) { r.Request.ContentLength = 2 },
		"a value's marker":            func(_ *handler, r *http.Response) { r.Request.URL.Path = "/" + mk },
		"a value in clear":            func(_ *handler, r *http.Response) { r.Request.Header.Set("User-Agent", known) },
		"an error's picture":          func(_ *handler, r *http.Response) { r.StatusCode = http.StatusForbidden },
	} {
		h, resp := whole()
		if change(h, resp); h.publicFile(resp) == "" {
			t.Errorf("%s: a file for everybody", name)
		}
	}
}

// A value of the user's in the request says who asks, whether it goes in clear,
// after the user's yes, or as what stands for it.
func TestPublicFileAskedForWithAValue(t *testing.T) {
	const host = "files.example.com"
	n := newInternet(t, gateway.PolicyConfig{Allow: []string{host}}, nil, noText("application/octet-stream", font))
	mk, err := n.store.Register(testkit.Entropy(24, 9705), marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	mail, err := n.store.Register("jo.doe@corp.example", marker.Email, store.Origin{Source: store.SourceFile, Ref: "README.md"})
	if err != nil {
		t.Fatal(err)
	}
	for _, pos := range []Position{PosURL, PosHeader} {
		n.decide(mk, host, pos, true)
	}
	for _, c := range []struct {
		name, path string
		hdr        map[string]string
	}{
		{"in the path", "/" + mk + "/x.woff2", nil},
		{"in a header", "/x.woff2", map[string]string{"User-Agent": "tool " + mk}},
		{"an address in the path", "/" + mail + "/x.woff2", nil},
		{"an address in a header", "/x.woff2", map[string]string{"User-Agent": "tool (" + mail + ")"}},
	} {
		if resp, body, err := n.get("https://"+host+c.path, c.hdr); err != nil || resp.StatusCode == http.StatusOK || strings.Contains(body, "wOF2") {
			t.Errorf("%s: %v %v %q", c.name, resp, err, body)
		}
	}
	if resp, _, err := n.get("https://"+host+"/x.woff2", nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("without one: %v %v", resp, err)
	}
}

// What the proxy knows of the user's stays out of a public file too, and what it
// doesn't know is still found in a text of the same host.
func TestPublicFileWithAKnownValue(t *testing.T) {
	const host = "files.example.com"
	known, unknown := testkit.GitHub(9706), testkit.GitHub(9707)
	answers := map[string]http.HandlerFunc{
		"/raw.bin":    noText("application/octet-stream", "\x00\x01"+strings.Repeat("\xff", 70<<10)+known+"\x00after"),
		"/packed.zip": noText("application/zip", string(zipOf(map[string]string{"a/.env": "TOKEN=" + known + "\n"}))),
		"/packed.jar": noText("application/octet-stream", string(zipOf(map[string]string{"a.properties": "token=" + known + "\n"}))),
		"/packed.tgz": noText("application/gzip", auditGzip("TOKEN="+known+"\n")),
		"/clean.zip":  noText("application/zip", string(zipOf(map[string]string{"a/.env": "TOKEN=none\n"}))),
		"/header.bin": func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "font/woff2")
			rw.Header().Set("X-Note", known)
			io.WriteString(rw, font)
		},
		"/config.yaml": noText("text/plain", "token: "+unknown+"\n"),
	}
	n := newInternet(t, gateway.PolicyConfig{Allow: []string{host}}, nil, func(rw http.ResponseWriter, r *http.Request) { answers[r.URL.Path](rw, r) })
	if _, err := n.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
		t.Fatal(err)
	}
	for path := range answers {
		resp, body, err := n.get("https://"+host+path, nil)
		all := body
		if resp != nil {
			all += resp.Header.Get("X-Note")
		}
		testkit.AssertNoLeak(t, all, path, known, unknown)
		whole := err == nil && resp.StatusCode == http.StatusOK
		if want := path == "/clean.zip" || path == "/header.bin" || path == "/config.yaml"; whole != want {
			t.Errorf("%s: %v %v, %d bytes", path, resp, err, len(body))
		}
	}
}

// In a file that everybody gets an address is none where a longer number goes on: ICU, in
// tailwind's program, lists digits so, and hexpm/hexpm has 1.2.3.4 in its code.
func TestPublicFileWithDigits(t *testing.T) {
	const host = "files.example.com"
	for body, want := range map[string]bool{
		"\x00\x000.1.2.3.4.5.6.7.8.9.1.1": true,
		"\x00\x0011.2.3.4\x00":            true,
		// cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz numbers what it reads, and
		// danny-avila/LibreChat has 0.1.2.3 in a test.
		string(zipOf(map[string]string{"xlsx.js": "/* 21.2.3.4.32 srgbClr CT_SRgbColor */"})): true,
		"\x00\x001.2.3.4\x00":   false,
		"\x00\x00v.1.2.3.4\x00": false,
	} {
		n := newInternet(t, gateway.PolicyConfig{Allow: []string{host}, PublicGitHub: true}, nil, noText("application/octet-stream", body))
		if _, err := n.store.Register("1.2.3.4", marker.IP, store.Origin{Source: store.SourceFile, Ref: "local.ex"}); err != nil {
			t.Fatal(err)
		}
		for _, u := range []string{"https://" + host + "/x.bin", "https://" + github + "/o/r/releases/download/v1/x"} {
			if _, got, err := n.get(u, nil); (err == nil && got == body) != want {
				t.Errorf("%s: %q as %q, %v", u, body, got, err)
			}
		}
	}
}

// In paranoid mode no such file comes in, whoever may have it (row 37 of the list of
// 2026-12-25).
func TestPublicFileNotInParanoidMode(t *testing.T) {
	const host = "fonts.example.com"
	for mode, want := range map[gateway.Mode]int{gateway.ModeDefault: http.StatusOK, gateway.ModeParanoid: http.StatusBadGateway} {
		n := newInternet(t, gateway.PolicyConfig{Mode: mode, Allow: []string{host}}, nil, noText("font/woff2", font))
		resp, _, err := n.get("https://"+host+"/a.woff2", nil)
		if err != nil || resp.StatusCode != want {
			t.Errorf("%s: %v %v, want %d", mode, resp, err, want)
		}
	}
}
