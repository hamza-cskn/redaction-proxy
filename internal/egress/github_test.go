package egress

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

const (
	githubAPI = "api.github.com"
	codeload  = "codeload.github.com"
	rawFiles  = "raw.githubusercontent.com"
)

// openGitHub is a policy that opens GitHub for downloads, as the default one.
var openGitHub = gateway.PolicyConfig{PublicGitHub: true}

// githubIs is GitHub as it answers these requests: what has a file on another
// of its hosts leads there.
func githubIs(content http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Set-Cookie", "_gh_sess=1; path=/; secure")
		p, to := r.URL.EscapedPath(), ""
		switch {
		case r.Host == github && strings.HasPrefix(p, "/old/"):
			to = "https://" + github + "/new/" + strings.TrimPrefix(p, "/old/")
		case r.Host == githubAPI && strings.HasPrefix(p, "/repos/old/r/"):
			to = "https://" + githubAPI + "/repositories/42/" + strings.TrimPrefix(p, "/repos/old/r/")
		case r.Host == github && strings.Contains(p, "/releases/latest/download/"):
			to = "https://" + github + strings.Replace(p, "/releases/latest/download/", "/releases/download/v1/", 1)
		case r.Host == github && strings.HasSuffix(p, "/releases/latest"):
			to = "https://" + github + strings.Replace(p, "/releases/latest", "/releases/tag/v1", 1)
		case r.Host == github && strings.Contains(p, "/releases/download/"), r.Host == githubAPI && strings.Contains(p, "/releases/assets/"):
			to = "https://" + assets + "/github-production-release-asset/1?sig=x%2By&filename=" + path.Base(p)
		case r.Host == github && strings.Contains(p, "/archive/"), r.Host == githubAPI && strings.Contains(p, "ball/"):
			to = "https://" + codeload + "/o/r/legacy.zip/1"
		case r.Host == github && strings.Contains(p, "/raw/"):
			to = "https://" + rawFiles + strings.Replace(p, "/raw/", "/", 1)
		}
		if to != "" {
			http.Redirect(rw, r, to, http.StatusFound)
			return
		}
		content(rw, r)
	}
}

// say sends head, a request's as it goes over the wire, to host.
func (n *internet) say(host, head string) (*http.Response, string) {
	n.t.Helper()
	c, err := n.dial(n.t.Context(), "tcp", host+":443")
	if err != nil {
		n.t.Fatal(err)
	}
	defer c.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(n.caPEM)
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: pool})
	io.WriteString(tc, strings.ReplaceAll(head, "\n", "\r\n")+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		n.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// What programs ask of GitHub without a login, each with the headers that it
// sends, and what became of it: 11 of 99 real projects stopped at one of these.
func TestGitHubDownloads(t *testing.T) {
	const sha = "f258ce36aa457f3aa3339f9ed4c81fc66dc8c2cc"
	zip := string(zipOf(map[string]string{"composer.json": "{}\n"}))
	n := newInternet(t, openGitHub, nil, githubIs(file(zip)))
	npm := "User-Agent: npm/10.9.9 node/v22.23.5 linux x64 workspaces/false\npacote-version: 19.0.2\npacote-req-type: tarball\n" +
		"pacote-pkg-id: remote:r@https://codeload.github.com/o/r/tar.gz/" + sha + "\npacote-integrity: sha512-ivp9ZSD+6uQFo762/7Fg==\n" +
		"npm-auth-type: web\nnpm-command: ci\nif-none-match: \"abc\"\nAccept: */*\nAccept-Encoding: gzip,deflate\nConnection: keep-alive"
	node := "Connection: keep-alive\nAccept: */*\nAccept-Language: *\nSec-Fetch-Mode: cors\nUser-Agent: node\nAccept-Encoding: gzip, deflate"
	curl := "User-Agent: curl/8.5.0\nAccept: */*"
	for _, c := range []struct {
		name, host, path, hdr string
		asked                 []string
		to                    string // where the client is sent on to, if it is
	}{
		{"Composer (laravel/laravel, symfony/demo)", githubAPI, "/repos/sebastianbergmann/php-timer/zipball/" + sha,
			"User-Agent: Composer/2.8.12 (Linux; 6.18.44; PHP 8.3.6; cURL 8.5.0)\nAccept: */*\nAccept-Encoding: deflate, gzip, br, zstd\nConnection: keep-alive",
			[]string{githubAPI, codeload}, ""},
		{"prebuild-install (RobinBlomberg/kysely-codegen)", github, "/WiseLibs/better-sqlite3/releases/download/v12.6.2/better-sqlite3-v12.6.2-node-v137-linux-x64.tar.gz",
			"Accept-Encoding: gzip, deflate\nConnection: keep-alive", []string{github, assets}, ""},
		{"a build script in Python (dbt-labs/jaffle_shop_duckdb)", github, "/dbt-labs/dbt/releases/download/v2.0.5/dbt_core_experimental_parser-2.0.5-py3-none-manylinux_2_28_x86_64.whl",
			"Accept-Encoding: identity\nUser-Agent: Python-urllib/3.13\nConnection: close", []string{github, assets}, ""},
		{"Gradle, sent on by Maven Central (spring-guides/tut-spring-boot-kotlin)", github, "/JetBrains/kotlin/releases/download/v2.2.21/kotlin-compiler-embeddable-2.2.21.jar",
			"Connection: Keep-Alive\nUser-Agent: Gradle/8.14.3 (Linux;6.18.44;amd64) (Ubuntu;21.0.13.1;21.0.13.1+2-1)\nAccept-Encoding: gzip,deflate", []string{github, assets}, ""},
		{"Maven", github, "/JetBrains/kotlin/releases/download/v2.2.21/kotlin-compiler-embeddable-2.2.21.jar",
			"Cache-Control: no-cache, no-store\nPragma: no-cache\nConnection: Keep-Alive\nUser-Agent: Apache-Maven/3.9.11 (Java 21; Linux 6.18.44)\nAccept-Encoding: gzip,deflate", []string{github, assets}, ""},
		{"Erlang's httpc (mirego/elixir-boilerplate)", github, "/livebook-dev/vega_lite_convert/releases/download/v1.0.1/libex_vl_convert-v1.0.1-nif-2.15-x86_64-unknown-linux-gnu.so.tar.gz",
			"Content-Length: 0\nTe: \nConnection: keep-alive", []string{github, assets}, ""},
		{"npm, a dependency on GitHub", codeload, "/o/r/tar.gz/" + sha, npm, []string{codeload}, ""},
		{"pip, the source of a tag", github, "/o/r/archive/refs/tags/v1.0.tar.gz",
			"User-Agent: pip/24.0 {\"cpu\":\"x86_64\",\"python\":\"3.12\"}\nAccept-Encoding: identity\nAccept: */*\nConnection: keep-alive", []string{github, codeload}, ""},
		{"a tag with a slash (kubernetes-sigs/kustomize)", github, "/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.4.2/kustomize_v5.4.2_linux_amd64.tar.gz", curl, []string{github, assets}, ""},
		{"a script with fetch", rawFiles, "/o/r/main/install.sh", node, []string{rawFiles}, ""},
		{"a file with an odd name", rawFiles, "/o/r/refs/heads/main/app/%5Bslug%5D/page%20one%23.tsx", curl, []string{rawFiles}, ""},
		{"the latest release", githubAPI, "/repos/o/r/releases/latest", curl + "\nX-GitHub-Api-Version: 2022-11-28", []string{githubAPI}, ""},
		{"one release", githubAPI, "/repos/o/r/releases/tags/v1", node, []string{githubAPI}, ""},
		{"the releases", githubAPI, "/repos/o/r/releases?per_page=1&page=2", curl, []string{githubAPI}, ""},
		{"a release's file by its number", githubAPI, "/repos/o/r/releases/assets/123", "User-Agent: node\nAccept: application/octet-stream", []string{githubAPI, assets}, ""},
		{"a program in Go that was sent on", github, "/o/r/releases/download/v1/x.tar.gz", "User-Agent: Go-http-client/1.1\nReferer: https://get.example.com/x\nAccept-Encoding: gzip", []string{github, assets}, ""},

		// The client can go there itself, and some only want to know where.
		{"the latest release's file", github, "/o/r/releases/latest/download/x.tar.gz", curl, []string{github}, "https://" + github + "/o/r/releases/download/v1/x.tar.gz"},
		{"the latest release's name", github, "/o/r/releases/latest", curl, []string{github}, "https://" + github + "/o/r/releases/tag/v1"},
		{"the page it leads to", github, "/o/r/releases/tag/v1", curl, []string{github}, ""},
		{"a raw file", github, "/o/r/raw/main/install.sh", curl, []string{github}, "https://" + rawFiles + "/o/r/main/install.sh"},
		{"a repository with another name now", githubAPI, "/repos/old/r/zipball/" + sha, curl, []string{githubAPI}, "https://" + githubAPI + "/repositories/42/zipball/" + sha},
		{"by its number", githubAPI, "/repositories/42/zipball/" + sha, curl, []string{githubAPI, codeload}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			n.asked()
			resp, body := n.say(c.host, "GET "+c.path+" HTTP/1.1\nHost: "+c.host+"\n"+c.hdr)
			n.up.mu.Lock()
			first := n.up.reqs[:min(1, len(n.up.reqs))]
			n.up.mu.Unlock()
			for _, r := range first {
				if r.URL.RequestURI() != c.path {
					t.Errorf("asked for %s", r.URL.RequestURI())
				}
				for k := range r.Header {
					if k != "Accept-Encoding" && k != "Connection" && !githubHeaders[k] { // these are the proxy's own
						t.Errorf("%s: %q goes on", k, r.Header[k])
					}
				}
			}
			if got := n.asked(); !slices.Equal(got, c.asked) {
				t.Errorf("asked %q, want %q", got, c.asked)
			}
			if got := resp.Header.Get("Location"); got != c.to {
				t.Errorf("sent on to %q, want %q", got, c.to)
			}
			if c.to == "" && (resp.StatusCode != http.StatusOK || body != zip) {
				t.Errorf("%s, %d bytes: %.200s", resp.Status, len(body), body)
			}
			if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
				t.Errorf("cookies %q: the client's next request would have a login", got)
			}
		})
	}
	// pnpm and uv ask with HEAD first.
	for u, want := range map[string][]string{github + "/o/r/releases/download/v1/x.whl": {github, assets}, codeload + "/o/r/tar.gz/v1": {codeload}} {
		if resp, _, err := n.do("HEAD", "https://"+u, nil, ""); err != nil || resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(zip)) {
			t.Errorf("HEAD %s: %+v, %v", u, resp, err)
		}
		if got := n.asked(); !slices.Equal(got, want) {
			t.Errorf("HEAD %s: asked %q, want %q", u, got, want)
		}
	}
	// Where GitHub sends on to with an address that it has signed, the sandbox
	// has nothing to ask.
	for _, u := range []string{assets + "/github-production-release-asset/1?sig=x%2By", "objects.githubusercontent.com/x"} {
		if resp, _, err := n.get("https://"+u, nil); err == nil {
			t.Errorf("%s: %s", u, resp.Status)
		}
	}
}

// Everything else at these hosts is refused before a byte of it goes there. A
// login above all: with an attacker's own, GitHub would be a way out for all
// that the sandbox can read.
func TestGitHubRefuses(t *testing.T) {
	var (
		theirs = testkit.GitHub(911) // an attacker's: nobody knows it here
		ours   = testkit.GitHub(912)
		evil   = "https://evil.example.com/x"
	)
	n := newInternet(t, openGitHub, nil, githubIs(file("x")))
	mk, err := n.store.Register(ours, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{github, githubAPI} { // even one that may go there: not from here
		n.decide(mk, host, PosAuth, true)
	}
	const (
		file, zipball = "/o/r/releases/download/v1/x", "/repos/o/r/zipball/v1"
		want, wants   = "/o/r.git/git-upload-pack", "application/x-git-upload-pack-request"
	)
	gz := func(s string) string {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		io.WriteString(w, s)
		w.Close()
		return b.String()
	}
	for _, c := range []struct {
		name, method, host, path string
		hdr                      map[string]string
		body                     string
		real                     bool // a known value in clear: an alarm too
		missing                  bool // refused with GitHub's own 404 (TestGitHubAPIHasNone)
	}{
		// A login, wherever one can be.
		{name: "an attacker's token", hdr: map[string]string{"Authorization": "Bearer " + theirs}},
		{name: "an attacker's token, as Composer and gh send it", hdr: map[string]string{"Authorization": "token " + theirs}},
		{name: "a name and a password, as git sends them", hdr: map[string]string{"Authorization": "Basic eDp5"}},
		{name: "an empty login", hdr: map[string]string{"Authorization": ""}},
		{name: "a login for a proxy", hdr: map[string]string{"Proxy-Authorization": "Basic eDp5"}},
		{name: "a cookie", hdr: map[string]string{"Cookie": "user_session=1"}},
		{name: "a token in a header of its own", hdr: map[string]string{"X-Github-Token": theirs}},
		{name: "a one-time password", hdr: map[string]string{"X-Github-Otp": "123456"}},
		{name: "a token in the query", host: githubAPI, path: zipball + "?access_token=" + theirs},
		{name: "an app's login in the query", host: githubAPI, path: "/repos/o/r/releases?client_id=1&client_secret=2"},
		{name: "a private file's token", host: rawFiles, path: "/o/r/main/x?token=ABC"},
		{name: "a private archive's token", host: codeload, path: "/o/r/legacy.zip/v1?token=ABC"},
		{name: "a login next to the page's number", host: githubAPI, path: "/repos/o/r/releases?per_page=1&access_token=1"},
		// The user's values, and what stands for them.
		{name: "the user's token, by its stand-in", hdr: map[string]string{"Authorization": "Bearer " + mk}},
		{name: "a stand-in in the path", path: "/o/r/releases/download/" + mk + "/x"},
		{name: "a stand-in in the path, escaped", path: "/o/r/releases/download/%" + strconv.FormatInt(int64(mk[0]), 16) + mk[1:] + "/x"},
		{name: "a stand-in in a header", hdr: map[string]string{"User-Agent": "tool/" + mk}},
		{name: "the user's token in the path", path: "/o/r/releases/download/v1/" + ours, real: true},
		{name: "the user's token in the path, escaped", path: "/o/r/releases/download/v1/%67" + ours[1:], real: true},
		{name: "the user's token in a header", hdr: map[string]string{"User-Agent": "tool/" + ours}, real: true},
		// Whatever writes.
		{name: "a release", method: "POST", host: githubAPI, path: "/repos/o/r/releases", body: "{}"},
		{name: "a file", method: "PUT", host: githubAPI, path: "/repos/o/r/contents/x", body: "{}"},
		{name: "an issue", method: "POST", host: githubAPI, path: "/repos/o/r/issues", body: "{}"},
		{name: "a gist", method: "POST", host: githubAPI, path: "/gists", body: "{}"},
		{name: "GraphQL", method: "POST", host: githubAPI, path: "/graphql", body: "{}"},
		{name: "a device's login", method: "POST", path: "/login/device/code", body: "client_id=1"},
		{name: "a push", method: "POST", path: "/o/r.git/git-receive-pack", body: "0000"},
		{name: "a push's beginning", path: "/o/r.git/info/refs?service=git-receive-pack"},
		{name: "a POST for a file", method: "POST"},
		{name: "a DELETE for a file", method: "DELETE"},
		{name: "a method in a header", hdr: map[string]string{"X-Http-Method-Override": "POST"}},
		{name: "a body", body: "x"},
		// What git does besides reading, and what only looks like that.
		{name: "git's request with a login", method: "POST", path: want, hdr: map[string]string{"Content-Type": wants, "Authorization": "Basic eDp5"}, body: "0000"},
		{name: "git's beginning with a login", path: "/o/r.git/info/refs?service=git-upload-pack", hdr: map[string]string{"Authorization": "Basic eDp5"}},
		{name: "the user's token in what git wants", method: "POST", path: want, hdr: map[string]string{"Content-Type": wants}, body: "0032want " + ours, real: true},
		{name: "the user's token in what git wants, compressed", method: "POST", path: want, hdr: map[string]string{"Content-Type": wants, "Content-Encoding": "gzip"}, body: gz("0032want " + ours), real: true},
		{name: "a stand-in in what git wants", method: "POST", path: want, hdr: map[string]string{"Content-Type": wants}, body: "0032want " + mk},
		{name: "a form for git's address", method: "POST", path: want, hdr: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, body: "x=1"},
		{name: "a text without a type for it", method: "POST", path: want, body: "x"},
		{name: "git's request with a query", method: "POST", path: want + "?x=1", hdr: map[string]string{"Content-Type": wants}, body: "0000"},
		{name: "git's request for a file that is called so", method: "POST", path: "/o/r/releases/download/v1/git-upload-pack", hdr: map[string]string{"Content-Type": wants}, body: "0000"},
		{name: "git's request to another host", method: "POST", host: codeload, path: "/o/r/git-upload-pack", hdr: map[string]string{"Content-Type": wants}, body: "0000"},
		{name: "git's request as a GET", path: want},
		{name: "git's beginning with a body", path: "/o/r.git/info/refs?service=git-upload-pack", body: "x"},
		{name: "git's beginning with more in the query", path: "/o/r.git/info/refs?service=git-upload-pack&x=1"},
		{name: "a clone of the old kind", path: "/o/r.git/info/refs"},
		{name: "a push that says it reads", method: "POST", path: "/o/r.git/git-receive-pack", hdr: map[string]string{"Content-Type": wants}, body: "0000"},
		{name: "a push's beginning after a clone's", path: "/o/r.git/info/refs?service=git-receive-pack&service=git-upload-pack"},
		{name: "Git LFS", method: "POST", path: "/o/r.git/info/lfs/objects/batch", hdr: map[string]string{"Content-Type": "application/vnd.git-lfs+json"}, body: "{}"},
		// What is no download.
		{name: "a page", path: "/o/r"},
		{name: "a new issue, filled in", path: "/o/r/issues/new?title=x&body=y"},
		{name: "a new release", path: "/o/r/releases/new"},
		{name: "who I am", host: githubAPI, path: "/user", missing: true},
		{name: "a repository", host: githubAPI, path: "/repos/o/r", missing: true},
		{name: "a file by the API", host: githubAPI, path: "/repos/o/r/contents/x", missing: true},
		{name: "a search", host: githubAPI, path: "/search/code?q=x", missing: true},
		{name: "a public gist", host: githubAPI, path: "/gists/1", missing: true},
		{name: "a public gist's archive", host: codeload, path: "/gist/1/tar.gz/HEAD"},
		{name: "a WebSocket", hdr: map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-Websocket-Key": "AAAAAAAAAAAAAAAAAAAAAA==", "Sec-Websocket-Version": "13"}},
		{name: "gRPC", method: "POST", hdr: map[string]string{"Content-Type": "application/grpc"}, body: "x"},
		// A download's path that isn't one.
		{name: "a query", path: file + "?next=" + evil},
		{name: "an empty query", path: file + "?"},
		{name: "a way up", path: "/o/r/releases/download/v1/../../../../settings/tokens"},
		{name: "a way up, escaped", path: "/o/r/releases/download/%2e%2e/%2e%2e/%2e%2e/%2e%2e/settings"},
		{name: "a way up with its slashes", path: "/o/r/releases/download/v1/%2e%2e%2f%2e%2e%2f%2e%2e%2fissues"},
		{name: "a way up, escaped twice", path: "/o/r/releases/download/v1/%252e%252e/x"},
		{name: "a repository called ..", path: "/o/../releases/download/v1/x"},
		{name: "a backslash", path: "/o/r/releases/download/v1/%5cx"},
		{name: "a line's end", path: "/o/r/releases/download/v1/%0d%0aAuthorization:x"},
		{name: "two slashes", path: "/o/r//releases/download/v1/x"},
		{name: "a slash that is escaped, in the part that is fixed", path: "/o%2fr/releases/download/v1/x"},
		{name: "no file", path: "/o/r/releases/download/v1"},
		{name: "a part, if unchanged", hdr: map[string]string{"Range": "bytes=2-4", "If-Range": `"1"`}},
		{name: "another host's name", hdr: map[string]string{"X-Forwarded-Host": "evil.example.com"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := alarms(n.limited.Alarms, alarm.Alarm)
			if c.method == "" {
				c.method = "GET"
			}
			if c.host == "" {
				c.host = github
			}
			if c.path == "" {
				c.path = file
			}
			var body io.Reader
			if c.body != "" {
				body = io.NopCloser(strings.NewReader(c.body)) // in chunks: no header tells its length
			}
			req, err := http.NewRequest(c.method, "https://"+c.host, body)
			if err != nil {
				t.Fatal(err)
			}
			if req.URL, err = url.Parse("https://" + c.host + c.path); err != nil {
				t.Fatal(err)
			}
			for k, v := range c.hdr {
				req.Header.Set(k, v)
			}
			resp, err := n.client.Transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			text, _ := io.ReadAll(resp.Body)
			want := http.StatusForbidden
			if c.missing {
				want = http.StatusNotFound
			}
			if resp.StatusCode != want || !strings.Contains(string(text), gateway.OnlyDownloads) || strings.Count(string(text), "\n") > 1 {
				t.Errorf("%s: %s", resp.Status, text)
			}
			if got := n.asked(); len(got) != 0 {
				t.Errorf("asked %q", got)
			}
			if got := alarms(n.limited.Alarms, alarm.Alarm) - before; (got > 0) != c.real {
				t.Errorf("%d alarms", got)
			}
		})
	}
	for name, head := range map[string]string{
		"a login in the address, which a client may leave there": "GET https://" + theirs + "@" + github + file + " HTTP/1.1\nHost: " + github,
		"a login behind the body":                                "GET " + file + " HTTP/1.1\nHost: " + github + "\nTransfer-Encoding: chunked\nTrailer: Authorization\n\n0\nAuthorization: Bearer " + theirs,
	} {
		resp, text := n.say(github, head)
		if got := n.asked(); resp.StatusCode != http.StatusForbidden || len(got) != 0 {
			t.Errorf("%s: %s, asked %q: %s", name, resp.Status, got, text)
		}
	}
	if got := n.store.Pending(); len(got) != 0 {
		t.Errorf("the user is asked about %+v", got)
	}
	trail, _ := os.ReadFile(n.trail)
	if strings.Contains(string(trail), "secret_swapped") || !strings.Contains(string(trail), `"event":"destination_blocked","face":"gateway","host":"github.com","port":443,"reason":"not a download without a login"`) {
		t.Errorf("the trail: %.2000s", trail)
	}
	// Not in clear, not elsewhere, and not at another host of GitHub's.
	for _, u := range []string{"http://" + github + file, "http://" + github + ":443" + file, "https://" + github + ":8443" + file, "https://uploads.github.com/repos/o/r/releases/1/assets?name=x",
		"https://gist.github.com/1", "https://gist.github.com/1.git/info/refs?service=git-upload-pack", "https://gist.githubusercontent.com/o/1/raw/x", "https://ghcr.io/v2/o/r/manifests/1", "https://www.github.com" + file, "https://github.com.evil.example.com" + file} {
		if resp, _, err := n.get(u, nil); err == nil {
			t.Errorf("%s: %s", u, resp.Status)
		}
	}
	// Nor by a name that stands for a value of the user's: the host is theirs then.
	name, err := n.store.Register(github, marker.Hostname, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	if resp, _, err := n.get("https://"+name+file, nil); err == nil {
		t.Errorf("%s: %s", name, resp.Status)
	}
	if got := n.asked(); len(got) != 0 {
		t.Errorf("asked %q", got)
	}
}

// GitHub's API tells whoever asks without a login that there is nothing (404) where
// something isn't public. What the sandbox may not ask there is refused in the same way:
// a program that can do without goes on then. The build of github/choosealicense.com asks
// for the site's settings (jekyll-github-metadata 2.16), takes 404 for "none" and ends at
// any other refusal. The message says what it was.
func TestGitHubAPIHasNone(t *testing.T) {
	var (
		theirs  = testkit.GitHub(916)
		ours    = testkit.GitHub(917)
		octokit = map[string]string{"Accept": "application/vnd.github.v3+json", "Content-Type": "application/json", "User-Agent": "Octokit Ruby Gem 6.1.1"}
	)
	with := func(more ...string) map[string]string {
		m := maps.Clone(octokit)
		for i := 0; i < len(more); i += 2 {
			m[more[i]] = more[i+1]
		}
		return m
	}
	n := newInternet(t, openGitHub, nil, githubIs(file("x")))
	mk, err := n.store.Register(ours, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, method, host, path string
		hdr                      map[string]string
		want                     int
	}{
		{"a site's settings", "GET", githubAPI, "/repos/o/r/pages", octokit, http.StatusNotFound},
		{"the head of a repository", "HEAD", githubAPI, "/repos/o/r", octokit, http.StatusNotFound},
		{"those who work on it", "GET", githubAPI, "/repos/o/r/contributors?per_page=100", octokit, http.StatusNotFound},
		// Whoever has a login would take it for the truth.
		{"with a login", "GET", githubAPI, "/repos/o/r/pages", with("Authorization", "token "+theirs), http.StatusForbidden},
		{"with a login in the query", "GET", githubAPI, "/repos/o/r/pages?access_token=" + theirs, octokit, http.StatusForbidden},
		{"with the user's, by its stand-in", "GET", githubAPI, "/repos/o/r/pages", with("Authorization", "token "+mk), http.StatusForbidden},
		{"what writes", "POST", githubAPI, "/repos/o/r/pages", octokit, http.StatusForbidden},
		// Only the API has an answer for programs.
		{"a page", "GET", github, "/o/r/settings", octokit, http.StatusForbidden},
		{"a file", "GET", rawFiles, "/o/r", octokit, http.StatusForbidden},
	} {
		req, err := http.NewRequest(c.method, "https://"+c.host+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range c.hdr {
			req.Header.Set(k, v)
		}
		resp, err := n.client.Transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		text, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s: %s %s", c.name, resp.Status, text)
		}
		var says struct{ Message, Status string }
		if c.want == http.StatusNotFound && c.method != "HEAD" && (json.Unmarshal(text, &says) != nil || resp.Header.Get("Content-Type") != "application/json; charset=utf-8" ||
			!strings.Contains(says.Message, gateway.OnlyDownloads) || !strings.Contains(says.Message, "allows the host") || says.Status != "404") {
			t.Errorf("%s: %s %s", c.name, resp.Header, text)
		}
		if got := n.asked(); len(got) != 0 {
			t.Errorf("%s: asked %q", c.name, got)
		}
	}
	if trail, _ := os.ReadFile(n.trail); !strings.Contains(string(trail), `"event":"destination_blocked","face":"gateway","host":"api.github.com","port":443,"reason":"not a download without a login"`) {
		t.Errorf("the user isn't told: %.1000s", trail)
	}
}

// Without the key in the policy GitHub is a host like any other, and so it is
// where the policy says something else about it.
func TestGitHubIsShut(t *testing.T) {
	for name, p := range map[string]gateway.PolicyConfig{
		"not opened":                   {},
		"it holds the user's data":     {PublicGitHub: true, DataHosts: []string{"*.github.com", "github.com"}},
		"nobody looks into its TLS":    {PublicGitHub: true, Passthrough: []string{"github.com", "*.github.com"}},
		"nobody looks into it, at all": {PublicGitHub: true, Uninspected: []string{"github.com", "*.github.com"}},
	} {
		n := newInternet(t, p, nil, githubIs(file("x")))
		for _, u := range []string{github + "/o/r/releases/download/v1/x", githubAPI + "/repos/o/r/zipball/v1"} {
			if resp, _, err := n.get("https://"+u, nil); err == nil {
				t.Errorf("%s: %s: %s", name, u, resp.Status)
			}
		}
		if got := n.asked(); len(got) != 0 {
			t.Errorf("%s: asked %q", name, got)
		}
	}
}

// The user's own rule for the host decides about everything but a download,
// as it did, and doesn't take the downloads away: "allow github.com" would
// else stop what worked before it.
func TestGitHubThatTheUserAllows(t *testing.T) {
	token := testkit.GitHub(913)
	n := newInternet(t, openGitHub, nil, githubIs(func(rw http.ResponseWriter, r *http.Request) { file("PK\x03\x04\x00")(rw, r) }))
	mk, err := n.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	n.client.Transport.(*http.Transport).DisableKeepAlives = false // the same connection before and after
	login := map[string]string{"Authorization": "Bearer " + mk}
	ask := func(method, u string, hdr map[string]string, body string, want int, asked ...string) {
		t.Helper()
		n.asked()
		resp, text, err := n.do(method, "https://"+u, hdr, body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Errorf("%s %s: %s: %.300s", method, u, resp.Status, text)
		}
		if got := n.asked(); !slices.Equal(got, asked) {
			t.Errorf("%s %s: asked %q, want %q", method, u, got, asked)
		}
	}
	ask("GET", githubAPI+"/user", login, "", http.StatusForbidden)
	// assets too: the console said to type that, when it was asked itself.
	for _, h := range []string{github + ":*", githubAPI, assets} {
		if err := n.limited.Policy.Allow(h); err != nil {
			t.Fatal(err)
		}
	}
	ask("GET", githubAPI+"/user", login, "", http.StatusForbidden) // the user is asked now
	if got := n.store.Pending(); len(got) != 1 || got[0].Host != githubAPI {
		t.Fatalf("the user is asked about %+v", got)
	}
	if err := n.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	n.up.mu.Lock()
	n.up.reqs = nil
	n.up.mu.Unlock()
	if _, _, err := n.do("GET", "https://"+githubAPI+"/user", login, ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := n.up.last(t); r.Header.Get("Authorization") != "Bearer "+token {
		t.Errorf("a login that the user approved: %q arrives", r.Header.Get("Authorization"))
	}
	ask("POST", githubAPI+"/repos/o/r/issues", nil, `{"title":"x"}`, http.StatusBadGateway, githubAPI) // a binary answer, as before
	ask("POST", github+"/o/r.git/git-receive-pack", nil, "junk", http.StatusForbidden)                 // the scan of a push, as before
	ask("GET", githubAPI+"/repos/o/r/zipball/v1", nil, "", http.StatusOK, githubAPI, codeload)
	ask("GET", github+"/o/r/releases/download/v1/x", nil, "", http.StatusOK, github, assets)
	// On another port and in clear nobody can tell that GitHub answers: a file
	// is refused as any host's is, and a redirect is the client's.
	ask("GET", github+":8443/o/r/releases/download/v1/x", nil, "", http.StatusBadGateway, github+":8443")
	clear := n.serve(false, githubIs(file("x")))
	for port, want := range map[string]int{":80": http.StatusFound, ":443": http.StatusBadGateway} {
		n.mu.Lock()
		n.other["172.217.16.155"+port] = "127.0.0.1:" + strconv.Itoa(clear.port)
		n.mu.Unlock()
		if resp, _, err := n.get("http://"+github+port+"/o/r/releases/download/v1/x", nil); err != nil || resp.StatusCode != want {
			t.Errorf("in clear, %s: %+v, %v", port, resp, err)
		}
		n.mu.Lock()
		delete(n.other, "172.217.16.155"+port)
		n.mu.Unlock()
	}
	// A value in a download's request is the user's to decide about.
	ask("GET", github+"/o/r/releases/download/v1/x", map[string]string{"User-Agent": "tool/" + mk}, "", http.StatusForbidden)
	if got := n.store.Pending(); len(got) != 1 || got[0].Host != github {
		t.Errorf("the user is asked about %+v", got)
	}
	// So is a host whose name is itself a value of theirs.
	name, err := n.store.Register(github, marker.Hostname, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	ask("GET", name+"/o/r/releases/download/v1/x", nil, "", http.StatusFound, github)
	trail, _ := os.ReadFile(n.trail)
	if strings.Contains(string(trail), "public_github") {
		t.Errorf("the trail names the downloads' rule for a host that the user allows: %s", trail)
	}
}

// What comes back is searched as a registry's answer is: a known value in a
// text is masked, a file that holds one is cut off.
func TestGitHubAnswers(t *testing.T) {
	ours, theirs := testkit.GitHub(914), testkit.GitHub(915)
	n := newInternet(t, openGitHub, nil, githubIs(func(rw http.ResponseWriter, r *http.Request) {
		noise := strings.Repeat("\x00", 64<<10)
		switch {
		case strings.HasSuffix(r.URL.Path, "/gone"):
			http.Error(rw, "404: Not Found", http.StatusNotFound)
		case r.Host == rawFiles:
			io.WriteString(rw, "a="+ours+"\nb="+theirs+"\n")
		case r.URL.Query().Get("filename") == "typed":
			rw.Header().Set("Content-Type", uploadPack+"result")
			io.WriteString(rw, "PACK"+noise+ours+noise)
		default:
			file("PK\x03\x04\x00"+noise+ours+noise)(rw, r)
		}
	}))
	mk, err := n.store.Register(ours, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	if _, body, err := n.get("https://"+rawFiles+"/o/r/main/x", nil); err != nil || body != "a="+mk+"\nb="+theirs+"\n" {
		t.Errorf("a text: %q, %v", body, err)
	}
	if _, body, err := n.get("https://"+github+"/o/r/releases/download/v1/x", nil); err == nil || strings.Contains(body, ours) {
		t.Errorf("a file with a known value: %d bytes, %v", len(body), err)
	}
	// Who puts a file into a release says of what type it is: git's changes
	// nothing for one that git didn't ask for.
	if _, body, err := n.get("https://"+github+"/o/r/releases/download/v1/typed", nil); err == nil || strings.Contains(body, ours) {
		t.Errorf("a file with a known value and git's type: %d bytes, %v", len(body), err)
	}
	if resp, body, err := n.get("https://"+rawFiles+"/o/r/main/gone", nil); err != nil || resp.StatusCode != http.StatusNotFound || body != "404: Not Found\n" {
		t.Errorf("a file that isn't there: %q, %v", body, err)
	}
}

// GitHub's redirects are followed to the hosts of its own that are named, and
// there as a registry's are (TestWhereSentOn). Any other goes to the client.
func TestWhereGitHubLeads(t *testing.T) {
	const evil = "https://evil.example.com/x"
	for _, c := range []struct {
		name  string
		to    map[string]string
		addrs map[string]string
		want  int
		asked []string
	}{
		{"to somebody else", map[string]string{github + "/o/r/releases/download/v1/x": evil}, nil, http.StatusFound, []string{github}},
		{"to one of GitHub's that isn't named", map[string]string{github + "/o/r/releases/download/v1/x": "https://o.github.io/x"}, nil, http.StatusFound, []string{github}},
		{"to a name that only looks like it", map[string]string{github + "/o/r/releases/download/v1/x": "https://codeload.github.com.evil.example.com/x"}, nil, http.StatusFound, []string{github}},
		{"in clear", map[string]string{github + "/o/r/releases/download/v1/x": "http://" + assets + "/x"}, nil, http.StatusFound, []string{github}},
		{"to somebody else at the second step", map[string]string{github + "/o/r/releases/download/v1/x": "https://" + assets + "/x", assets + "/x": evil}, nil, http.StatusBadGateway, []string{github, assets}},
		{"to a private address", map[string]string{github + "/o/r/releases/download/v1/x": "https://" + assets + "/x"}, map[string]string{assets: "10.0.0.7"}, http.StatusBadGateway, []string{github}},
	} {
		n := newInternet(t, openGitHub, c.addrs, sendingTo(c.to, file("x")))
		resp, body, err := n.get("https://"+github+"/o/r/releases/download/v1/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := n.asked(); resp.StatusCode != c.want || !slices.Equal(got, c.asked) {
			t.Errorf("%s: %s, asked %q: %s", c.name, resp.Status, got, body)
		}
	}
}

// The user sees that it was used, once in a run for each host, and what was
// refused in one line that says what is open.
func TestGitHubIsSaid(t *testing.T) {
	n := newInternet(t, openGitHub, nil, githubIs(file("x")))
	for range 3 {
		for _, u := range []string{github + "/o/r/releases/download/v1/x", githubAPI + "/repos/o/r/zipball/v1", githubAPI + "/user"} {
			if _, _, err := n.get("https://"+u, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	trail, _ := os.ReadFile(n.trail)
	for _, h := range []string{github, githubAPI} {
		if got := strings.Count(string(trail), `"event":"destination_allowed","face":"egress","host":"`+h+`","port":443,"entry":"public_github","reason":"a download without a login"`); got != 1 {
			t.Errorf("%s: %d times in the trail: %s", h, got, trail)
		}
	}
	logs := n.logs.String()
	if got := strings.Count(logs, "a download from GitHub without a login"); got != 2 || strings.Contains(logs, github) {
		t.Errorf("%d times in the log, or a host's name in it: %s", got, logs)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.told) != 1 {
		t.Fatalf("the console is told %+v", n.told)
	}
	e := n.told[0]
	if e.Dest != githubAPI+":443" || e.Detail != "to allow everything there, type: allow api.github.com" || strings.Contains(e.Kind+e.Detail, "\n") ||
		!strings.HasSuffix(e.Kind, gateway.OnlyDownloads) {
		t.Errorf("the console is told %+v", e)
	}
}
