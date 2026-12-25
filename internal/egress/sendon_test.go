package egress

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/netutil"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The two registries whose redirects are followed, and where they keep their
// files.
const (
	goMirror = "proxy.golang.org"
	bucket   = "storage.googleapis.com"
	gradle   = "services.gradle.org"
	github   = "github.com"
	assets   = "release-assets.githubusercontent.com"
)

// registries is a policy with both, as the default one has them.
var registries = gateway.PolicyConfig{Allow: []string{goMirror + ":*", gradle}, Registries: []string{gradle}}

// internet is a world where each name has an address of the public internet,
// or the one that the test gives it ("": no such name). Whatever is dialed
// there is one server, up, which sees by the Host header who is asked.
type internet struct {
	*world
	up    *upstream
	trail string            // the audit trail
	other map[string]string // an address:port that is another server than up

	mu     sync.Mutex
	dialed []string
	told   []alarm.Event // on the console
}

func newInternet(t *testing.T, policy gateway.PolicyConfig, addrs map[string]string, answer http.HandlerFunc) *internet {
	t.Helper()
	n := &internet{trail: filepath.Join(t.TempDir(), "audit.ndjson"), other: map[string]string{}}
	aud, err := audit.Open(n.trail, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { aud.Close() })
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	var gw *gateway.Gateway
	n.world = newWorld(t, policy, func(c *Config) {
		c.Strict, c.Alarms, c.Audit = true, alarm.New(alarm.Config{FreezeAfter: 100, Log: quiet}), aud
		c.Dial = func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialDestination(ctx, d) }
		c.DialVerified = func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialVerified(ctx, d) }
		c.DialPublic = func(ctx context.Context, d gateway.Destination) (net.Conn, error) { return gw.DialPublic(ctx, d) }
		c.Unreached = func(d gateway.Destination, err error) string { return gw.Unreached(d, err) }
		c.Public = func(ctx context.Context, d gateway.Destination) bool { return gw.Public(ctx, d) }
		c.HeldBack = func(d gateway.Destination) { gw.HeldBack(d) }
		c.NotADownload = func(d gateway.Destination) { gw.NotADownload(d) }
	})
	n.up = n.serve(true, answer)
	gw = gateway.New(gateway.Config{Strict: true, Log: quiet, Audit: aud, Policy: n.limited.Policy,
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			a, ok := addrs[host]
			if !ok {
				a = "172.217.16.155"
			}
			if a == "" {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.dialed = append(n.dialed, addr)
			to, ok := n.other[addr]
			if !ok {
				to = "127.0.0.1:" + strconv.Itoa(n.up.port)
			}
			return (&net.Dialer{}).DialContext(ctx, network, to)
		},
		Alarm: func(e alarm.Event) {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.told = append(n.told, e)
		}})
	return n
}

// asked returns the hosts that got a request, in order, and forgets them.
func (n *internet) asked() []string {
	n.up.mu.Lock()
	defer n.up.mu.Unlock()
	var out []string
	for _, r := range n.up.reqs {
		out = append(out, r.Host)
	}
	n.up.reqs, n.up.body = nil, nil
	return out
}

// raw is get for an answer whose redirect Go's client can't read.
func (n *internet) raw(url string) (*http.Response, string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := n.client.Transport.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// sendingTo answers a host and path of to with a redirect, and anything else
// as the test says.
func sendingTo(to map[string]string, other http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Set-Cookie", "seen=1")
		if u, ok := to[r.Host+r.URL.Path]; ok {
			http.Redirect(rw, r, u, http.StatusFound)
			return
		}
		other(rw, r)
	}
}

// decide is the user's answer to whether the value of marker mk may go to
// host at pos.
func (n *internet) decide(mk, host string, pos Position, yes bool) {
	n.t.Helper()
	n.store.Queue(store.Approval{ID: marker.FindAll(mk)[0].ID, Host: host, Position: pos.String()})
	if err := n.store.Decide(0, yes); err != nil {
		n.t.Fatal(err)
	}
}

func file(content string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/zip")
		http.ServeContent(rw, r, "", time.Time{}, strings.NewReader(content))
	}
}

// Sent on is what the default policy's own registries do: "go mod download"
// stopped at a large module in charmbracelet/crush, getsops/sops,
// go-task/task and a dozen more, and every "./gradlew" at Gradle itself.
func TestRegistrySendsOn(t *testing.T) {
	const (
		module  = "/modernc.org/sqlite/@v/v1.40.0.zip"
		escaped = "/github.com/%21burnt%21sushi/toml/@v/v1.3.2+incompatible.zip"
		dist    = "/distributions/gradle-9.3.1-bin.zip"
		release = "/gradle/gradle-distributions/releases/download/v9.3.1/gradle-9.3.1-bin.zip"
	)
	zip := string(zipOf(map[string]string{"go.mod": "module modernc.org/sqlite\n"}))
	n := newInternet(t, registries, nil, sendingTo(map[string]string{
		goMirror + module: "https://" + bucket + "/proxy-golang-org-prod/1a2b3c?Expires=1&Signature=x%2By",
		goMirror + "/github.com/!burnt!sushi/toml/@v/v1.3.2+incompatible.zip": "https://" + bucket + "/proxy-golang-org-prod/4d5e6f?Signature=z",
		gradle + dist:    "https://" + github + release,
		github + release: "https://" + assets + "/github-production-release-asset/1?sig=x%2By",
	}, file(zip)))
	for _, c := range []struct {
		url   string
		asked []string
		last  string // what the last host was asked for
	}{
		{goMirror + module, []string{goMirror, bucket}, "/proxy-golang-org-prod/1a2b3c?Expires=1&Signature=x%2By"},
		{goMirror + escaped, []string{goMirror, bucket}, "/proxy-golang-org-prod/4d5e6f?Signature=z"},
		{goMirror + "/modernc.org/sqlite/@v/v1.40.0.mod", []string{goMirror}, "/modernc.org/sqlite/@v/v1.40.0.mod"},
		{gradle + dist, []string{gradle, github, assets}, "/github-production-release-asset/1?sig=x%2By"},
	} {
		// As the Gradle wrapper asks; go says less.
		resp, body, err := n.get("https://"+c.url, map[string]string{"User-Agent": "gradle-wrapper/9.3.1 (Linux;6.1;amd64)",
			"Accept": "text/html, image/gif, image/jpeg, */*; q=0.2", "Accept-Encoding": "gzip", "Cache-Control": "no-cache", "Pragma": "no-cache"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || body != zip {
			t.Errorf("%s: %s, %d bytes of %d", c.url, resp.Status, len(body), len(zip))
		}
		// The client would send the last host's cookie to the registry.
		if got := resp.Header.Values("Set-Cookie"); len(c.asked) > 1 && len(got) != 0 {
			t.Errorf("%s: cookies %q", c.url, got)
		}
		last, _ := n.up.last(t)
		if got := last.URL.RequestURI(); got != c.last {
			t.Errorf("%s: the last host was asked for %s", c.url, got)
		}
		if got := n.asked(); !slices.Equal(got, c.asked) {
			t.Errorf("%s: asked %q, want %q", c.url, got, c.asked)
		}
	}
	// Anybody can have a bucket or a repository there: for the sandbox the
	// hosts stay closed.
	for _, u := range []string{bucket + "/somebody/x", bucket + "/proxy-golang-org-prod/1a2b3c?Expires=1&Signature=x%2By", github + release, assets + "/x"} {
		if resp, _, err := n.get("https://"+u, nil); err == nil {
			t.Errorf("%s: %s", u, resp.Status)
		}
	}
	if got := n.asked(); len(got) != 0 {
		t.Errorf("asked %q", got)
	}
}

// The host at the end of a redirect learns what file is asked for, and
// nothing else of the sandbox's request.
func TestSentOnWithoutTheRest(t *testing.T) {
	n := newInternet(t, registries, nil, sendingTo(map[string]string{goMirror + "/x/@v/v1.0.0.zip": "https://" + bucket + "/o/1?Signature=s"}, file("0123456789")))
	for _, method := range []string{"GET", "HEAD"} {
		resp, body, err := n.do(method, "https://"+goMirror+"/x/@v/v1.0.0.zip", map[string]string{"User-Agent": "sandbox/1.0", "Accept": "application/zip",
			"Accept-Language": "tr", "Cache-Control": "no-cache", "Range": "bytes=2-4"}, "")
		if err != nil || resp.StatusCode != http.StatusPartialContent || body != map[string]string{"GET": "234"}[method] || resp.ContentLength != 3 {
			t.Fatalf("%s: %v %v %q", method, resp, err, body)
		}
		last, sent := n.up.last(t)
		if last.Host != bucket || last.Method != method || sent != "" {
			t.Errorf("%s: %s %s with %q", method, last.Method, last.Host, sent)
		}
		for k, vs := range last.Header {
			switch v := strings.Join(vs, ", "); {
			case k == "Accept" && v == "application/zip", k == "Range" && v == "bytes=2-4", k == "User-Agent" && strings.HasPrefix(v, "Go-http-client/"):
			default:
				t.Errorf("%s: %s: %s", method, k, v)
			}
		}
	}
}

// What is sent on arrives as if the registry had answered itself: byte for
// byte or cut at a known value, whole or in part, found or not, complete or
// broken off.
func TestSentOnIsAsDirect(t *testing.T) {
	const files = "files.example.com"
	token := testkit.GitHub(901)
	answers := map[string]http.HandlerFunc{
		"file.zip":  file(string(zipOf(map[string]string{"go.mod": "module x\n"}))),
		"known.zip": file(stored(t, "config_test.go", `token = "`+token+`"`)),
		"known.txt": func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			io.WriteString(rw, "token "+token+" in a text")
		},
		"none": func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, "not found: module x: no matching versions", http.StatusNotFound)
		},
		"gone": func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusGone) },
		"down": func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, "try again", http.StatusServiceUnavailable)
		},
		"same": func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusNotModified) },
		"broken.zip": func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/zip")
			rw.Header().Set("Content-Length", "100000")
			rw.Write(make([]byte, 5000))
			rw.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		},
	}
	for _, registry := range []string{goMirror, gradle} {
		to := map[string]string{}
		for name := range answers {
			to[registry+"/sent/"+name] = "https://" + files + "/" + name + "?Signature=1"
		}
		n := newInternet(t, registries, nil, sendingTo(to, func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Del("Set-Cookie")
			answers[path.Base(r.URL.Path)](rw, r)
		}))
		if _, err := n.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
			t.Fatal(err)
		}
		for name := range answers {
			for _, method := range []string{"GET", "HEAD"} {
				for _, part := range []string{"", "bytes=10-19", "bytes=900000-"} {
					hdr := map[string]string{"Range": part}
					if part == "" {
						hdr = nil
					}
					n.asked()
					direct, want, directErr := n.do(method, "https://"+registry+"/direct/"+name, hdr, "")
					sent, got, sentErr := n.do(method, "https://"+registry+"/sent/"+name, hdr, "")
					if hosts := n.asked(); !slices.Equal(hosts, []string{registry, registry, files}) {
						t.Errorf("%s %s of %s, %q: asked %q", method, name, registry, part, hosts)
					}
					if (direct == nil) != (sent == nil) {
						t.Errorf("%s %s of %s, %q: %v, direct %v", method, name, registry, part, sentErr, directErr)
					}
					if direct == nil || sent == nil {
						continue // cut before a byte of it went out
					}
					if sentErr != nil && directErr != nil && strings.HasPrefix(want, got[:min(len(got), len(want))]) {
						got = want // cut on the way, sooner or later
					}
					for _, r := range []*http.Response{direct, sent} {
						r.Header.Del("Date")
					}
					if sent.StatusCode != direct.StatusCode || got != want || (sentErr == nil) != (directErr == nil) || sent.ContentLength != direct.ContentLength || !sameHeader(sent.Header, direct.Header) {
						t.Errorf("%s %s of %s, %q:\n sent on %s %v %q (%v)\n direct  %s %v %q (%v)", method, name, registry, part,
							sent.Status, sent.Header, got, sentErr, direct.Status, direct.Header, want, directErr)
					}
					if method == "HEAD" || part != "" {
						continue
					}
					// As a direct answer (TestPublishedFiles): go checks what
					// Google's mirror serves by its hash.
					if through := registry == goMirror && strings.HasPrefix(name, "known"); strings.Contains(got, token) != through {
						t.Errorf("%s of %s: the value is there: %v", name, registry, !through)
					}
				}
			}
		}
	}
}

func sameHeader(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

// A client that goes away ends the proxy's own request for the file, before
// it is there and in the middle of it.
func TestSentOnToAClientThatLeaves(t *testing.T) {
	for _, begun := range []bool{false, true} {
		asked, left := make(chan struct{}), make(chan struct{})
		n := newInternet(t, registries, nil, sendingTo(map[string]string{goMirror + "/x/@v/v1.0.0.zip": "https://" + bucket + "/o/1"}, func(rw http.ResponseWriter, r *http.Request) {
			if begun {
				rw.Header().Set("Content-Type", "application/zip")
				rw.Write([]byte("PK\x03\x04" + strings.Repeat("x", 100_000)))
				rw.(http.Flusher).Flush()
			}
			close(asked)
			<-r.Context().Done()
			close(left)
		}))
		ctx, leave := context.WithCancel(t.Context())
		go func() { <-asked; leave() }()
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+goMirror+"/x/@v/v1.0.0.zip", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := n.client.Do(req); err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		select {
		case <-left:
		case <-time.After(10 * time.Second):
			t.Errorf("begun %v: the file is still being fetched", begun)
		}
	}
}

// Only a plain request for a file is sent on: nothing in it is the user's,
// and nothing in it can make a careless server answer with a redirect to
// where the request says. Any other gets the registry's redirect, as before.
func TestNotSentOnForThisRequest(t *testing.T) {
	const evil = "https://evil.example.com/x"
	token := testkit.GitHub(902)
	n := newInternet(t, registries, nil, func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, evil, http.StatusFound) })
	mk, err := n.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	for _, pos := range []Position{PosAuth, PosHeader, PosURL} { // else it doesn't get to the registry
		n.decide(mk, goMirror, pos, true)
	}
	const plain = "/x/@v/v1.0.0.zip"
	for _, c := range []struct {
		name, method, path string
		hdr                map[string]string
		body               string
		sentOn             bool
	}{
		{name: "a plain one", sentOn: true},
		{name: "the list of versions", path: "/x/@v/list", sentOn: true},
		{name: "a HEAD", method: "HEAD", sentOn: true},
		{name: "what a script in Node sends", hdr: map[string]string{"Accept": "*/*", "Accept-Language": "*", "User-Agent": "node"}, sentOn: true},

		{name: "a login", hdr: map[string]string{"Authorization": "Basic dXNlcjpwdw=="}},
		{name: "a value's marker", hdr: map[string]string{"Authorization": "Bearer " + mk}},
		{name: "a cookie", hdr: map[string]string{"Cookie": "session=1"}},
		{name: "a key in a header", hdr: map[string]string{"X-Api-Key": "1"}},
		{name: "a marker in the path", path: "/x/" + mk + "/@v/v1.0.0.zip"},
		{name: "a marker in the program's name", hdr: map[string]string{"User-Agent": "tool/" + mk}},
		{name: "a value in the path", path: "/x/" + token + "/@v/v1.0.0.zip"},
		{name: "another host's name", hdr: map[string]string{"X-Forwarded-Host": "evil.example.com"}},
		{name: "the page before", hdr: map[string]string{"Referer": evil}},
		{name: "a query", path: plain + "?next=" + evil},
		{name: "an empty query", path: plain + "?"},
		{name: "a body", body: "x"},
		{name: "a POST", method: "POST"},
		{name: "a POST with a body", method: "POST", body: "x"},
		{name: "a DELETE", method: "DELETE"},
		{name: "a part, if unchanged", hdr: map[string]string{"Range": "bytes=2-4", "If-Range": `"1"`}},
		{name: "a host in the path", path: "//evil.example.com/x"},
		{name: "a host in the path, escaped", path: "/%2fevil.example.com/x"},
		{name: "a host in the path, with a backslash", path: "/%5cevil.example.com/x"},
		{name: "a URL in the path", path: "/https://evil.example.com/x"},
		{name: "a colon", path: "/https:evil.example.com/x"},
		{name: "a way up", path: "/x/../../evil/x"},
		{name: "a way up, escaped", path: "/x/%2e%2e/evil/x"},
		{name: "a way up, escaped twice", path: "/x/%252e%252e/evil/x"},
		{name: "a line's end", path: "/x/%0d%0aLocation:evil/x"},
		{name: "a folder", path: "/x/"},
	} {
		t.Run(c.name, func(t *testing.T) {
			n.asked()
			if c.method == "" {
				c.method = "GET"
			}
			if c.path == "" {
				c.path = plain
			}
			req, err := http.NewRequest(c.method, "https://"+goMirror+c.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if c.body != "" {
				req.Body = io.NopCloser(strings.NewReader(c.body)) // in chunks: no header tells its length
			}
			for k, v := range c.hdr {
				req.Header.Set(k, v)
			}
			resp, err := n.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			asked := n.asked()
			if c.sentOn { // and the next host's redirect to itself doesn't end
				if resp.StatusCode != http.StatusBadGateway || len(asked) < 2 {
					t.Errorf("%s, asked %q", resp.Status, asked)
				}
				return
			}
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != evil || !slices.Equal(asked, []string{goMirror}) {
				t.Errorf("%s to %q, asked %q: %s", resp.Status, resp.Header.Get("Location"), asked, body)
			}
		})
	}
}

// Nobody else's redirect is followed, and none that came in clear, where
// anybody on the way can put one: a host that the user allows can be made to
// send on by who knows whom.
func TestNotSentOnByThisHost(t *testing.T) {
	const files = "https://files.example.com/x"
	policy := registries
	policy.Allow = append(slices.Clone(policy.Allow), "artifacts.corp.example", "crates.io", "registry.npmjs.org", github)
	policy.Registries = append(slices.Clone(policy.Registries), "artifacts.corp.example")
	n := newInternet(t, policy, nil, func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, files, http.StatusFound) })
	for _, host := range []string{"artifacts.corp.example", "crates.io", "registry.npmjs.org", github, goMirror + ":8443"} {
		resp, _, err := n.get("https://"+host+"/x", nil)
		if err != nil || resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != files {
			t.Errorf("%s: %v %v", host, resp, err)
		}
		if got := n.asked(); !slices.Equal(got, []string{host}) {
			t.Errorf("%s: asked %q", host, got)
		}
	}
	// One of the two is no registry where the policy doesn't say so, and
	// isn't asked at all where the policy doesn't have it.
	n = newInternet(t, gateway.PolicyConfig{Allow: []string{gradle}}, nil, func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, files, http.StatusFound) })
	if resp, _, err := n.get("https://"+gradle+"/x", nil); err != nil || resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != files {
		t.Errorf("a host that is only allowed: %v %v", resp, err)
	}
	if got := n.asked(); !slices.Equal(got, []string{gradle}) {
		t.Errorf("asked %q", got)
	}
	if resp, _, err := n.get("https://"+goMirror+"/x", nil); err == nil {
		t.Errorf("a registry that the policy doesn't have: %s", resp.Status)
	}
	if got := n.asked(); len(got) != 0 {
		t.Errorf("asked %q", got)
	}
}

// In clear, anybody on the way to the registry could answer in its place.
func TestNotSentOnInClear(t *testing.T) {
	const files = "https://files.example.com/x"
	redirect := func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, files, http.StatusFound) }
	n := newInternet(t, registries, nil, redirect)
	clear := n.serve(false, redirect)
	for _, port := range []string{"80", "443"} {
		n.other["172.217.16.155:"+port] = "127.0.0.1:" + strconv.Itoa(clear.port)
		resp, _, err := n.get("http://"+goMirror+":"+port+"/x", nil)
		if err != nil || resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != files {
			t.Errorf("port %s: %v %v", port, resp, err)
		}
	}
	if got := n.asked(); len(got) != 0 {
		t.Errorf("asked %q", got)
	}
}

// Where a redirect of a registry's leads: to a host of the public internet,
// over HTTPS. One to anywhere else goes to the client, whose own way there is
// the policy's to open; once the proxy is on its way, it ends the request.
func TestWhereSentOn(t *testing.T) {
	const zip, next, denied = "/x/@v/v1.0.0.zip", "next.example.com", "denied.example.com"
	policy := registries
	policy.Allow = append(slices.Clone(policy.Allow), "static.crates.io", "mirror.example.com", "scanned.example.com", "data.example.com")
	policy.Uninspected, policy.DataHosts = []string{"mirror.example.com"}, []string{"data.example.com"}
	addrs := map[string]string{"private.example.com": "10.0.0.5", "metadata.google.internal": "169.254.169.254", "rebound.example.com": "127.0.0.1",
		"gone.example.com": "", "imposter.example.com": "5.9.1.1"}
	var mu sync.Mutex
	to := map[string]string{} // where goMirror and next send on to
	n := newInternet(t, policy, addrs, func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u, ok := to[r.Host]
		mu.Unlock()
		if !ok || r.URL.Path != zip {
			file("the file")(rw, r)
			return
		}
		rw.Header()["Location"] = []string{u}
		rw.WriteHeader(http.StatusTemporaryRedirect)
	})
	mk, err := n.store.Register(testkit.GitHub(903), marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	n.decide(mk, denied, PosAuth, false)
	// A server that shows the certificate of another name.
	imposter := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a host without its certificate got a request") }))
	leaf, err := n.upCA.Leaf("wiki.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	imposter.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	imposter.Config.ErrorLog = log.New(io.Discard, "", 0)
	imposter.StartTLS()
	t.Cleanup(imposter.Close)
	n.other["5.9.1.1:443"] = imposter.Listener.Addr().String()

	for _, c := range []struct {
		name, to string
		followed string // the host that has the file in the end
		then     string // the same, for a redirect of the next host's alone
		lost     bool   // the proxy goes there, and doesn't arrive
	}{
		{name: "a host that the policy doesn't have", to: "https://files.example.com/x", followed: "files.example.com"},
		{name: "with its port", to: "https://files.example.com:443/x", followed: "files.example.com"},
		{name: "in capitals", to: "HTTPS://FILES.example.com/x", followed: "files.example.com"},
		// Its file couldn't go to the sandbox from there, as nothing redacts
		// it: who allows the bucket must not lose by it.
		{name: "a host that is allowed and no more", to: "https://scanned.example.com/x", followed: "scanned.example.com"},

		// The client gets there itself, and the proxy once it is on its way.
		{name: "a registry of the policy's", to: "https://static.crates.io/x", then: "static.crates.io"},
		{name: "a host that goes uninspected", to: "https://mirror.example.com/x", then: "mirror.example.com"},
		{name: "the host itself", to: "/x/@v/v1.0.1.zip", then: next},

		{name: "a host with the user's data", to: "https://data.example.com/x"},
		{name: "Anthropic", to: "https://api.anthropic.com/v1/files"},
		{name: "Anthropic's name alone", to: "https://anthropic.com/x"},
		{name: "a host that the user denied", to: "https://" + denied + "/x"},
		{name: "in clear", to: "http://files.example.com/x"},
		{name: "another port", to: "https://files.example.com:8443/x"},
		{name: "a login", to: "https://user:pw@files.example.com/x"},
		{name: "an address", to: "https://172.217.16.155/x"},
		{name: "a private address", to: "https://10.0.0.5/x"},
		{name: "an address of IPv6", to: "https://[2a00:1450:4001:80f::201b]/x"},
		{name: "an address, written short", to: "https://127.1/x"},
		{name: "an address as a number", to: "https://2130706433/x"},
		{name: "an address in hex", to: "https://0x7f.0x1/x"},
		{name: "a name without a dot", to: "https://localhost/x"},
		{name: "a name with a dot at its end", to: "https://files.example.com./x"},
		{name: "a name that isn't ASCII", to: "https://f\u0131les.example.com/x"},
		{name: "another scheme", to: "file:///etc/passwd"},
		{name: "no host", to: "https:///x"},
		{name: "nothing", to: ""},
		{name: "what is no URL", to: "https://files.example.com/%zz"},

		{name: "a name with a private address", to: "https://private.example.com/x", lost: true},
		{name: "a cloud's metadata", to: "https://metadata.google.internal/x", lost: true},
		{name: "a name of this computer's", to: "https://rebound.example.com/x", lost: true},
		{name: "a name that isn't there", to: "https://gone.example.com/x", lost: true},
		{name: "a host without its certificate", to: "https://imposter.example.com/x", lost: true},
	} {
		for hop, asked := range map[string][]string{goMirror: {goMirror}, next: {goMirror, next}} { // whose redirect it is
			t.Run(c.name+", from "+hop, func(t *testing.T) {
				n.asked()
				mu.Lock()
				to[goMirror], to[next] = "https://"+next+zip, c.to
				to[hop] = c.to
				mu.Unlock()
				resp, body, err := n.raw("https://" + goMirror + zip)
				if err != nil {
					t.Fatal(err)
				}
				status, location := http.StatusBadGateway, ""
				followed := c.followed
				if hop == next && followed == "" {
					followed = c.then
				}
				switch {
				case followed != "":
					status, asked = http.StatusOK, append(asked, followed)
				case hop == goMirror && !c.lost:
					status, location = http.StatusTemporaryRedirect, c.to
				}
				got := n.asked()
				if resp.StatusCode != status || resp.Header.Get("Location") != location || !slices.Equal(got, asked) || (body == "the file") != (status == http.StatusOK) {
					t.Errorf("%s to %q, asked %q, want %d to %q, asked %q: %s", resp.Status, resp.Header.Get("Location"), got, status, location, asked, body)
				}
			})
		}
	}
	for _, addr := range n.dialed {
		if a := netip.MustParseAddrPort(addr); a.Addr() != netip.MustParseAddr("172.217.16.155") && a.Addr() != netip.MustParseAddr("5.9.1.1") || a.Port() != 443 {
			t.Errorf("dialed %s", addr)
		}
	}
}

// A few redirects are followed, as services.gradle.org's takes two, and none
// that never ends.
func TestSentOnWithoutEnd(t *testing.T) {
	n := newInternet(t, registries, nil, func(rw http.ResponseWriter, r *http.Request) {
		left, err := strconv.Atoi(path.Base(r.URL.Path))
		if err != nil || left == 0 {
			file("the file")(rw, r)
			return
		}
		http.Redirect(rw, r, "https://files.example.com/"+strconv.Itoa(left-1), http.StatusFound)
	})
	for _, c := range []struct {
		redirects, status, asked int
	}{
		{1, http.StatusOK, 2},
		{maxHops, http.StatusOK, maxHops + 1},
		{maxHops + 1, http.StatusBadGateway, maxHops + 1},
		{1000, http.StatusBadGateway, maxHops + 1},
	} {
		resp, body, err := n.get("https://"+goMirror+"/x/"+strconv.Itoa(c.redirects), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := n.asked(); resp.StatusCode != c.status || len(got) != c.asked {
			t.Errorf("%d redirects: %s, %d requests, want %d, %d: %s", c.redirects, resp.Status, len(got), c.status, c.asked, body)
		}
	}
}

// Where a registry's files came from is said once in a run, in the log and,
// with the names, in the audit trail; the URL, which is signed and good for a
// download by anybody, in neither. A host that wasn't reached is named on the
// console.
func TestSentOnIsSaid(t *testing.T) {
	n := newInternet(t, registries, map[string]string{"private.example.com": "10.0.0.5"}, sendingTo(map[string]string{
		goMirror + "/a/@v/v1.0.0.zip":                  "https://" + bucket + "/objects/a?Signature=signed",
		goMirror + "/b/@v/v1.0.0.zip":                  "https://" + bucket + "/objects/b?Signature=signed",
		goMirror + "/c/@v/v1.0.0.zip":                  "https://private.example.com/objects/c?Signature=signed",
		gradle + "/distributions/gradle-9.3.1-bin.zip": "https://" + github + "/objects/d",
		github + "/objects/d":                          "https://" + assets + "/objects/e?jwt=signed",
	}, file("the file")))
	for range 2 {
		for _, u := range []string{goMirror + "/a/@v/v1.0.0.zip", goMirror + "/b/@v/v1.0.0.zip", goMirror + "/c/@v/v1.0.0.zip", gradle + "/distributions/gradle-9.3.1-bin.zip"} {
			resp, body, err := n.get("https://"+u, nil)
			if err != nil {
				t.Fatal(err)
			}
			if lost := strings.Contains(u, "/c/"); lost != strings.Contains(body, "isn't a public one") || lost != (resp.StatusCode == http.StatusBadGateway) {
				t.Errorf("%s: %s %q", u, resp.Status, body)
			}
		}
	}
	b, err := os.ReadFile(n.trail)
	if err != nil {
		t.Fatal(err)
	}
	trail, logs := string(b), n.logs.String()
	for _, to := range [][2]string{{goMirror, bucket}, {gradle, github}, {gradle, assets}} {
		line := `"event":"destination_allowed","face":"egress","host":"` + to[1] + `","port":443,"entry":"` + to[0] + `","reason":"a registry keeps the file there"`
		if got := strings.Count(trail, line); got != 1 {
			t.Errorf("%s is in the trail %d times:\n%s", to[1], got, trail)
		}
		if got := strings.Count(logs, `msg="a registry's redirect is followed" registry_sha256=`+netutil.Hashed(to[0])+" host_sha256="+netutil.Hashed(to[1])); got != 1 {
			t.Errorf("%s is in the log %d times", to[1], got)
		}
	}
	for _, text := range []string{trail, logs} {
		if strings.Contains(text, "objects") || strings.Contains(text, "signed") {
			t.Errorf("a URL is in it:\n%s", text)
		}
	}
	if len(n.told) != 1 || n.told[0].Dest != "private.example.com:443" || !strings.Contains(n.told[0].Kind, "isn't a public one") {
		t.Errorf("the console was told %+v", n.told)
	}
}
