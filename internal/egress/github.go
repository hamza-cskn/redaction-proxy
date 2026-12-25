package egress

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/audit"
	"redactproxy/internal/gateway"
	"redactproxy/internal/netutil"
	"redactproxy/internal/standin"
)

// GitHub gives to everybody what is public there: the archive of a package
// that Composer installs, a prebuilt file, a script, a repository to clone. The
// policy can open that (public_github) without opening GitHub.
//
// What must stay out is a login. With one of an attacker's own in a malicious
// package, GitHub would take whatever the sandbox can read, as a push, a gist
// or an issue. The user's own is never used here either. So this is a list of
// what a request may have, and GitHub reads a login from none of it. Any
// other request to these hosts is what it would be without this: refused, or
// the user's allow entry decides.

// The parts of a path: a repository, and after a part that is fixed a name
// that somebody gave to a tag, a branch or a file (cleanPath).
const (
	githubRepo = `/[A-Za-z0-9_-]+/[A-Za-z0-9._-]+`
	githubName = `[^?]+`
)

// githubDownloads are what a GET or a HEAD may ask for, by host: path and
// query as they are sent. gitReads is besides.
var githubDownloads = map[string]*regexp.Regexp{
	// A release's files, archives of the source and single files, with what an
	// installer finds the latest release by.
	"github.com": regexp.MustCompile(`^` + githubRepo + `/(?:` +
		`releases/(?:latest|tag/` + githubName + `|download/[^?/]+/` + githubName + `|latest/download/` + githubName + `)|` +
		`(?:archive|raw|zipball|tarball)/` + githubName + `)$`),
	// Composer's archives, and releases with their files. GitHub sends a
	// request for a repository that was renamed on to its number.
	"api.github.com": regexp.MustCompile(`^/(?:repos` + githubRepo + `|repositories/[0-9]+)/(?:` +
		`(?:zip|tar)ball(?:/` + githubName + `)?|` +
		`releases(?:/latest|/tags/` + githubName + `|/assets/[0-9]+|\?(?:(?:per_page|page)=[0-9]{1,3}(?:&|$)){1,2})?)$`),
	"codeload.github.com":       regexp.MustCompile(`^` + githubRepo + `/(?:legacy\.)?(?:zip|tar\.gz)/` + githubName + `$`),
	"raw.githubusercontent.com": regexp.MustCompile(`^` + githubRepo + `/[^?/]+/` + githubName + `$`),
}

// gitReads are the two requests of a clone or a fetch, both to github.com: a GET
// for what the repository has, and a POST, the only one that is a download's,
// in which git says what it has and wants of that.
var gitReads = map[string]*regexp.Regexp{
	http.MethodGet:  regexp.MustCompile(`^` + githubRepo + `/info/refs\?service=git-upload-pack$`),
	http.MethodPost: regexp.MustCompile(`^` + githubRepo + `/git-upload-pack$`),
}

// uploadPack begins the types of what git says there, and is answered.
const uploadPack = "application/x-git-upload-pack-"

// githubHeaders are the headers that such a request may have, and whether they
// go on: the rest is of no use to GitHub.
var githubHeaders = map[string]bool{
	"Accept": true, "Accept-Language": true, "Cache-Control": true, "Pragma": true, "Range": true, "User-Agent": true,
	"If-Modified-Since": true, "If-None-Match": true, // npm, pip and uv, about what they have
	"X-Github-Api-Version": true, // in GitHub's own examples
	"Git-Protocol":         true, "Content-Type": true,

	"Accept-Encoding": false, "Connection": false, "Content-Length": false, "Keep-Alive": false,
	"Content-Encoding": false, // git's, for a longer request, which goes on decoded
	"Te":               false, // Erlang's httpc
	"Referer":          false, // Go's client after a redirect; a repository's owner sees where its visitors come from
	"Sec-Fetch-Mode":   false, // fetch in Node
	"Npm-Auth-Type":    false, "Npm-Command": false, "Pacote-Integrity": false, "Pacote-Pkg-Id": false, "Pacote-Req-Type": false,
	"Pacote-Version": false, // npm, to every host
}

// closed reports whether the policy doesn't allow the host, so that nothing
// but such a download gets there. It is asked for each request: the user can
// allow the host while the client is connected.
func (h *handler) closed() bool {
	p := h.e.cfg.Policy
	return p != nil && !p.Allowed(h.d.Host, h.d.Port)
}

// notADownload returns why r, as far as its head tells, isn't a download from
// GitHub that needs no login; "" if it is one.
func (h *handler) notADownload(r *http.Request) string {
	p, host := h.e.cfg.Policy, strings.ToLower(h.d.Host)
	if p == nil || h.scheme != "https" || h.d.Port != 443 || h.d.Marker || !p.PublicGitHub(host) {
		return "this host isn't GitHub's"
	}
	const none = "this request is none of them"
	uri := r.URL.RequestURI()
	// A gist's archive looks like a repository's.
	if r.URL.User != nil || !cleanPath(r.URL) || strings.HasPrefix(uri, "/gist/") {
		return none
	}
	re := githubDownloads[host]
	file := re != nil && re.MatchString(uri) && (r.Method == http.MethodGet || r.Method == http.MethodHead)
	if !file && !gitRead(host, r) {
		return none
	}
	if !onlyThese(r) {
		return "this request has a login, or a header that none of them needs"
	}
	return ""
}

// onlyThese reports whether r has none but githubHeaders.
func onlyThese(r *http.Request) bool {
	for k := range r.Header {
		if _, ok := githubHeaders[k]; !ok {
			return false
		}
	}
	return true
}

// asksAPI reports whether r, a request to host, asks GitHub's API for something without
// a login. The API tells such a client that what isn't public isn't there.
func asksAPI(host string, r *http.Request) bool {
	return strings.EqualFold(host, "api.github.com") && (r.Method == http.MethodGet || r.Method == http.MethodHead) && onlyThese(r) &&
		r.URL.User == nil && !strings.Contains(r.URL.RawQuery, "token=") && !strings.Contains(r.URL.RawQuery, "client_secret=")
}

// gitRead reports whether r, a request to host, is one with which git reads a
// repository.
func gitRead(host string, r *http.Request) bool {
	re := gitReads[r.Method]
	return host == "github.com" && re != nil && re.MatchString(r.URL.RequestURI()) &&
		(r.Method != http.MethodPost || slices.Equal(r.Header["Content-Type"], []string{uploadPack + "request"}))
}

// cleanPath reports whether u's path means what it says: no way up, nothing
// that is escaped twice, no backslash and no control character.
func cleanPath(u *url.URL) bool {
	p, err := url.PathUnescape(u.EscapedPath())
	if err != nil || strings.ContainsFunc(p, func(c rune) bool { return c < ' ' || c == 0x7f || c == '\\' || c == '%' || c == '\ufffd' }) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(p, "/"), func(s string) bool { return s == "." || s == ".." })
}

// saysMore returns why r, whose head is a download's, isn't one after all: it
// holds a value of the user's, or what stands for one. nil: it doesn't.
func (h *handler) saysMore(r *http.Request, body []byte) *blocked {
	if len(body) > 0 && r.Method != http.MethodPost || len(r.Trailer) > 0 {
		return &blocked{reason: "this request says more than they do"}
	}
	path, _ := url.PathUnescape(r.URL.EscapedPath())
	texts := []string{r.URL.EscapedPath(), path, string(body)}
	for _, vs := range r.Header {
		texts = append(texts, vs...)
	}
	for _, t := range texts {
		if len(standin.FindAll(h.e.cfg.Store, t)) > 0 {
			return &blocked{reason: "this request holds what stands for one of the user's values"}
		}
		if hits := h.e.cfg.Engine.SentHits(t); len(hits) > 0 {
			return &blocked{reason: "this request holds one of the user's values", real: true, id: hits[0].ID, typ: hits[0].Type}
		}
	}
	return nil
}

// refuseClosed refuses a request to a host that the policy doesn't allow, and
// says to the client and on the console what is open there.
func (h *handler) refuseClosed(w http.ResponseWriter, blk *blocked) {
	if h.e.cfg.NotADownload != nil {
		h.e.cfg.NotADownload(h.d)
	}
	blk.reason = gateway.OnlyDownloads + ", and " + blk.reason + "; for anything else the user allows the host on the proxy's console"
	if !blk.missing {
		h.reject(w, blk)
		return
	}
	// As GitHub says it: a program that can do without goes on, where it ends at
	// another refusal. Whoever has a login would take it for the truth.
	h.e.cfg.Log.Warn("request blocked", "reason", blk.reason, "host_sha256", netutil.Hashed(h.d.Host), "status", http.StatusNotFound)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	json.NewEncoder(w).Encode(map[string]string{"message": "Not Found (redaction proxy: " + blk.reason + ")", "status": "404"})
}

// asAnybody leaves in out, a copy of such a download, the headers that go on.
func asAnybody(out *http.Request) {
	for k := range out.Header {
		if !githubHeaders[k] {
			out.Header.Del(k)
		}
	}
}

// sayDownload writes down, once in a run, that the sandbox downloads from a
// host that is open for that only. For one that the user allows, the gateway
// has written down the entry.
func (h *handler) sayDownload() {
	if !h.closed() {
		return
	}
	if _, said := h.e.github.LoadOrStore(h.d.Host, true); said {
		return
	}
	h.e.cfg.Log.Info("a download from GitHub without a login", "host_sha256", netutil.Hashed(h.d.Host))
	h.e.cfg.Audit.Record(audit.Event{Event: audit.Allowed, Face: "egress", Host: h.d.Host, Port: 443, Entry: "public_github", Reason: "a download without a login"})
}

// clone reports whether resp is what git reads of a public repository.
//
// It goes on as it is. Whoever asks without a login gets the same, so a known
// value in it is public already, and the answer says nothing about the user.
// Masking one is no way: git counts the bytes and checks the hash of each
// object. Cutting the answer off would stop the clone, and tell the sandbox
// which piece of it is the secret. And a search of its bytes would miss most of
// what is there: a pack is compressed.
//
// The request tells, not the answer's type alone: whoever puts a file into a
// release says of what type it is.
func (h *handler) clone(resp *http.Response, contentType string) bool {
	return h.github && resp.StatusCode == http.StatusOK && strings.HasPrefix(contentType, uploadPack) &&
		resp.Request != nil && gitRead(strings.ToLower(h.d.Host), resp.Request)
}
