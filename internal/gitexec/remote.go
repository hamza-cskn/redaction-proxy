package gitexec

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/netutil"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Remotes. fetch, pull, push and clone run in the proxy like every other
// command, and git itself never reaches a remote: each remote's URL is
// rewritten ("url.<local>.insteadOf") to an endpoint of this server on the
// loopback, for the one command, and the server makes the connection.
//
//   - The remotes are the ones the repository's configuration had when the
//     proxy started. When that changed since, no command reaches a remote.
//     A repository inside the workspace has the ones of its first command
//     (pinOf): only the proxy's own git writes its configuration.
//   - The host must be in the policy's allowlist, and the connection is the
//     gateway's (Config.Dial): its resolver, the addresses it never dials.
//   - HTTPS: the server sends the request itself and adds the credential the
//     store has bound to the host. Git holds no credential and runs no
//     helper.
//   - SSH: the server opens the session with the proxy's keys and checks the
//     host's key against the known_hosts file. Git runs no ssh.
//   - Before a push, the lines it adds are scanned (pushCheck).

const (
	remoteTimeout = 10 * time.Minute
	pushPosition  = "push" // an approval's position: the value may be pushed to the host
)

var remoteCommands = []string{"fetch", "pull", "push", "ls-remote", "clone"}

type target struct {
	name, url   string // the remote's name ("" for a clone) and its URL as configured
	ssh         bool
	base        string // HTTP: the URL without credentials
	host        string
	port        uint16
	user, pass  string
	path        string // SSH: the repository's path on the host
	unsupported string // why it can't be reached; "" if it can
}

var scpLike = regexp.MustCompile(`^(?:([A-Za-z0-9._-]+)@)?([A-Za-z0-9][A-Za-z0-9.-]*):([^:].*)$`)

// parseTarget reads a remote's URL: https (http too) or ssh.
func parseTarget(name, raw string) target {
	t := target{name: name, url: raw, unsupported: "only https and ssh remotes are reached from this sandbox"}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !strings.Contains(raw, "://") {
		if m := scpLike.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
			t.ssh, t.user, t.host, t.port, t.path, t.unsupported = true, m[1], strings.ToLower(m[2]), 22, m[3], ""
		}
		return t
	}
	t.host, t.user = strings.ToLower(u.Hostname()), u.User.Username()
	t.pass, _ = u.User.Password()
	port := map[string]uint16{"https": 443, "http": 80, "ssh": 22}[u.Scheme]
	if port == 0 || t.host == "" {
		return t
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return t
		}
		port = uint16(n)
	}
	t.port, t.unsupported = port, ""
	if u.Scheme == "ssh" {
		t.ssh, t.path = true, u.Path
		return t
	}
	u.User = nil
	t.base = strings.TrimSuffix(u.String(), "/")
	return t
}

// session is one command's way to its remotes.
type session struct {
	token   string
	targets []target
	args    []string // git's settings: the rewrites

	mu    sync.Mutex
	notes []string    // why a remote was not reached, for the agent
	cred  map[int]int // target → the credential that worked (1-based)
}

func (se *session) note(format string, a ...any) string {
	msg := fmt.Sprintf(format, a...)
	se.mu.Lock()
	defer se.mu.Unlock()
	if !slices.Contains(se.notes, msg) {
		se.notes = append(se.notes, msg)
	}
	return msg
}

func (se *session) local(scheme, addr string, i int) string {
	return fmt.Sprintf("%s://%s/%s/%d", scheme, addr, se.token, i)
}

type sessionKey struct{}

func sessionOf(ctx context.Context) *session {
	se, _ := ctx.Value(sessionKey{}).(*session)
	return se
}

// remotes is the server's side of the remotes.
type remotes struct {
	ok       bool            // the endpoints are open
	pins     map[string]*pin // by repository (repoOf)
	http     net.Listener
	git      net.Listener
	client   *http.Transport
	mu       sync.Mutex
	sessions map[string]*session
}

// pin is a repository's remotes as first read.
type pin struct {
	pinned   string // the configuration's remotes (agentConfig)
	targets  []target
	rewrites bool // the configuration rewrites URLs: git would, before this server does
}

func newPin(pinned string) *pin {
	p := &pin{pinned: pinned}
	for _, line := range strings.Split(pinned, "\x00") {
		key, val, _ := strings.Cut(line, "\n")
		if k := strings.Split(key, "."); len(k) >= 3 && k[0] == "remote" {
			p.targets = append(p.targets, parseTarget(strings.Join(k[1:len(k)-1], "."), val))
		} else if key != "" {
			p.rewrites = true
		}
	}
	return p
}

// pinOf returns the pinned remotes of the repository at repo; nil without
// the endpoints. The workspace's are from the start. Those of a repository
// inside it are pinned here, at its first command, from the remotes its
// configuration has now: the agent had no way to write that file before,
// the clone that made it was checked, and from here on it is held to them.
func (s *Server) pinOf(repo, remotes string) *pin {
	r := &s.remotes
	if !r.ok {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pins[repo]
	if p == nil {
		p = newPin(remotes)
		r.pins[repo] = p
		s.cfg.Log.Info("git remotes pinned for a repository inside the workspace", "count", len(p.targets))
	}
	return p
}

// remoteKey is a setting that says where a remote is.
var remoteKey = regexp.MustCompile(`^(remote\..+\.(url|pushurl)|url\..+\.(insteadof|pushinsteadof))$`)

// startRemotes pins the repository's remotes and opens the two loopback
// endpoints git is pointed at.
func (s *Server) startRemotes() {
	if s.cfg.Dial == nil || s.cfg.Allowed == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, pinned, err := s.agentConfig(ctx, s.cfg.WorkTree)
	if err != nil {
		s.cfg.Log.Error("git remotes are off: the repository's configuration was not read", "err", s.told(err))
		return
	}
	r := &s.remotes
	own := newPin(pinned)
	if own.rewrites {
		s.cfg.Log.Warn("git remotes are off: the repository's configuration rewrites URLs (url.*.insteadOf)")
		return
	}
	if r.http, err = net.Listen("tcp", "127.0.0.1:0"); err == nil {
		r.git, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		s.cfg.Log.Error("git remotes are off", "err", err)
		return
	}
	through := func(dial dialFunc) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, _ := net.SplitHostPort(addr)
			n, _ := strconv.ParseUint(port, 10, 16)
			return s.dial(ctx, dial, host, uint16(n))
		}
	}
	verified := s.cfg.DialVerified
	if verified == nil {
		verified = s.cfg.Dial
	}
	r.client = &http.Transport{
		DialContext:        through(s.cfg.Dial),
		DialTLSContext:     netutil.DialTLS(through(verified), s.cfg.Roots, 30*time.Second),
		DisableCompression: true, ResponseHeaderTimeout: 2 * time.Minute, IdleConnTimeout: time.Minute,
	}
	r.pins, r.ok, r.sessions = map[string]*pin{s.cfg.WorkTree: own}, true, map[string]*session{}
	go (&http.Server{Handler: http.HandlerFunc(s.forwardHTTP), ReadHeaderTimeout: 10 * time.Second}).Serve(r.http)
	go func() {
		for {
			c, err := r.git.Accept()
			if err != nil {
				return
			}
			go s.forwardSSH(c)
		}
	}()
	s.cfg.Log.Info("git remotes pinned", "count", len(own.targets))
}

// Close ends the endpoints of the remotes.
func (s *Server) Close() {
	if s.remotes.ok {
		s.remotes.http.Close()
		s.remotes.git.Close()
	}
}

var errNotAllowed = errors.New("the host is not in the policy's allowlist")

type dialFunc = func(ctx context.Context, host string, port uint16) (net.Conn, error)

func (s *Server) dial(ctx context.Context, dial dialFunc, host string, port uint16) (net.Conn, error) {
	if !s.cfg.Allowed(host, port) {
		return nil, errNotAllowed
	}
	return dial(ctx, host, port)
}

// open starts a session to targets: a repository's pinned remotes, and a
// clone's.
func (s *Server) open(targets []target) (*session, error) {
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	r := &s.remotes
	se := &session{token: hex.EncodeToString(tok), targets: targets, cred: map[int]int{}}
	// Only the two endpoints: no URL of the configuration is left as it is,
	// and no other transport runs (ssh, a local path, ext).
	se.args = []string{"-c", "protocol.allow=never", "-c", "protocol.http.allow=always", "-c", "protocol.git.allow=always",
		"-c", "http.proxy=", "-c", "http.followRedirects=false"}
	for i, t := range se.targets {
		local := se.local("http", r.http.Addr().String(), i)
		if t.ssh {
			local = se.local("git", r.git.Addr().String(), i)
		}
		se.args = append(se.args, "-c", "url."+local+".insteadOf="+t.url)
	}
	r.mu.Lock()
	r.sessions[se.token] = se
	r.mu.Unlock()
	return se, nil
}

func (s *Server) close(se *session) {
	s.remotes.mu.Lock()
	delete(s.remotes.sessions, se.token)
	s.remotes.mu.Unlock()
}

// lookup finds the session and target of a local path, "/token/n/rest".
func (s *Server) lookup(path string) (*session, int, string, bool) {
	p := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
	if len(p) < 2 {
		return nil, 0, "", false
	}
	s.remotes.mu.Lock()
	se := s.remotes.sessions[p[0]]
	s.remotes.mu.Unlock()
	i, err := strconv.Atoi(p[1])
	if se == nil || err != nil || i < 0 || i >= len(se.targets) {
		return nil, 0, "", false
	}
	rest := ""
	if len(p) == 3 {
		rest = "/" + p[2]
	}
	return se, i, rest, true
}

// plain gives git's output the remotes' own URLs back.
func (se *session) plain(s *Server, out []byte) []byte {
	return se.named(s, out, func(t target) string { return t.url })
}

// named has what name says of a remote wherever text has this server's endpoint
// for it.
func (se *session) named(s *Server, text []byte, name func(t target) string) []byte {
	for i := len(se.targets) - 1; i >= 0; i-- { // "…/10" before "…/1"
		for _, local := range []string{se.local("http", s.remotes.http.Addr().String(), i), se.local("git", s.remotes.git.Addr().String(), i)} {
			text = bytes.ReplaceAll(text, []byte(local), []byte(name(se.targets[i])))
		}
	}
	return text
}

// address is the remote's URL as git writes it into a repository: without the
// user and the password, and without ".git".
func (t target) address() string {
	scheme, rest, ok := strings.Cut(t.url, "://")
	if !ok {
		scheme, rest = "", t.url // host:path
	}
	host, path, slash := strings.Cut(rest, "/")
	host = host[strings.LastIndexByte(host, '@')+1:]
	if ok {
		host = scheme + "://" + host
	}
	if slash {
		host += "/" + path
	}
	return strings.TrimSuffix(strings.TrimRight(host, "/"), ".git")
}

// ownAddresses corrects what git wrote into the repository at root about where
// it fetched from: the remote's address in place of this server's endpoint. From
// FETCH_HEAD a merge takes it into its message, which the next push publishes.
func (s *Server) ownAddresses(ctx context.Context, root string) {
	se := sessionOf(ctx)
	if se == nil {
		return
	}
	ctx = context.WithoutCancel(ctx) // git wrote until then
	own := func(text []byte) []byte { return se.named(s, text, target.address) }
	for _, file := range []string{"FETCH_HEAD", "MERGE_MSG"} {
		path := filepath.Join(root, ".git", file)
		b, err := os.ReadFile(path)
		if now := own(b); err == nil && !bytes.Equal(b, now) {
			err = os.WriteFile(path, now, 0o644)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			s.cfg.Log.Error("git notes where it fetched from by an address of the proxy's", "err", err)
		}
	}
	if err := s.reword(ctx, root, own); err != nil {
		s.cfg.Log.Error("a merge names an address of the proxy's", "err", s.told(err))
	}
}

// reword makes the commit at HEAD again if own changes its text, and leaves no
// trace of the first one in the reflogs.
func (s *Server) reword(ctx context.Context, root string, own func([]byte) []byte) error {
	git := func(in string, args ...string) (string, error) {
		out, err := s.output(ctx, root, in, args...)
		return string(out), err
	}
	was, err := git("", "cat-file", "commit", "HEAD")
	now := string(own([]byte(was)))
	if err != nil || now == was {
		return nil // no commit yet, or none of these
	}
	id, err := git(now, "hash-object", "-t", "commit", "-w", "--stdin")
	if err != nil {
		return err
	}
	why, _ := git("", "log", "-g", "-1", "--format=%gs", "HEAD", "--")
	if _, err := git("", "update-ref", "-m", strings.TrimSpace(why), "HEAD", strings.TrimSpace(id)); err != nil {
		return err
	}
	branch, _ := git("", "symbolic-ref", "-q", "HEAD")
	for _, ref := range append(strings.Fields(branch), "HEAD") {
		git("", "reflog", "delete", "--rewrite", ref+"@{1}")
	}
	return nil
}

// credentials are what may be sent to the target's host: the ones of the
// remote's own URL, then the values the store has bound to the host.
func (s *Server) credentials(t target) [][2]string {
	var out [][2]string
	if t.pass != "" {
		out = append(out, [2]string{t.user, t.pass})
	}
	if s.cfg.Store == nil {
		return out
	}
	user := t.user
	if user == "" {
		user = "git" // a token's user name is free on GitHub, GitLab, Azure DevOps, Gitea
	}
	for _, e := range s.cfg.Store.Entries() {
		// The store can have one twice, as it is and with the escapes of a URL.
		if c := [2]string{user, e.AsRead()}; s.cfg.Store.Bound(e.ID, t.host, "auth") && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// forwardHTTP sends git's request to the remote it stands for. Without a
// credential first; on a 401 with each one the host may get, and the one
// that works stays for the session.
func (s *Server) forwardHTTP(w http.ResponseWriter, r *http.Request) {
	se, i, rest, ok := s.lookup(r.URL.Path)
	if !ok {
		http.Error(w, "no such remote", http.StatusNotFound)
		return
	}
	t := se.targets[i]
	if t.unsupported != "" || t.ssh {
		http.Error(w, se.note("%s: %s", t.url, cmp.Or(t.unsupported, "not an https remote")), http.StatusForbidden)
		return
	}
	if !s.cfg.Allowed(t.host, t.port) {
		http.Error(w, se.note("%s is not in the policy's allowlist: the remote is not reached", net.JoinHostPort(t.host, strconv.Itoa(int(t.port)))),
			http.StatusForbidden)
		return
	}
	up := t.base + rest
	if r.URL.RawQuery != "" {
		up += "?" + r.URL.RawQuery
	}
	creds := s.credentials(t)
	se.mu.Lock()
	n := se.cred[i]
	se.mu.Unlock()
	for {
		req, err := http.NewRequestWithContext(r.Context(), r.Method, up, r.Body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req.ContentLength = r.ContentLength
		req.Header = r.Header.Clone()
		for _, h := range hopHeaders {
			req.Header.Del(h)
		}
		if n > 0 {
			req.SetBasicAuth(creds[n-1][0], creds[n-1][1])
		}
		resp, err := s.remotes.client.RoundTrip(req)
		if err != nil {
			why := "the remote was not reached"
			if errors.Is(err, errNotAllowed) {
				why = errNotAllowed.Error()
			}
			s.cfg.Log.Warn("git remote not reached", "err", err)
			http.Error(w, se.note("%s", why), http.StatusBadGateway)
			return
		}
		// Only a request without a body is sent again, and git begins each
		// exchange with one.
		if resp.StatusCode == http.StatusUnauthorized && r.ContentLength == 0 && n < len(creds) {
			resp.Body.Close()
			n++
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized {
			se.note("%s asks for a credential, and the proxy holds none that it accepts: a token bound to the host comes from a "+
				"credential file given at launch (.git-credentials, .netrc)", t.host)
		} else {
			se.mu.Lock()
			se.cred[i] = n
			se.mu.Unlock()
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			if !slices.Contains(hopHeaders, k) {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(flushed{w}, resp.Body)
		return
	}
}

type flushed struct{ w http.ResponseWriter }

func (f flushed) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

// forwardSSH answers git's own protocol ("git://") on the loopback and
// carries it over an SSH session to the remote: what git's ssh would do,
// with the proxy's keys and its known hosts.
func (s *Server) forwardSSH(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	n, err := strconv.ParseUint(string(head), 16, 16)
	if err != nil || n < 5 || n > 4096 {
		return
	}
	line := make([]byte, n-4)
	if _, err := io.ReadFull(br, line); err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	fail := func(msg string) {
		fmt.Fprintf(c, "%04xERR %s", len(msg)+8, msg)
	}
	// "git-upload-pack /token/n\0host=…\0\0version=2\0"
	parts := strings.Split(string(line), "\x00")
	service, path, _ := strings.Cut(parts[0], " ")
	se, i, rest, ok := s.lookup(path)
	if !ok || rest != "" || (service != "git-upload-pack" && service != "git-receive-pack") {
		fail("no such remote")
		return
	}
	t := se.targets[i]
	if !t.ssh {
		fail(se.note("%s: not an ssh remote", t.url))
		return
	}
	addr := net.JoinHostPort(t.host, strconv.Itoa(int(t.port)))
	if len(s.cfg.SSHKeys) == 0 || s.cfg.KnownHosts == "" {
		fail(se.note("%s is an ssh remote: the proxy needs a key (-ssh-key) and the host's key (-ssh-known-hosts) from the launch", t.url))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteTimeout)
	defer cancel()
	conn, err := s.dial(ctx, s.cfg.Dial, t.host, t.port)
	if err != nil {
		if errors.Is(err, errNotAllowed) {
			fail(se.note("%s is not in the policy's allowlist: the remote is not reached", addr))
		} else {
			s.cfg.Log.Warn("git remote not reached", "err", err)
			fail(se.note("the remote was not reached"))
		}
		return
	}
	defer conn.Close()
	check, algos, err := hostKeys(s.cfg.KnownHosts, addr, conn.RemoteAddr())
	if err != nil {
		fail(se.note("%s: %v", t.host, err))
		return
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{User: cmp.Or(t.user, "git"),
		Auth: []ssh.AuthMethod{ssh.PublicKeys(s.cfg.SSHKeys...)}, HostKeyCallback: check, HostKeyAlgorithms: algos})
	if err != nil {
		s.cfg.Log.Warn("git remote: ssh failed", "err", err)
		var ke *knownhosts.KeyError
		if errors.As(err, &ke) {
			fail(se.note("%s: the host's key is not the one in the known_hosts file", t.host))
		} else {
			fail(se.note("%s: the ssh connection failed (the proxy's keys were not accepted, or the host did not answer)", t.host))
		}
		return
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(cc, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		fail(se.note("%s: no ssh session", t.host))
		return
	}
	defer sess.Close()
	for _, p := range parts[1:] {
		if strings.HasPrefix(p, "version=") {
			sess.Setenv("GIT_PROTOCOL", p) // a server may refuse it: then it speaks the older protocol
		}
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	var stderr capped
	sess.Stderr = &stderr
	if err := sess.Start(service + " '" + strings.ReplaceAll(t.path, "'", `'\''`) + "'"); err != nil {
		fail(se.note("%s: the command was not started", t.host))
		return
	}
	go func() {
		io.Copy(stdin, br)
		stdin.Close()
	}()
	io.Copy(c, stdout)
	sess.Wait()
	if msg := strings.TrimSpace(stderr.String()); msg != "" {
		se.note("remote: %s", msg)
	}
}

// hostKeys returns the check of the host's key against the known_hosts
// file, and the key types the file has for the host: the server is asked
// for one of those, or a host known by one key would fail with another.
func hostKeys(file, addr string, remote net.Addr) (ssh.HostKeyCallback, []string, error) {
	check, err := knownhosts.New(file)
	if err != nil {
		return nil, nil, errors.New("the known_hosts file can't be read")
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	probe, _ := ssh.NewPublicKey(pub)
	var ke *knownhosts.KeyError
	if err := check(addr, remote, probe); !errors.As(err, &ke) || len(ke.Want) == 0 {
		return nil, nil, errors.New("the known_hosts file has no key for this host")
	}
	var algos []string
	for _, k := range ke.Want {
		switch t := k.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			algos = append(algos, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, t)
		default:
			algos = append(algos, t)
		}
	}
	return check, algos, nil
}

// remote checks a command that talks to a remote before it runs: the
// remotes are the pinned ones, and a remote named is one of them.
func (s *Server) remote(req Request, se *session, held *pin) error {
	if held == nil {
		return errors.New("remotes are not available in this sandbox")
	}
	if held.rewrites {
		return errors.New("this repository's configuration rewrites URLs (url.*.insteadOf); its remotes are not reached from this sandbox")
	}
	if se == nil {
		return errors.New("the repository's remotes changed since the sandbox started; they are fixed at the start: start again to use them")
	}
	if req.Args[0] == "clone" || len(req.Paths) == 0 {
		return nil
	}
	if !slices.ContainsFunc(held.targets, func(t target) bool { return t.name == req.Paths[0] }) {
		return fmt.Errorf("%q is not a remote this repository had when the sandbox started; only those are reached, by name", req.Paths[0])
	}
	return nil
}

// fetchOpts are the options of a pull that are its fetch's too.
var fetchOpts = []string{"--prune", "-p", "--tags", "--no-tags", "-q", "--quiet"}

// fetchFirst fetches what a pull is to bring, which takes as long as the
// network does. The projection goes on meanwhile: it waits only while git
// changes the workspace's files (WhileGit), for rest, the pull that is left.
// That asks the remote once more and finds that it has everything. An error is
// git's: stderr says why.
func (s *Server) fetchFirst(ctx context.Context, dir string, req Request) (rest Request, stderr []byte, err error) {
	fetch := []string{"fetch"}
	rest = Request{Dir: req.Dir, Opts: req.Opts, Paths: req.Paths}
	for i, a := range req.Args {
		switch {
		case a == "--unshallow":
			fetch = append(fetch, a)
			continue // git refuses it where all the commits are
		case a == "--depth":
			fetch = append(fetch, a, req.Args[i+1])
		case slices.Contains(fetchOpts, a) || strings.HasPrefix(a, "--depth="):
			fetch = append(fetch, a)
		}
		rest.Args = append(rest.Args, a)
	}
	fetch = append(fetch, "--")
	for i, p := range req.Paths {
		if i > 0 {
			// Into which branch is the pull's business: a fetch doesn't write
			// the one that is checked out.
			p, _, _ = strings.Cut(p, ":")
		}
		fetch = append(fetch, p)
	}
	cmd := s.command(ctx, dir, fetch)
	var out capped
	cmd.Stderr = &out
	err = cmd.Run()
	return rest, out.Bytes(), err
}

// newLines are those of text that said doesn't have.
func newLines(text, said string) string {
	had := slices.Collect(strings.Lines(said))
	var b strings.Builder
	for l := range strings.Lines(text) {
		if !slices.Contains(had, l) {
			b.WriteString(l)
		}
	}
	return b.String()
}

// cloneInto checks where a clone would write: inside the workspace, and
// never in a .git, the workspace's own included, whatever the name's case
// or the link it goes through. The clone's files are the remote's, and a
// file in .git/hooks runs on the host.
func (s *Server) cloneInto(dir string, req Request) error {
	root, err := filepath.EvalSymlinks(s.cfg.WorkTree)
	if err != nil {
		return errors.New("the workspace is not there")
	}
	dest := dir
	if len(req.Paths) == 2 {
		dest = physical(filepath.Join(dir, req.Paths[1]), 0)
	}
	rel, err := filepath.Rel(root, dest)
	if err != nil || !filepath.IsLocal(rel) {
		return errors.New("a clone goes inside the workspace only")
	}
	for _, c := range strings.Split(filepath.ToSlash(rel), "/") {
		ascii := strings.IndexFunc(c, func(r rune) bool { return r < 0x20 || r > 0x7e || r == ':' }) < 0
		c = strings.ToLower(strings.TrimRight(c, ". "))
		if !ascii || c == ".git" || strings.HasPrefix(c, "git~") {
			return errors.New("a clone goes into a directory of plain ASCII names, and never into a .git")
		}
	}
	return nil
}

// secretTypes are the findings that hold a push back.
var secretTypes = []marker.Type{marker.Password, marker.PasswordHash, marker.PrivateKey, marker.APIKey, marker.Token,
	marker.JWT, marker.Declared}

var pushLine = regexp.MustCompile(`^([ +*=!-])\t([^\t]*):([^\t]*)\t`)

// beside is how many lines git prints on either side of those that a push adds: the
// name of a value can stand on one that was there before. That is as far as the rules
// look, for a line has its line break at least; an object can be longer that has a name
// and its value.
const beside = detect.Nearby

// hunkLines returns how many lines a hunk has of the new version, by its first line.
// Up to that number a line is a file's, also if it begins like the name of the next
// file.
func hunkLines(line string) int {
	m := hunkPlace.FindStringSubmatch(line)
	if m == nil {
		return 0
	}
	if m[1] == "" {
		return 1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

var (
	hunkPlace = regexp.MustCompile(`^@@ -[0-9,]+ \+[0-9]+(?:,([0-9]+))? @@`)
	textRun   = regexp.MustCompile(`[^\x00-\x08\x0e-\x1f\x7f\x{fffd}]{8,}`)
)

// wide is text with two or four bytes per character, as UTF-16 and UTF-32 have
// it: the projection hides the values in such a file, and no rule finds one in
// its bytes. Names that end in a zero byte look like it when eight of them in a
// row have one letter.
var wide = regexp.MustCompile(`(?:[^\x00]\x00{1,3}){8,}`)

func isWide(b []byte) bool { return bytes.IndexByte(b, 0) >= 0 && wide.Match(b) }

// readable is a line of a file as the rules read it: of a photo or a font what
// can be text in it, which takes a tenth of the time.
func readable(line string) string {
	if utf8.ValidString(line) && strings.IndexByte(line, 0) < 0 {
		return line
	}
	line = wide.ReplaceAllStringFunc(line, func(s string) string { return strings.ReplaceAll(s, "\x00", "") })
	return strings.Join(textRun.FindAllString(line, -1), "\n") + "\n"
}

// scan is the engine's ScanFile, with an error if a reader fails. at is where the
// file is in the workspace.
func (s *Server) scan(file, at, text string, added [][2]int, p detect.Profile) (fs []detect.Finding, err error) {
	defer detect.Caught(&err)
	return s.engine.ScanFile(file, text, added, p, s.refs(at)...), nil
}

// pushCheck scans what a push would add to the remote: the added lines of
// the commits the remote does not have. A value of a secret type that the
// remote's tree (as last fetched) does not hold stops the push and waits for
// the user's approval in the console; approved for the host, it passes. A
// marker or a stand-in stops it for good: the remote would get that, not the
// value. It returns why the push is refused; a Reply when git itself refuses
// it.
func (s *Server) pushCheck(ctx context.Context, dir string, req Request, se *session) (*Reply, error) {
	t, srcs, dsts, refused, err := s.pushPlan(ctx, dir, req, se)
	if refused != nil || err != nil || len(srcs) == 0 {
		return refused, err
	}
	if t == nil || t.name == "" {
		return nil, errors.New("the proxy could not tell which remote the push goes to")
	}
	// A tag can be on a file or a directory. It takes that along, and git log
	// says nothing of it.
	list, err := s.output(ctx, dir, strings.Join(srcs, "^{commit}\n")+"^{commit}\n", "cat-file", "--batch-check=%(objecttype)")
	if err != nil {
		return nil, errors.New("the proxy could not run git")
	}
	for i, kind := range strings.Split(strings.TrimSuffix(string(list), "\n"), "\n") {
		if kind != "commit" && i < len(srcs) {
			return nil, fmt.Errorf("%s is not a commit, but a tag or a ref on a file or a directory: what the push would add "+
				"can't be scanned in this sandbox. Push a branch, or the tag of a commit", srcs[i])
		}
	}
	found, err := s.pushScan(ctx, dir, t.name, srcs)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	if s.cfg.Store == nil {
		return nil, errors.New("the push adds a secret, and there is no console to approve it")
	}
	return nil, s.pushHeld(found, t.host, s.remoteHolds(ctx, dir, t.name, dsts, found))
}

// pushPlan has git say what the push would do: the remote it goes to, and the refs
// that it sends, here (srcs) and there (dsts). Of a push that git refuses it returns
// the reply.
func (s *Server) pushPlan(ctx context.Context, dir string, req Request, se *session) (t *target, srcs, dsts []string, refused *Reply, err error) {
	var stdout, stderr capped
	// Quiet, git would not say what it pushes.
	args := slices.DeleteFunc(slices.Clone(req.Args[1:]), func(a string) bool { return a == "-q" || a == "--quiet" })
	dry := s.command(ctx, dir, slices.Concat([]string{"push", "--dry-run", "--porcelain"}, args))
	dry.Stdout, dry.Stderr = &stdout, &stderr
	if err := dry.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return nil, nil, nil, nil, errors.New("the proxy could not run git")
		}
		// Git refuses the push as it would the real one.
		return nil, nil, nil, &Reply{Stdout: stdout.String(), Stderr: stderr.String(), Code: exit.ExitCode()}, nil
	}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if to, ok := strings.CutPrefix(line, "To "); ok {
			if u, err := url.Parse(to); err == nil {
				if _, i, _, ok := s.lookup(u.Path); ok {
					t = &se.targets[i]
				}
			}
		}
		if m := pushLine.FindStringSubmatch(line); m != nil && strings.ContainsAny(m[1], " +*") && m[2] != "" {
			srcs, dsts = append(srcs, m[2]), append(dsts, m[3])
		}
	}
	return t, srcs, dsts, nil, nil
}

// pushFinding is a value in what a push adds, and the file that it is in.
type pushFinding struct {
	detect.Finding
	file string
}

// pushScanner reads the patches of a push, file by file.
type pushScanner struct {
	s      *Server
	repo   string // the repository's directory in the workspace
	file   string
	text   strings.Builder // of the file: the lines that it gets, and those beside them
	added  [][2]int        // where the first are in it
	found  []pushFinding
	marked string // the first file that gets a marker or a stand-in
	cut    string // a cut pattern that the file gets
	failed error  // of a file that can't be searched
}

// pushScan returns the values of the secret types in what the commits srcs add to
// what the remote has.
func (s *Server) pushScan(ctx context.Context, dir, remote string, srcs []string) ([]pushFinding, error) {
	// As text: git prints nothing of a file that a .gitattributes calls binary
	// (-diff), or that has a zero byte.
	log := s.command(ctx, dir, slices.Concat([]string{"log", "-p", "-m", "--text", "--no-color", "--no-ext-diff", "--no-textconv",
		"--format=", "-U" + strconv.Itoa(beside), "--not", "--remotes=" + remote, "--not"}, srcs))
	out, err := log.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := log.Start(); err != nil {
		return nil, errors.New("the proxy could not run git")
	}
	p := &pushScanner{s: s}
	p.repo, _ = filepath.Rel(s.cfg.WorkTree, s.repoOf(dir))
	err = p.read(bufio.NewReader(out))
	out.Close() // git can still be writing
	if ended := log.Wait(); p.cut != "" {
		return nil, fmt.Errorf("the push would send %s in place of the text it stands for (%s): only the file it was cut from holds that text. "+
			"Rename that file with git mv, which works on the real files, and take the cut out of the commits", p.cut, p.file)
	} else if ended != nil || err != io.EOF {
		return nil, errors.New("the proxy could not read all that the push would add, so nothing is pushed; try again")
	}
	if p.scan(false); p.failed != nil {
		return nil, p.failed
	}
	if p.marked != "" {
		return nil, fmt.Errorf("the push would send a marker or a stand-in in place of a value (%s): the commit holds it as it is. "+
			"Write the file again and commit, or take it out of the commits", p.marked)
	}
	return p.found, nil
}

// read reads patches up to their end, io.EOF then, or up to a cut pattern.
func (p *pushScanner) read(patches *bufio.Reader) error {
	left := 0 // lines of the new version that the hunk still has
	for {
		line, err := patches.ReadString('\n')
		switch {
		case left > 0 && line != "" && strings.Contains("+ \n", line[:1]):
			left--
			if p.add(line); p.cut != "" {
				return err
			}
		case left > 0:
		case strings.HasPrefix(line, "+++ "):
			p.scan(false)
			p.file = patchName(strings.TrimSuffix(line[4:], "\n"))
		case strings.HasPrefix(line, "diff --git "):
			p.scan(false)
		case strings.HasPrefix(line, "@@ "):
			left = hunkLines(line)
		}
		if err != nil {
			return err
		}
	}
}

// add takes a line of the new version, with its sign.
func (p *pushScanner) add(line string) {
	l, at := line[1:], p.text.Len()
	if l == "" { // an empty line can come without its blank (diff.suppressBlankEmpty)
		l = line
	}
	l = readable(l)
	if p.text.WriteString(l); line[0] == '+' {
		p.cut = detect.CutPattern.FindString(l)
		if n := len(p.added); n > 0 && p.added[n-1][1] == at {
			p.added[n-1][1] = p.text.Len()
		} else {
			p.added = append(p.added, [2]int{at, p.text.Len()})
		}
	}
	if p.text.Len() > p.s.pushPart {
		p.scan(true)
	}
}

// scan searches what there is of the file. If more of it comes, that is read with
// the end of this.
func (p *pushScanner) scan(more bool) {
	part, lines := p.text.String(), p.added
	p.added = nil
	if p.text.Reset(); more {
		from := len(part) - min(len(part)/2, 64<<10)
		from += strings.IndexByte(part[from:], '\n') + 1
		p.text.WriteString(part[from:])
		for _, l := range lines {
			if l[1] > from {
				p.added = append(p.added, [2]int{max(l[0]-from, 0), l[1] - from})
			}
		}
	}
	if len(lines) == 0 {
		return
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(part[l[0]:l[1]])
	}
	sent, st := b.String(), p.s.cfg.Store
	if st != nil && p.marked == "" {
		for _, m := range standin.FindAll(st, sent) {
			held := sent[m.Start:m.End]
			if st.Registered(m.ID) && (strings.HasPrefix(held, "__redacted_") || standin.EmailForm(held) || standin.IsKey(sent, m)) {
				p.marked = p.file
			}
		}
	}
	profile := detect.ProfileDefault
	if p.s.secretFile(p.file) {
		profile = detect.ProfileSecretHeavy
	}
	found, err := p.s.scan(p.file, filepath.ToSlash(filepath.Join(p.repo, p.file)), part, lines, profile)
	if err != nil && p.failed == nil {
		p.failed = fmt.Errorf("%s can't be searched for secrets, so nothing is pushed: %w. Take it out of the commits", p.file, err)
	}
	for _, f := range found {
		if slices.Contains(secretTypes, f.Type) && !slices.ContainsFunc(p.found, func(x pushFinding) bool { return x.Value == f.Value }) {
			p.found = append(p.found, pushFinding{f, p.file})
		}
	}
	// The stand-ins of what is no email address read as real ones too.
	if st != nil && p.marked == "" && slices.ContainsFunc(standin.FindAll(st, sent), func(m marker.Match) bool {
		return m.Type == marker.IP || m.Type == marker.Hostname || m.Type == marker.JWT
	}) {
		p.marked = p.file
	}
}

// remoteHolds returns the lines of the values found that the remote's tree has, as
// last fetched: that of the branches pushed to (dsts), and of its default branch.
func (s *Server) remoteHolds(ctx context.Context, dir, remote string, dsts []string, found []pushFinding) []byte {
	var trees []string
	for _, d := range append(dsts, "refs/heads/HEAD") {
		ref := "refs/remotes/" + remote + "/" + strings.TrimPrefix(d, "refs/heads/")
		if strings.HasPrefix(d, "refs/heads/") && !slices.Contains(trees, ref) &&
			s.command(ctx, dir, []string{"rev-parse", "-q", "--verify", ref + "^{commit}"}).Run() == nil {
			trees = append(trees, ref)
		}
	}
	if len(trees) == 0 {
		return nil
	}
	var patterns strings.Builder
	for _, f := range found {
		patterns.WriteString(strings.TrimSpace(f.Value) + "\n")
	}
	held, _ := s.output(ctx, dir, patterns.String(), slices.Concat([]string{"grep", "-h", "-o", "-I", "-F", "-f", "-"}, trees)...) // exit 1: none
	return held
}

// pushHeld puts the values found before the user, but for those whose every line is
// in held, and those that the user has approved for host. It returns why the push
// waits, or that the user said no; nil if there is nothing to ask.
func (s *Server) pushHeld(found []pushFinding, host string, held []byte) error {
	isHeld := func(v string) bool {
		for _, l := range strings.Split(strings.TrimSpace(v), "\n") {
			if l = strings.TrimSpace(l); l != "" && !bytes.Contains(held, []byte(l)) {
				return false
			}
		}
		return true
	}
	var files []string
	denied := false
	for _, f := range found {
		if isHeld(f.Value) {
			continue
		}
		mk, err := s.cfg.Store.Register(f.Value, f.Type, store.Origin{Source: store.SourceFile, Ref: "git push", Rule: f.Rule, Guess: f.Guess, Unmatched: f.InPlace()})
		ms := marker.FindAll(mk)
		if err != nil || len(ms) != 1 {
			return errors.New("the proxy could not register a value of the push")
		}
		id := ms[0].ID
		if s.cfg.Store.Approved(id, host, pushPosition) {
			continue
		}
		if s.cfg.Store.Queue(store.Approval{ID: id, Host: host, Position: pushPosition, Reason: "a secret the remote does not hold yet, in a git push"}) {
			denied = true
		}
		s.cfg.Log.Warn("git push held", "marker_id", id, "type", string(f.Type), "rule", f.Rule)
		if !slices.Contains(files, f.file) {
			files = append(files, f.file)
		}
	}
	if len(files) == 0 {
		return nil
	}
	if denied {
		return fmt.Errorf("the push adds secrets the remote does not hold yet (in %s), and the user said no to it in the "+
			"proxy's console: take the values out of the commits", strings.Join(files, ", "))
	}
	return fmt.Errorf("the push adds secrets the remote does not hold yet (in %s). It waits for the user's approval in the "+
		"proxy's console; push again once it is given, or take the values out of the commits", strings.Join(files, ", "))
}
