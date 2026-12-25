package gitexec

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// remoteHost is the name of the test's git server: the one the certificate
// of an httptest server is for.
const remoteHost = "example.com"

// origin is a repository with a remote: a bare copy of it behind an HTTPS
// server that asks for a token, or behind an SSH server.
type origin struct {
	*projected
	bare    string
	token   string // what the HTTPS server asks for
	mu      sync.Mutex
	auths   []string // the passwords the HTTPS server was sent
	dialed  []string
	allowed bool
}

// newOrigin makes the repository, its remote "origin" at url, and the
// server. launch changes the configuration the server starts with.
func newOrigin(t *testing.T, url string, launch func(o *origin, cfg *Config)) *origin {
	t.Helper()
	return newOriginAhead(t, url, nil, launch)
}

// newOriginAhead is newOrigin with local files, committed before the
// sandbox starts, that the remote doesn't have.
func newOriginAhead(t *testing.T, url string, local map[string]string, launch func(o *origin, cfg *Config)) *origin {
	t.Helper()
	backend := ""
	if out, err := exec.Command("git", "--exec-path").Output(); err == nil {
		backend = filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	}
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git http-backend not installed")
	}
	o := &origin{token: testkit.GitHub(8101), allowed: true}
	secret := testkit.GitHub(8102)
	o.projected = newProjected(t, map[string]string{"deploy/app.env": "MODE=a\nGITHUB_TOKEN=" + secret + "\n", "README.md": "hello\n"},
		func(p *projected) {
			o.bare = filepath.Join(filepath.Dir(p.real), "srv", "repo.git")
			p.host("clone", "-q", "--bare", p.real, o.bare)
			p.host("remote", "add", "origin", url)
			p.host("update-ref", "refs/remotes/origin/main", "HEAD")
			p.host("-C", o.bare, "config", "http.receivepack", "true")
			if len(local) > 0 {
				for f, c := range local {
					p.write(p.real, f, c)
				}
				p.host("add", "-A")
				p.host("commit", "-q", "-m", "local")
			}
		})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, _ := r.BasicAuth()
		o.mu.Lock()
		o.auths = append(o.auths, pass)
		o.mu.Unlock()
		if pass != o.token {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		(&cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + filepath.Dir(o.bare), "GIT_HTTP_EXPORT_ALL=1",
			"PATH=" + os.Getenv("PATH")}}).ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cfg := o.s.cfg
	cfg.Store, cfg.Roots = o.st, roots
	cfg.Allowed = func(host string, port uint16) bool { return o.allowed && host == remoteHost }
	cfg.Dial = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		o.mu.Lock()
		o.dialed = append(o.dialed, host)
		o.mu.Unlock()
		return net.Dial("tcp", srv.Listener.Addr().String())
	}
	id := o.register(o.token)
	o.st.Bind(id, store.Binding{Host: remoteHost, Position: "auth", Ref: ".git-credentials"})
	if launch != nil {
		launch(o, &cfg)
	}
	o.s = New(cfg, o.s.engine)
	t.Cleanup(o.s.Close)
	return o
}

func (o *origin) register(value string) string {
	o.t.Helper()
	mk, err := o.st.Register(value, marker.Token, store.Origin{Source: store.SourceFile, Ref: "test"})
	if err != nil {
		o.t.Fatal(err)
	}
	return marker.FindAll(mk)[0].ID
}

// remoteGit runs git on the server's bare repository.
func (o *origin) remoteGit(args ...string) string {
	o.t.Helper()
	return o.host(append([]string{"-C", o.bare}, args...)...)
}

// run is the sandbox's git; the command may fail.
func (o *origin) run(args ...string) Reply { return o.s.git(o.t, o.proj, args...) }

const httpsRemote = "https://" + remoteHost + "/repo.git"

// A remote the repository had at the start is fetched from and pushed to,
// with the token the store has bound to its host; git never holds it.
func TestRemotePinnedPushAndFetch(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	o.write(o.proj, "README.md", "hello from the sandbox\n")
	o.git("commit", "-am", "greeting")
	r := o.git("push", "origin", "main")
	if !strings.Contains(r.Stderr, "To "+httpsRemote) || strings.Contains(r.Stderr, "127.0.0.1") {
		t.Errorf("push names the remote by another URL: %q", r.Stderr)
	}
	testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "push output", o.token)
	if got, want := o.remoteGit("rev-parse", "main"), o.host("rev-parse", "HEAD"); got != want {
		t.Fatalf("the remote's main is %s, the commit is %s", got, want)
	}
	if o.auths[0] != "" || o.auths[len(o.auths)-1] != o.token {
		t.Errorf("the token goes after the server asked: %q", o.auths)
	}
	if o.dialed[0] != remoteHost {
		t.Errorf("dialed %q", o.dialed)
	}
	if r := o.git("fetch"); r.Stdout != "" {
		t.Errorf("fetch: %+v", r)
	}
	o.git("ls-remote", "--heads", "origin")
	if r := o.git("status", "-sb"); !strings.Contains(r.Stdout, "## main") {
		t.Errorf("status: %+v", r)
	}
}

// What a pull brings into the working tree reaches the sandbox redacted.
func TestRemotePullReprojects(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	theirs := testkit.GitHub(8103)
	other := filepath.Join(filepath.Dir(o.real), "other")
	o.host("clone", "-q", o.bare, other)
	o.write(other, "deploy/prod.env", "GITHUB_TOKEN="+theirs+"\n")
	o.host("-C", other, "add", "-A")
	o.host("-C", other, "commit", "-q", "-m", "prod")
	o.host("-C", other, "push", "-q", "origin", "main")

	r := o.git("pull", "--ff-only", "origin", "main")
	testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "pull output", theirs)
	if got := o.read(o.real, "deploy/prod.env"); got != "GITHUB_TOKEN="+theirs+"\n" {
		t.Fatalf("the real file: %q", got)
	}
	seen := o.read(o.proj, "deploy/prod.env")
	testkit.AssertNoLeak(t, seen, "the projection", theirs)
	if !strings.HasPrefix(seen, "GITHUB_TOKEN=__redacted_") {
		t.Fatalf("the projection: %q", seen)
	}
}

// Only the remotes of the start: none is added from the sandbox, a URL is
// no remote, and once the host's configuration has another, none is reached.
func TestRemoteNewRemoteRefused(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	for _, args := range [][]string{
		{"remote", "add", "evil", httpsRemote}, {"remote", "set-url", "origin", "https://evil.example/x.git"},
		{"fetch", "evil"}, {"push", "upstream", "main"}, {"fetch", "https://evil.example/x.git"}, {"pull", o.bare},
	} {
		if r := o.run(args...); r.Code != refused {
			t.Errorf("git %v: %+v", args, r)
		}
	}
	o.git("fetch", "origin")
	n := len(o.dialed)
	o.host("remote", "add", "evil", "https://"+remoteHost+"/evil.git")
	for _, args := range [][]string{{"fetch", "evil"}, {"fetch", "origin"}, {"fetch", "--all"}, {"push", "origin", "main"}, {"pull"}} {
		if r := o.run(args...); r.Code != refused || !strings.Contains(r.Stderr, "changed since the sandbox started") {
			t.Errorf("git %v after a remote was added: %+v", args, r)
		}
	}
	o.host("remote", "remove", "evil")
	o.host("remote", "set-url", "origin", "https://"+remoteHost+"/other.git")
	if r := o.run("fetch", "origin"); r.Code != refused {
		t.Errorf("fetch after the remote's URL changed: %+v", r)
	}
	if len(o.dialed) != n {
		t.Errorf("a connection was made: %q", o.dialed[n:])
	}
	// Local commands go on.
	o.git("status", "--short")
}

// A host outside the allowlist is not reached.
func TestRemoteHostNotAllowed(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	o.allowed = false
	r := o.run("fetch", "origin")
	if r.Code == 0 || !strings.Contains(r.Stderr, "not in the policy's allowlist") || len(o.dialed) != 0 {
		t.Fatalf("fetch: %+v, dialed %q", r, o.dialed)
	}
}

// A commit that holds a cut in place of the text only the file it was cut
// from holds is not pushed: a file the sandbox copied has it. The file
// itself is, and one that git renamed.
func TestRemotePushCutRefused(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	key := testkit.PrivateKey("RSA", testkit.Entropy(9000, 8105))
	o.write(o.real, "keys.py", "KEY = \"\"\""+key+"\"\"\"\n")
	o.host("add", "keys.py")
	o.host("commit", "-q", "-m", "keys")
	o.host("push", "-q", o.bare, "HEAD:main")
	o.host("update-ref", "refs/remotes/origin/main", "HEAD")
	o.git("status")
	seen := o.read(o.proj, "keys.py")
	if strings.Contains(seen, key[100:140]) || !strings.Contains(seen, "__redacted_cut__") {
		t.Fatalf("no cut in the projection: %.200q", seen)
	}
	o.write(o.proj, "copy.py", seen)
	o.git("add", "-A")
	o.git("commit", "-m", "copy")
	before := o.remoteGit("rev-parse", "main")
	r := o.run("push", "origin", "main")
	if r.Code != refused || !strings.Contains(r.Stderr, "__redacted_cut__") || !strings.Contains(r.Stderr, "copy.py") {
		t.Errorf("push of a cut: %+v", r)
	}
	if got := o.remoteGit("rev-parse", "main"); got != before {
		t.Errorf("the remote moved to %s", got)
	}
	o.git("reset", "--hard", "origin/main")
	o.git("mv", "keys.py", "tests.py")
	o.write(o.proj, "README.md", "A redaction reads __redacted_cut__ or so.\n") // no cut
	o.git("commit", "-am", "renamed")
	o.git("push", "origin", "main")
	if got := o.remoteGit("show", "main:tests.py"); !strings.Contains(got, key) {
		t.Errorf("the remote has %d bytes: %.200q", len(got), got)
	}
}

// A guess takes a name in the code for a secret (docs/live-projects.md), in a
// push too. That it does teaches the store nothing: the code stays code.
func TestRemotePushOfCode(t *testing.T) {
	code := "auth = cf_auth_type;\n" // pgbouncer/pgbouncer
	o := newOriginAhead(t, httpsRemote, map[string]string{"client.c": code}, nil)
	r := o.run("push", "origin", "main")
	testkit.Check(t, testkit.FalsePositive, r.Code == 0, "the push of code waits for the user: %+v", r)
	o.write(o.proj, "b.c", "x = 1;\n")
	o.git("add", "-A")
	if got := o.read(o.proj, "client.c"); got != code {
		t.Errorf("client.c after the push: %q", got)
	}
}

// A push that adds a secret the remote does not hold waits for the user; a
// value the remote holds already goes without a question.
func TestRemotePushSecretNeedsApproval(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	// The token the remote has, in one more file: the sandbox writes its marker.
	mark := strings.TrimPrefix(strings.Split(o.read(o.proj, "deploy/app.env"), "\n")[1], "GITHUB_TOKEN=")
	o.write(o.proj, "deploy/mirror.env", "MIRROR_TOKEN="+mark+"\n")
	o.git("add", "-A")
	o.git("commit", "-m", "mirror")
	o.git("push", "origin", "main")
	if len(o.st.Pending()) != 0 {
		t.Fatalf("a value the remote holds was held: %+v", o.st.Pending())
	}
	// A new one.
	fresh := testkit.GitHub(8104)
	o.write(o.proj, ".env", "API_TOKEN="+fresh+"\n")
	o.git("add", ".env")
	o.git("commit", "-m", "settings")
	// A later commit that takes it out again doesn't take it out of the history.
	o.write(o.proj, ".env", "API_TOKEN=\n")
	o.git("commit", "-am", "empty")
	before := o.remoteGit("rev-parse", "main")
	if r := o.run("push", "-q", "origin", "main"); r.Code != refused {
		t.Fatalf("a quiet push of a new secret: %+v", r)
	}
	r := o.run("push", "origin", "main")
	if r.Code != refused || !strings.Contains(r.Stderr, "approval") || !strings.Contains(r.Stderr, ".env") {
		t.Fatalf("push of a new secret: %+v", r)
	}
	testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "push output", fresh)
	if got := o.remoteGit("rev-parse", "main"); got != before {
		t.Fatalf("the remote moved to %s", got)
	}
	pend := o.st.Pending()
	if len(pend) != 1 || pend[0].Host != remoteHost || pend[0].Position != pushPosition || pend[0].ID != o.register(fresh) {
		t.Fatalf("pending: %+v", pend)
	}
	if r := o.run("push", "origin", "main"); r.Code != refused || len(o.st.Pending()) != 1 {
		t.Fatalf("pushed before the approval: %+v", r)
	}
	// A no holds: the agent hears whose word it is, and nobody is asked again.
	if _, err := o.st.DecideNumber(pend[0].N, false); err != nil {
		t.Fatal(err)
	}
	if r := o.run("push", "origin", "main"); r.Code != refused || !strings.Contains(r.Stderr, "the user said no to it") || !strings.Contains(r.Stderr, ".env") || len(o.st.Pending()) != 0 {
		t.Fatalf("after a no: %+v, pending %+v", r, o.st.Pending())
	}
	if _, err := o.st.DecideNumber(pend[0].N, true); err != nil {
		t.Fatal(err)
	}
	o.git("push", "origin", "main")
	if got, want := o.remoteGit("rev-parse", "main"), o.host("rev-parse", "HEAD"); got != want {
		t.Fatalf("the remote's main is %s, the commit is %s", got, want)
	}
}

// A commit that holds a marker in place of its value is not pushed, nor one
// that holds the stand-in of an email address, a person's or a setting's, or of a key.
func TestRemotePushMarkerRefused(t *testing.T) {
	for _, value := range []string{"", "alice.smith@acme-tools.io", "MAIL_FROM=noreply@acme-tools.io",
		"JWT_SECRET=" + testkit.Entropy(32, 8111), "APP_KEY=base64:" + base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(32, 8112)))} {
		o := newOrigin(t, httpsRemote, nil)
		mark := strings.TrimPrefix(strings.Split(o.read(o.proj, "deploy/app.env"), "\n")[1], "GITHUB_TOKEN=")
		if value != "" {
			// Of a response: no file holds it, so none gets the value back.
			res, err := o.s.engine.Redact(value, detect.ProfileSecretHeavy, store.Origin{Source: store.SourceResponse, Ref: "crm.test"})
			if err != nil || !strings.HasSuffix(res.Text, "@"+standin.EmailDomain) && (testkit.Markers(res.Text) != 0 || res.Text == value) {
				t.Fatalf("%s: %q %v, want a stand-in", value, res.Text, err)
			}
			mark = res.Text
		}
		// As the host would have committed it: the real file holds the marker.
		o.write(o.real, "notes.txt", "use "+mark+" here\n")
		o.host("add", "notes.txt")
		o.host("commit", "-q", "-m", "notes")
		before := o.remoteGit("rev-parse", "main")
		if r := o.run("push", "origin", "main"); r.Code != refused || !strings.Contains(r.Stderr, "marker") || !strings.Contains(r.Stderr, "notes.txt") {
			t.Errorf("%s: push: %+v", mark, r)
		}
		if got := o.remoteGit("rev-parse", "main"); got != before {
			t.Errorf("%s: the remote moved to %s", mark, got)
		}
	}
}

// Nothing the repository's configuration names runs on the way to a remote.
func TestRemoteRunsNoConfiguredProgram(t *testing.T) {
	var ran string
	o := newOrigin(t, httpsRemote, func(o *origin, cfg *Config) {
		ran = filepath.Join(filepath.Dir(o.real), "ran")
		o.host("config", "credential.helper", "!touch "+ran+"; echo password=x; :")
		o.host("config", "credential.https://"+remoteHost+".helper", "!touch "+ran+"; :")
		o.host("config", "core.askPass", ran+".sh")
		o.host("config", "core.sshCommand", "touch "+ran+";")
		o.host("config", "core.gitProxy", "touch "+ran+";")
		os.WriteFile(ran+".sh", []byte("#!/bin/sh\ntouch "+ran+"\n"), 0o755)
		o.token = "another" // the server refuses the one the proxy has
	})
	r := o.run("fetch", "origin")
	if r.Code == 0 || !strings.Contains(r.Stderr, "asks for a credential") {
		t.Fatalf("fetch: %+v", r)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("a program of the configuration ran")
	}
}

// The stand-in of an IP address, a host name or a JWT stops a push too: the
// remote would get a wrong address that looks right. Only what this store
// made counts. A repository's own text of that form goes, as the tests of
// programs that block 198.18.0.0/15 have it.
func TestRemotePushStandinRefused(t *testing.T) {
	jwt := testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"aud":"billing","exp":1900000000}`, testkit.Entropy(43, 8105))
	for _, value := range []string{"10.4.7.2", "fd00:12::7", "db-1.corp.internal", jwt, "", "1.3.6.1.10.4.7.9.443", `<path d="M10.4.7.9"/>`} {
		o := newOrigin(t, httpsRemote, nil)
		res, err := o.s.engine.Redact("seen at 10.4.7.9 "+value, detect.ProfileDefault, store.Origin{Source: store.SourceResponse, Ref: "api.test"})
		if err != nil || testkit.Markers(res.Text) != 0 {
			t.Fatalf("%q %v, want stand-ins", res.Text, err)
		}
		_, text, _ := strings.Cut(strings.TrimPrefix(res.Text, "seen at "), " ")
		if value == "" {
			text = "198.19.255.255 2001:db8::7 h0123456789abcdef" + standin.HostSuffix
		}
		o.write(o.real, "notes.txt", text+"\n")
		o.host("add", "notes.txt")
		o.host("commit", "-q", "-m", "notes")
		before := o.remoteGit("rev-parse", "main")
		r := o.run("push", "origin", "main")
		moved := o.remoteGit("rev-parse", "main") != before
		if own := value == ""; own != (r.Code == 0) || own != moved || !own && !strings.Contains(r.Stderr, "notes.txt") {
			t.Errorf("%q for %q: the remote moved: %v, push: %+v", text, value, moved, r)
		}
	}
}

// A clone into the workspace: the files arrive redacted, its .git stays
// on the real side.
func TestRemoteClone(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	secret := strings.TrimPrefix(strings.Split(o.read(o.real, "deploy/app.env"), "\n")[1], "GITHUB_TOKEN=")
	r := o.git("clone", "-q", "https://"+remoteHost+"/repo.git", "vendor/lib")
	testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "clone output", secret, o.token)
	if got := o.read(o.real, "vendor/lib/deploy/app.env"); !strings.Contains(got, secret) {
		t.Fatalf("the real clone: %q", got)
	}
	seen := o.read(o.proj, "vendor/lib/deploy/app.env")
	testkit.AssertNoLeak(t, seen, "the projection", secret)
	if _, err := os.Stat(filepath.Join(o.proj, "vendor/lib/.git")); err == nil {
		t.Fatal("the clone's .git is in the projection")
	}
	if got := strings.TrimSpace(o.host("-C", "vendor/lib", "config", "remote.origin.url")); got != httpsRemote {
		t.Fatalf("the clone's remote: %q", got)
	}
	if hooks, _ := os.ReadDir(filepath.Join(o.real, "vendor/lib/.git/hooks")); len(hooks) != 0 {
		t.Fatalf("the clone has hooks: %v", hooks)
	}
	// CMake and Composer say where from the root on.
	if r := o.git("-C", "deploy", "clone", "-q", httpsRemote, filepath.Join(o.proj, "third_party/lib")); r != (Reply{}) {
		t.Errorf("a clone into an absolute path: %+v", r)
	}
	if got := strings.TrimSpace(o.host("-C", "third_party/lib", "config", "remote.origin.url")); got != httpsRemote {
		t.Errorf("the remote of the clone in an absolute path: %q", got)
	}
	// What the policy doesn't name the proxy doesn't reach: the sandbox's git can try, by
	// the gateway and without a key.
	dialed := len(o.dialed)
	if r := o.run("clone", "https://evil.example/x.git"); !r.Own || r.Code != 0 || len(o.dialed) != dialed {
		t.Errorf("a clone from a host that isn't in the policy: %+v, reached: %q", r, o.dialed[dialed:])
	}
	os.Symlink(".git", filepath.Join(o.real, "link"))
	for _, args := range [][]string{{"clone", o.bare, "x"}, {"clone", "file://" + o.bare, "x"},
		// Never into a .git: a file there can be a hook of the host's git.
		{"clone", httpsRemote, ".git/hooks/x"}, {"clone", httpsRemote, ".GIT/x"}, {"clone", httpsRemote, "link/x"},
		{"clone", httpsRemote, "vendor/lib/.git/x"}, {"-C", ".git", "clone", httpsRemote, "x"}, {"-C", ".git", "clone", httpsRemote}} {
		if r := o.run(args...); r.Code == 0 {
			t.Errorf("git %v: %+v", args, r)
		}
	}
	if _, err := os.Stat(filepath.Join(o.real, ".git", "x")); err == nil {
		t.Error("a clone went into .git")
	}
}

// sshServer serves git over SSH for the repositories under root: one host
// key, one authorized key.
func sshServer(t *testing.T, root string, authorized ssh.PublicKey) (net.Listener, ssh.Signer) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewSignerFromKey(key)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) != string(authorized.Marshal()) {
			return nil, io.EOF
		}
		return nil, nil
	}}
	cfg.AddHostKey(hostKey)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		_, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, rq, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				defer ch.Close()
				for r := range rq {
					if r.Type != "exec" {
						r.Reply(r.Type == "env", nil)
						continue
					}
					var e struct{ Cmd string }
					ssh.Unmarshal(r.Payload, &e)
					service, path, _ := strings.Cut(e.Cmd, " ")
					cmd := exec.Command("git", strings.TrimPrefix(service, "git-"), filepath.Join(root, strings.Trim(path, "'")))
					in, _ := cmd.StdinPipe()
					cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
					r.Reply(true, nil)
					go io.Copy(in, ch)
					code := 0
					if cmd.Run() != nil {
						code = 1
					}
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{uint32(code)}))
					return
				}
			}()
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l, hostKey
}

// An SSH remote: the proxy's key signs, the host's key is checked against
// the known_hosts file, and git runs no ssh.
func TestRemoteSSH(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	client, _ := ssh.NewSignerFromKey(key)
	var other ssh.Signer
	known := ""
	o := newOrigin(t, "git@"+remoteHost+":repo.git", func(o *origin, cfg *Config) {
		l, hostKey := sshServer(t, filepath.Dir(o.bare), client.PublicKey())
		_, other = sshServer(t, filepath.Dir(o.bare), client.PublicKey())
		known = filepath.Join(filepath.Dir(o.real), "known_hosts")
		os.WriteFile(known, []byte(knownhosts.Line([]string{remoteHost}, hostKey.PublicKey())+"\n"), 0o644)
		cfg.SSHKeys, cfg.KnownHosts = []ssh.Signer{client}, known
		cfg.Dial = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
			if host != remoteHost || port != 22 {
				t.Errorf("dialed %s:%d", host, port)
			}
			return net.Dial("tcp", l.Addr().String())
		}
		cfg.DialVerified = noDial(t, "SSH, whose server shows no certificate,")
	})
	o.write(o.proj, "README.md", "over ssh\n")
	o.git("commit", "-am", "ssh")
	r := o.git("push", "origin", "main")
	if strings.Contains(r.Stderr, "127.0.0.1") {
		t.Errorf("push: %q", r.Stderr)
	}
	if got, want := o.remoteGit("rev-parse", "main"), o.host("rev-parse", "HEAD"); got != want {
		t.Fatalf("the remote's main is %s, the commit is %s", got, want)
	}
	o.git("fetch", "origin")
	o.git("pull", "--rebase", "origin", "main")
	// Another key for the host: not this host.
	os.WriteFile(known, []byte(knownhosts.Line([]string{remoteHost}, other.PublicKey())+"\n"), 0o644)
	if r := o.run("fetch", "origin"); r.Code == 0 || !strings.Contains(r.Stderr, "known_hosts") {
		t.Fatalf("fetch from a host with another key: %+v", r)
	}
	os.WriteFile(known, []byte(knownhosts.Line([]string{"elsewhere.example"}, other.PublicKey())+"\n"), 0o644)
	if r := o.run("fetch", "origin"); r.Code == 0 || !strings.Contains(r.Stderr, "no key for this host") {
		t.Fatalf("fetch from a host the file doesn't know: %+v", r)
	}
}

// noDial is a way out that what is not to take.
func noDial(t *testing.T, what string) func(context.Context, string, uint16) (net.Conn, error) {
	return func(_ context.Context, host string, _ uint16) (net.Conn, error) {
		t.Errorf("%s went the wrong way out, to %s", what, host)
		return nil, errors.New("not this way")
	}
}

// An HTTPS remote takes the way out for verified connections, which may
// lead through the network's proxy; one in clear doesn't.
func TestRemoteWaysOut(t *testing.T) {
	o := newOrigin(t, httpsRemote, func(_ *origin, cfg *Config) {
		cfg.DialVerified, cfg.Dial = cfg.Dial, noDial(t, "HTTPS")
	})
	if r := o.run("ls-remote", "origin"); r.Code != 0 || !strings.Contains(r.Stdout, "refs/heads/main") {
		t.Errorf("over HTTPS: %+v", r)
	}
	var dialed []uint16
	o = newOrigin(t, "http://"+remoteHost+"/repo.git", func(_ *origin, cfg *Config) {
		cfg.Dial = func(_ context.Context, _ string, port uint16) (net.Conn, error) {
			dialed = append(dialed, port)
			return nil, errors.New("nobody there")
		}
		cfg.DialVerified = noDial(t, "HTTP in clear")
	})
	if r := o.run("ls-remote", "origin"); r.Code == 0 || len(dialed) == 0 || dialed[0] != 80 {
		t.Errorf("in clear: %+v, dialed %v", r, dialed)
	}
}

// Git in a clone inside the workspace is that clone's git, not the
// workspace's: its history, its index, its remotes as the clone made them.
func TestRemoteNestedRepository(t *testing.T) {
	o := newOrigin(t, httpsRemote, nil)
	o.host("commit", "-q", "--allow-empty", "-m", "only in the workspace")
	o.git("clone", "-q", httpsRemote, "vendor/lib")
	lib := filepath.Join(o.proj, "vendor/lib")
	in := func(args ...string) Reply { return o.s.git(t, lib, args...) }
	if r := in("rev-parse", "--show-toplevel"); r.Stdout != lib+"\n" {
		t.Fatalf("the top of the clone: %+v", r)
	}
	if r := in("log", "--format=%s"); r.Stdout != "init\n" {
		t.Fatalf("the clone's log: %+v", r)
	}
	o.write(o.proj, "vendor/lib/README.md", "hello from the clone\n")
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", "in the clone"}, {"push", "-q", "origin", "main"}, {"fetch", "origin"}} {
		if r := in(args...); r.Code != 0 {
			t.Fatalf("git %v in the clone: %+v", args, r)
		}
	}
	if got := o.remoteGit("log", "-1", "--format=%an %s", "main"); got != "Agent Smith in the clone\n" {
		t.Fatalf("the remote after the push from the clone: %q", got)
	}
	if got := o.host("log", "-1", "--format=%s"); got != "only in the workspace\n" {
		t.Fatalf("the workspace's own history: %q", got)
	}
	// From a directory of the clone, and by -C from the workspace.
	if r := o.s.git(t, filepath.Join(lib, "deploy"), "log", "-1", "--format=%s"); r.Stdout != "in the clone\n" {
		t.Fatalf("in a directory of the clone: %+v", r)
	}
	if r := o.git("-C", "vendor/lib", "status", "--short"); r.Stdout != "" {
		t.Fatalf("-C into the clone: %+v", r)
	}
	if r := o.git("status", "--short"); !strings.Contains(r.Stdout, "?? vendor/") {
		t.Fatalf("the workspace's status: %+v", r)
	}
	// The clone's remotes are held to what its first command found.
	if r := in("fetch", "upstream"); r.Code != refused {
		t.Fatalf("a remote the clone does not have: %+v", r)
	}
	o.host("-C", "vendor/lib", "remote", "set-url", "origin", "https://"+remoteHost+"/other.git")
	if r := in("fetch", "origin"); r.Code != refused || !strings.Contains(r.Stderr, "remotes changed") {
		t.Fatalf("a fetch after the clone's remote changed: %+v", r)
	}
	if r := o.git("fetch", "origin"); r.Code != 0 {
		t.Fatalf("the workspace's own remote: %+v", r)
	}
}

// A token or a password with signs has them in escapes in .git-credentials, and goes to the
// server without them.
func TestPasswordOfAURL(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	mk, err := st.Register("Zq7%2FkP2m%21x", marker.Password, store.Origin{Source: store.SourceFile, Ref: ".git-credentials", Rule: "url-password"})
	if err != nil {
		t.Fatal(err)
	}
	st.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: remoteHost, Position: "auth", Ref: ".git-credentials"})
	s := New(Config{WorkTree: t.TempDir(), Store: st, Log: slog.New(slog.DiscardHandler)}, detect.New(st, detect.Config{}))
	if got := s.credentials(target{host: remoteHost, user: "bot"}); len(got) != 1 || got[0] != [2]string{"bot", "Zq7/kP2m!x"} {
		t.Errorf("the server gets %q", got)
	}
}

// The same password in .env, as it is, is one with it: the server is asked once, and no
// other server gets either.
func TestPasswordOfAURLAndOfAFile(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	eng := detect.New(st, detect.Config{})
	pw := testkit.Entropy(9, 8401) + "/" + testkit.Entropy(8, 8402) + "!x"
	if _, err := eng.RedactFile("app.yml", "git:\n  password: "+pw+"\n  url: https://bot:"+url.QueryEscape(pw)+"@"+remoteHost+"/shop.git\n",
		detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "app.yml"}); err != nil {
		t.Fatal(err)
	}
	e, _ := st.Find(pw)
	st.Bind(e.ID, store.Binding{Host: remoteHost, Position: "auth", Ref: "app.yml"})
	s := New(Config{WorkTree: t.TempDir(), Store: st, Log: slog.New(slog.DiscardHandler)}, eng)
	if got := s.credentials(target{host: remoteHost, user: "bot"}); len(got) != 1 || got[0] != [2]string{"bot", pw} {
		t.Errorf("the server gets %q", got)
	}
	if got := s.credentials(target{host: "git.evil.com", user: "bot"}); len(got) != 0 {
		t.Errorf("another server gets %q", got)
	}
}
