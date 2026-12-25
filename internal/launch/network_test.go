package launch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/ca"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/netutil"
	"redactproxy/internal/testkit"
)

// company is a network with a CA of its own and a server that stands for the
// model's, which shows a certificate of that CA, as behind a proxy that
// opens every connection.
type company struct {
	ca    *ca.CA
	model *httptest.Server
	proxy *testkit.NetProxy
	login string
}

func newCompany(t *testing.T) *company {
	t.Helper()
	own := caDirs
	caDirs = nil // this computer's
	t.Cleanup(func() { caDirs = own })
	c := &company{login: "me:" + testkit.Entropy(14, 9)}
	var err error
	if c.ca, err = ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca.bin"), bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatal(err)
	}
	leaf, err := c.ca.Leaf("api.anthropic.com")
	if err != nil {
		t.Fatal(err)
	}
	c.model = httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	c.model.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	c.model.StartTLS()
	t.Cleanup(c.model.Close)
	c.proxy = testkit.StartNetProxy(t, map[string]string{"api.anthropic.com": c.model.Listener.Addr().String()}, c.login)
	return c
}

// env is an environment in this network.
func (c *company) env(more ...string) func(string) string {
	vars := map[string]string{"ANTHROPIC_API_KEY": "a-key", "HTTPS_PROXY": strings.Replace(c.proxy.URL, "http://", "http://"+c.login+"@", 1)}
	for _, kv := range more {
		k, v, _ := strings.Cut(kv, "=")
		vars[k] = v
	}
	return func(k string) string { return vars[k] }
}

func readHost(t *testing.T, getenv func(string) string, try bool, state string) (*hostNetwork, string) {
	t.Helper()
	nw, err := Deps{Getenv: getenv, TryModel: try}.hostNetwork(context.Background(), state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nw.close)
	var log strings.Builder
	nw.tell(&log)
	return nw, log.String()
}

// given are the CA certificates the proxy's container gets.
func given(state string) string {
	b, _ := os.ReadFile(filepath.Join(state, networkCA))
	return string(b)
}

// Whatever file names a CA for this computer's programs, and whatever its
// owner added to the system's, the proxy trusts too; of a file it takes the
// certificates only.
func TestHostCAs(t *testing.T) {
	c, state, dir := newCompany(t), t.TempDir(), t.TempDir()
	block, _ := pem.Decode(c.ca.CertPEM())
	key := testkit.PrivateKey("RSA ", testkit.Entropy(64, 11))
	write(t, dir+"/named.pem", "# the company's\n"+string(c.ca.CertPEM())+key+string(c.ca.CertPEM()))
	write(t, dir+"/key.pem", key)
	write(t, dir+"/system/more/company.crt", string(block.Bytes)) // DER
	write(t, dir+"/system/README", "add them here\n")
	for _, k := range []struct {
		name string
		env  string
		dirs []string
		want int // certificates
		said string
	}{
		{name: "nothing"},
		{name: "named", env: "NODE_EXTRA_CA_CERTS=" + dir + "/named.pem", want: 1},
		{name: "added to the system's", dirs: []string{dir + "/system"}, want: 1},
		{name: "both", env: "SSL_CERT_FILE=" + dir + "/named.pem", dirs: []string{"/missing", dir + "/system"}, want: 1},
		{name: "a file without one", env: "CURL_CA_BUNDLE=" + dir + "/key.pem", said: "warning: the CA file that CURL_CA_BUNDLE names can't be used: " + dir + "/key.pem holds no certificate"},
		{name: "no file", env: "REQUESTS_CA_BUNDLE=" + dir + "/missing", said: "warning: the CA file that REQUESTS_CA_BUNDLE names can't be used: open " + dir + "/missing"},
	} {
		caDirs = k.dirs
		name, value, _ := strings.Cut(k.env, "=")
		nw, said := readHost(t, func(v string) string {
			if v == name {
				return value
			}
			return ""
		}, false, state)
		got := given(state)
		if n := strings.Count(got, "BEGIN CERTIFICATE"); n != k.want || nw.CA != (n > 0) || strings.Contains(got, "PRIVATE") || strings.Contains(got, "#") {
			t.Errorf("%s: %d certificates, want %d (%v):\n%s", k.name, n, k.want, nw.CA, got)
		}
		if nw.Proxy != "" || !strings.HasPrefix(said, k.said) || k.said == "" && said != "" {
			t.Errorf("%s: proxy %q, said %q", k.name, nw.Proxy, said)
		}
	}
}

// The network's proxy goes to the container with its password, which
// nothing shows. One that listens on this computer only is reached through
// a socket for as long as the launcher runs.
func TestHostProxy(t *testing.T) {
	c, state := newCompany(t), t.TempDir()
	nw, said := readHost(t, c.env("NO_PROXY=corp.example"), false, state)
	addr := c.proxy.Listener.Addr().String()
	if !strings.Contains(said, addr) || strings.Contains(said, c.login) {
		t.Errorf("said %q", said)
	}
	var s netproxy.Settings
	if err := json.Unmarshal([]byte(nw.Proxy), &s); err != nil || s.NoProxy != "corp.example" || !strings.Contains(s.URL, c.login) || s.Socket != "/var/lib/redactproxy/network.sock" {
		t.Fatalf("the container gets %+v, %v", s, err)
	}
	// As the container: it has the state directory at stateMount.
	s.Socket = strings.Replace(s.Socket, stateMount, state, 1)
	p, err := netproxy.New(s, (&net.Dialer{}).DialContext, nil)
	if err != nil {
		t.Fatal(err)
	}
	reach := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		conn, err := p.DialContext(ctx, "tcp", "api.anthropic.com:443")
		if err != nil {
			return err
		}
		defer conn.Close()
		roots := (&caList{}).pool()
		roots.AppendCertsFromPEM(c.ca.CertPEM())
		return tls.Client(conn, &tls.Config{ServerName: "api.anthropic.com", RootCAs: roots}).HandshakeContext(ctx)
	}
	if err := reach(); err != nil {
		t.Errorf("through the socket: %v", err)
	}
	if fi, err := os.Stat(s.Socket); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the socket: %v, %v", fi, err)
	}
	nw.close()
	if err := reach(); err == nil {
		t.Error("the socket is open after the launch")
	}
	// Left over by a launcher that was killed: made anew.
	write(t, s.Socket, "")
	readHost(t, c.env(), false, state)
	if err := reach(); err != nil {
		t.Errorf("after a launch that was cut off: %v", err)
	}

	nw, _ = readHost(t, c.env("HTTPS_PROXY=http://proxy.corp.example:3128"), false, state)
	if want := `{"https_proxy":"http://proxy.corp.example:3128"}`; nw.Proxy != want || nw.relay != nil {
		t.Errorf("a proxy elsewhere: %s, want %s", nw.Proxy, want)
	}
	_, err = Deps{Getenv: c.env("HTTPS_PROXY=socks5://" + c.login + "@proxy.corp.example:1080")}.hostNetwork(context.Background(), state)
	if err == nil || strings.Contains(err.Error(), c.login) {
		t.Errorf("a proxy of another kind: %v", err)
	}
}

// A network that stands between the user and the model is explained at the
// start, each case with what helps.
func TestTryModel(t *testing.T) {
	c, state := newCompany(t), t.TempDir()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	write(t, ca, string(c.ca.CertPEM()))
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	for _, k := range []struct {
		name string
		env  []string
		want []string // in the warning; none: no warning
	}{
		{"the CA is named", []string{"NODE_EXTRA_CA_CERTS=" + ca}, nil},
		{"nobody names the CA", nil, []string{"api.anthropic.com", "opens the encrypted connection", "NODE_EXTRA_CA_CERTS=/path/to/that/file redactproxy"}},
		{"no password", []string{"HTTPS_PROXY=" + c.proxy.URL}, []string{"api.anthropic.com", "407", "NAME:PASSWORD"}},
		{"no proxy there", []string{"HTTPS_PROXY=http://" + gone.Addr().String()}, []string{"can't be reached", "HTTPS_PROXY= redactproxy"}},
		{"no key", []string{"ANTHROPIC_API_KEY="}, nil},
	} {
		_, said := readHost(t, c.env(k.env...), true, state)
		_, warning, _ := strings.Cut(said, "warning: ")
		for _, w := range k.want {
			if !strings.Contains(warning, w) {
				t.Errorf("%s: said %q, without %q", k.name, said, w)
			}
		}
		if len(k.want) == 0 && warning != "" || strings.Contains(said, c.login) {
			t.Errorf("%s: said %q", k.name, said)
		}
	}
	asked := len(c.proxy.Asked())
	if readHost(t, c.env(), false, state); len(c.proxy.Asked()) != asked {
		t.Error("the model was tried though nobody wanted it")
	}
}

// Each system says in its own way that it doesn't know who signed a certificate.
// macOS does it without a type, and the user wasn't told what to do.
func TestUnknownCA(t *testing.T) {
	mac := func(why string) error { return errors.New("x509: “api.anthropic.com” certificate " + why) }
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"Go's own check", x509.UnknownAuthorityError{}, true},
		{"macOS, the CA isn't sent along", mac("is not trusted"), true},
		{"macOS, one that runs for years, as companies make them", mac("is not standards compliant"), true},
		{"another host's", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "api.anthropic.com"}, false},
		{"run out, or this computer's clock is wrong", x509.CertificateInvalidError{Reason: x509.Expired}, false},
	} {
		if got := unknownCA(fmt.Errorf("dial: %w", &tls.CertificateVerificationError{Err: c.err})); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if unknownCA(io.ErrUnexpectedEOF) || unknownCA(tls.AlertError(40)) {
		t.Error("a connection that ended for another reason")
	}
}

// A CA this computer trusts, from a place the launcher doesn't read, is
// found with the connection to the model. Go reads the system's CAs once in
// a process, so the test runs itself again.
//
// On a Mac that place is the keychain, which no test may change, and Go doesn't
// look at SSL_CERT_FILE: the CA in there isn't known, and the user is told so.
func TestCAOfTheSystem(t *testing.T) {
	if os.Getenv("REDACTPROXY_TEST_SYSTEM_CA") == "" {
		c := newCompany(t)
		ca := filepath.Join(t.TempDir(), "ca.pem")
		write(t, ca, string(c.ca.CertPEM()))
		cmd := exec.Command(os.Args[0], "-test.run=^TestCAOfTheSystem$", "-test.v")
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+ca, "SSL_CERT_DIR=/missing", "REDACTPROXY_TEST_SYSTEM_CA="+c.env()("HTTPS_PROXY"))
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	caDirs = nil
	state := t.TempDir()
	getenv := func(k string) string {
		return map[string]string{"ANTHROPIC_API_KEY": "a-key", "HTTPS_PROXY": os.Getenv("REDACTPROXY_TEST_SYSTEM_CA")}[k]
	}
	nw, said := readHost(t, getenv, true, state)
	want, _ := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if runtime.GOOS == "darwin" {
		if !strings.Contains(said, "opens the encrypted connection") || nw.CA || given(state) != "" {
			t.Errorf("said %q; the container gets:\n%s", said, given(state))
		}
		return
	}
	if strings.Contains(said, "warning") || !nw.CA || given(state) != string(want) {
		t.Errorf("said %q; the container gets:\n%s", said, given(state))
	}
}

// What a launch leaves on the disk has nothing of the proxy's password, and
// the sandbox is told nothing of the network.
func TestLaunchBehindAProxy(t *testing.T) {
	c, state := newCompany(t), filepath.Join(t.TempDir(), "s")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	write(t, ca, string(c.ca.CertPEM()))
	docker, keys := &fakeDocker{}, &memKeys{}
	var up []string
	run := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if env != nil {
			up = env
		}
		return docker.run(ctx, in, env, name, args...)
	}
	r, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
		Deps{Run: run, Log: io.Discard, Getenv: c.env("NODE_EXTRA_CA_CERTS=" + ca), Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Services map[string]struct {
			Command     []string
			Environment map[string]string
			Secrets     []struct{ Source string }
		}
		Secrets map[string]struct{ Environment string }
	}
	b, err := os.ReadFile(r.ComposeFile)
	if err == nil {
		err = json.Unmarshal(b, &file)
	}
	if err != nil {
		t.Fatal(err)
	}
	proxy := strings.Join(file.Services["proxy"].Command, " ")
	for _, flag := range []string{"-network-proxy-file=/run/secrets/network_proxy", "-network-ca-file=/var/lib/redactproxy/network-ca.pem"} {
		if !strings.Contains(proxy, flag) {
			t.Errorf("the proxy is started without %s: %s", flag, proxy)
		}
	}
	name := file.Secrets["network_proxy"].Environment
	if got := strings.Join(up, "\n"); name == "" || !strings.Contains(got, name+`={"https_proxy":"http://`+c.login) {
		t.Errorf("Docker isn't given %q", name)
	}
	grepState(t, state, c.login, strings.Split(c.login, ":")[1])
	sandbox, _ := json.Marshal(file.Services["sandbox"])
	for _, s := range []string{"network", c.proxy.Listener.Addr().String(), "HTTPS_PROXY"} {
		if bytes.Contains(sandbox, []byte(s)) {
			t.Errorf("the sandbox's service has %q", s)
		}
	}
	socket := filepath.Join(state, networkSocket)
	if _, err := os.Stat(socket); err != nil {
		t.Errorf("no way to the proxy: %v", err)
	}
	r.Down()
	if _, err := os.Stat(socket); err == nil {
		t.Error("the way to the proxy is still open after the sandbox")
	}

	// A launch that fails leaves none open either.
	fail := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), " up ") {
			return nil, io.ErrUnexpectedEOF
		}
		return docker.run(ctx, in, env, name, args...)
	}
	if _, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
		Deps{Run: fail, Log: io.Discard, Getenv: c.env(), Keys: keys}); err == nil {
		t.Fatal("a launch without containers succeeded")
	}
	if _, err := os.Stat(socket); err == nil {
		t.Error("the way to the proxy is still open after a launch that failed")
	}
	// In a network without a proxy the same project has none.
	if r, err = Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
		Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: keys}); err != nil {
		t.Fatal(err)
	}
	if b, _ = os.ReadFile(r.ComposeFile); bytes.Contains(b, []byte("network_proxy")) || bytes.Contains(b, []byte("-network-ca-file")) || given(state) != "" {
		t.Error("the next launch still has the other network's proxy or CA")
	}
}

// The doctor looks out of a container by the way that a launch gives the
// proxy: a network that lets only its own proxy out is no fault then.
func TestDoctorBehindAProxy(t *testing.T) {
	c := newCompany(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	write(t, ca, string(c.ca.CertPEM()))
	var line, why string
	container := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		line = name + " " + strings.Join(append(slices.Clone(args), env...), " ")
		_, mount, _ := strings.Cut(line, "source=")
		state, _, _ := strings.Cut(mount, ",")
		var s netproxy.Settings
		b, err := io.ReadAll(in)
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err != nil {
			t.Fatal(err)
		}
		s.Socket = strings.Replace(s.Socket, stateMount, state, 1)
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(given(state)))
		p, err := netproxy.New(s, (&net.Dialer{}).DialContext, roots)
		if err != nil {
			t.Fatal(err)
		}
		if why = Reach(ctx, args[len(args)-1:], netutil.DialTLS(p.DialContext, roots, 20*time.Second)); why != "" {
			return []byte("redactproxy: " + why), errors.New("exit status 1")
		}
		return nil, nil
	}
	d := Deps{Run: container, TryModel: true}
	for _, k := range []struct {
		name, env, problem, fix string
		fatal                   bool
	}{
		{name: "as the network wants it", env: "NODE_EXTRA_CA_CERTS=" + ca},
		{name: "a CA nobody names", env: "X=", problem: "opens the encrypted connection", fix: "NODE_EXTRA_CA_CERTS="},
		{name: "another kind of proxy", env: "HTTPS_PROXY=socks5://" + c.login + "@127.0.0.1:1", problem: "HTTPS_PROXY names a kind of proxy", fix: "correct HTTPS_PROXY", fatal: true},
	} {
		line = ""
		d.Getenv = c.env(k.env)
		got := d.tryOutside(context.Background(), "proxy:t")
		if (got.Problem == "") != (k.problem == "") || !strings.Contains(got.Problem, k.problem) || !strings.Contains(got.Fix, k.fix) || got.Warning != (k.problem != "" && !k.fatal) {
			t.Errorf("%s: %+v (the container: %s)", k.name, got, why)
		}
		if strings.Contains(fmt.Sprint(line, got), c.login) {
			t.Errorf("%s shows the proxy's password: %s, %+v", k.name, line, got)
		}
		if k.problem == "" && (got.Note != "ok, through your network's proxy, "+c.proxy.Listener.Addr().String() || !strings.HasSuffix(line, " reach -network-proxy-file=/dev/stdin -network-ca-file=/var/lib/redactproxy/network-ca.pem api.anthropic.com:443")) {
			t.Errorf("%s: %+v by %s", k.name, got, line)
		}
	}
	d = Deps{Getenv: c.env("NO_PROXY=.anthropic.com"), Run: func(context.Context, io.Reader, []string, string, ...string) ([]byte, error) { return nil, nil }}
	if got := d.tryOutside(context.Background(), "proxy:t"); got.Problem != "" || got.Note != "" {
		t.Errorf("a host that goes past the proxy: %+v", got)
	}
}

// The images are made behind the company's proxy too: each step that
// downloads knows it and the company's CA. The images keep neither, so one
// that was made elsewhere does here, and the other way round.
func TestImagesBehindAProxy(t *testing.T) {
	c, dir := newCompany(t), t.TempDir()
	write(t, dir+"/company.pem", string(c.ca.CertPEM()))
	type build struct {
		args, env []string
		ca        string
	}
	try := func(docker string, getenv func(string) string) map[string]build {
		t.Helper()
		s, builds := &imageStore{has: map[string]string{}, files: map[string][]string{}}, map[string]build{}
		cfg, log := &Config{StateDir: t.TempDir(), SandboxBase: claudeBase}, &strings.Builder{}
		d := Deps{Log: log, Machine: ubuntu, Getenv: getenv, LinuxBuild: func() ([]byte, error) { return []byte("v1"), nil }}
		d.Run = func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
			if args[0] == "info" {
				return []byte(docker + "\n"), nil
			}
			out, err := s.run(ctx, in, env, name, args...)
			if args[0] == "build" {
				ca, readErr := os.ReadFile(filepath.Join(args[len(args)-1], networkCA))
				if readErr != nil {
					t.Error(readErr)
				}
				_, sum, _ := strings.Cut(args[slices.Index(args, "--label")+1], "=")
				builds[sum] = build{args, env, string(ca)}
			}
			return out, err
		}
		nw, err := d.hostNetwork(context.Background(), cfg.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer nw.close()
		_, own, err := d.proxyImage("")
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.images(context.Background(), d, own); err != nil || len(builds) != 3 {
			t.Fatalf("%d images: %v", len(builds), err)
		}
		return builds
	}
	const engine, desktop = "Ubuntu 24.04.5 LTS", "Docker Desktop"
	home := try(engine, func(string) string { return "" })
	for sum, b := range home {
		if slices.Contains(b.args, "--build-arg") || slices.Contains(b.args, "--network") || b.env != nil || b.ca != "" {
			t.Errorf("%s, at home: %q, environment %q, CAs %q", sum, b.args, b.env, b.ca)
		}
	}
	_, port, _ := strings.Cut(strings.TrimPrefix(c.proxy.URL, "http://"), ":")
	for what, v := range map[string]struct {
		docker string
		env    func(string) string
		want   []string
		host   bool
	}{
		"on this computer":                 {engine, c.env(), []string{"HTTPS_PROXY=http://" + c.login + "@127.0.0.1:" + port}, true},
		"on this computer, Docker Desktop": {desktop, c.env(), []string{"HTTPS_PROXY=http://" + c.login + "@host.docker.internal:" + port}, false},
		"in the network": {engine, c.env("HTTPS_PROXY=", "https_proxy="+c.login+"@proxy.corp.example:3128", "http_proxy=http://proxy.corp.example:80", "NO_PROXY=.corp.example"),
			[]string{"HTTPS_PROXY=http://" + c.login + "@proxy.corp.example:3128", "HTTP_PROXY=http://proxy.corp.example:80", "NO_PROXY=.corp.example"}, false},
	} {
		env := v.env
		away := try(v.docker, func(k string) string {
			if k == "SSL_CERT_FILE" {
				return dir + "/company.pem"
			}
			return env(k)
		})
		for sum, b := range away {
			if _, ok := home[sum]; !ok {
				t.Errorf("%s: an image made at home is made again here (%s)", what, sum)
			}
			if b.ca != string(c.ca.CertPEM()) {
				t.Errorf("%s: the build has these CAs: %q", what, b.ca)
			}
			if strings.Contains(strings.Join(b.args, " "), c.login) {
				t.Errorf("%s: the proxy's password is on the command line", what)
			}
			if host := strings.Contains(strings.Join(b.args, " "), "--network host "); host != v.host {
				t.Errorf("%s: the host's network: %v", what, host)
			}
			var want []string
			for _, kv := range v.want {
				name, value, _ := strings.Cut(kv, "=")
				want = append(want, kv, strings.ToLower(name)+"="+value)
			}
			if !slices.Equal(b.env, want) {
				t.Errorf("%s: the environment is %q, want %q", what, b.env, want)
			}
			for _, kv := range want {
				if name, _, _ := strings.Cut(kv, "="); !strings.Contains(strings.Join(b.args, " "), "--build-arg "+name+" ") {
					t.Errorf("%s: %s doesn't reach the steps: %q", what, name, b.args)
				}
			}
		}
	}
}

// The first step fetches a base system. Docker does that itself, with
// settings of its own.
func TestDockerHasItsOwnProxy(t *testing.T) {
	c := newCompany(t)
	said := `#2 [internal] load metadata for docker.io/library/debian:bookworm-slim
#2 ERROR: failed to do request: Head "https://registry-1.docker.io/v2/library/debian/manifests/bookworm-slim": dial tcp 192.0.2.1:443: i/o timeout
ERROR: failed to build: failed to solve: debian:bookworm-slim: failed to resolve source metadata for docker.io/library/debian:bookworm-slim: failed to do request: Head "https://registry-1.docker.io/v2/library/debian/manifests/bookworm-slim": dial tcp 192.0.2.1:443: i/o timeout`
	step := `#7 [fetch  6/10] RUN curl -fsSL -o node.tar.xz "https://nodejs.org/dist/v24.22.3/node.tar.xz"
#7 0.345 curl: (28) Failed to connect to nodejs.org port 443: Connection timed out`
	for what, v := range map[string]struct {
		said, os, want string
		env            func(string) string
	}{
		"Linux":        {said, "linux", `"proxies": {"https-proxy": "http://127.0.0.1:`, c.env()},
		"a Mac":        {said, "darwin", "Docker Desktop: Settings > Resources > Proxies", c.env()},
		"no proxy":     {said, "linux", "check this computer's connection", func(string) string { return "" }},
		"another step": {step, "linux", "check this computer's connection", c.env()},
	} {
		s := &imageStore{fail: map[string]string{opencodeBase: v.said}, files: map[string][]string{}}
		d := Deps{Run: func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
			if args[0] == "info" {
				return []byte("Ubuntu\n"), nil
			}
			return s.run(ctx, in, env, name, args...)
		}, Log: io.Discard, Machine: Machine{OS: v.os}, Getenv: v.env}
		err := (&Config{StateDir: t.TempDir(), SandboxBase: opencodeBase}).images(context.Background(), d, nil)
		if err == nil || !strings.Contains(err.Error(), v.want) || strings.Contains(err.Error(), c.login) {
			t.Errorf("%s: said:\n%v\nwant: %s", what, err, v.want)
		}
	}
}
