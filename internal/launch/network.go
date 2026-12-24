package launch

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"redactproxy/internal/database"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/netutil"
	"redactproxy/internal/statedir"
	"redactproxy/internal/vendor"
)

// hostNetwork is what this computer says of the network it is in: the proxy
// that is in front of the internet, and the CAs the network has of its own,
// as a company's often has both. The proxy's container gets them; the
// sandbox hears of neither.
type hostNetwork struct {
	Proxy string // netproxy.Settings (JSON); "": none. A password may be in it.
	CA    bool   // networkCA holds CAs
	proxy *netproxy.Proxy
	wrong []*Trouble // what this computer found in the way
	relay io.Closer  // leads to a proxy on this computer's loopback
}

// Files of the state directory, which the proxy's container has mounted.
const (
	networkCA     = "network-ca.pem"
	networkSocket = "network.sock"
)

// caVars name files with the CAs that programs on this computer trust:
// Node's, OpenSSL's and Go's, curl's, Python's.
var caVars = []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"}

// caDirs are where the one who runs a Linux computer adds CAs to those of
// the system: on Debian, Ubuntu and Alpine; Fedora and Red Hat; Arch; SUSE.
var caDirs = []string{"/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors",
	"/etc/ca-certificates/trust-source/anchors", "/etc/pki/trust/anchors"}

// hostNetwork reads the environment, and tries from here whether the model can
// be reached at all. close ends what it has started.
func (d Deps) hostNetwork(ctx context.Context, stateDir string) (*hostNetwork, error) {
	nw := &hostNetwork{}
	cas := &caList{}
	for _, v := range caVars {
		if file := d.Getenv(v); file != "" {
			if err := cas.read(file); err != nil {
				nw.wrong = append(nw.wrong, &Trouble{Cause: "the CA file that " + v + " names can't be used: " + clean(err.Error()), Fix: "name the right one, or unset " + v})
			}
		}
	}
	for _, dir := range caDirs {
		filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				cas.read(p) // what else lies there is no certificate
			}
			return nil
		})
	}
	dial := (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	if s := netproxy.FromEnv(d.Getenv); s.URL != "" {
		proxy, err := netproxy.New(s, dial, cas.pool())
		if err != nil {
			return nil, &Trouble{Cause: err.Error(), Fix: "correct HTTPS_PROXY in this terminal's environment, then start again"}
		}
		nw.proxy = proxy
		if proxy.Loopback() {
			// No container reaches this computer's loopback, and a port for
			// them would be open to others too.
			s.Socket = path.Join(stateMount, networkSocket)
			if nw.relay, err = relay(filepath.Join(stateDir, networkSocket), proxy.Addr()); err != nil {
				return nil, fmt.Errorf("launch: making a way for the container to the proxy that HTTPS_PROXY names: %w", err)
			}
		}
		b, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		nw.Proxy, dial = string(b), proxy.DialContext
	}
	if d.TryModel {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		nw.wrong = append(nw.wrong, d.tryModel(ctx, dial, cas)...)
	}
	file := filepath.Join(stateDir, networkCA)
	if nw.CA = len(cas.pem) > 0; !nw.CA {
		os.Remove(file)
	} else if err := statedir.Write(file, cas.pem, 0o644); err != nil {
		nw.close()
		return nil, err
	}
	return nw, nil
}

// flags hand this network to the proxy's program in a container that has
// the state directory at stateMount; proxyFile is where it reads Proxy.
func (nw *hostNetwork) flags(proxyFile string) []string {
	var fs []string
	if nw.Proxy != "" {
		fs = append(fs, "-network-proxy-file="+proxyFile)
	}
	if nw.CA {
		fs = append(fs, "-network-ca-file="+path.Join(stateMount, networkCA))
	}
	return fs
}

// tell says what is out of the ordinary.
func (nw *hostNetwork) tell(w io.Writer) {
	if nw.proxy != nil {
		fmt.Fprintf(w, "The internet is reached through your network's proxy, %s (HTTPS_PROXY).\n", nw.proxy.Addr())
	}
	for _, t := range nw.wrong {
		fmt.Fprintf(w, "warning: %v\n", t)
	}
}

// buildNetwork leads the steps of an image's build out of this network:
// flags for docker build that name variables, and those, with the proxy.
// Others on this computer can read a command line, and a password may be in
// there.
func (d Deps) buildNetwork(ctx context.Context) (flags, env []string) {
	https := netproxy.FromEnv(d.Getenv)
	local := false
	for _, v := range []struct{ name, value string }{
		{"HTTPS_PROXY", https.URL},
		{"HTTP_PROXY", cmp.Or(d.Getenv("HTTP_PROXY"), d.Getenv("http_proxy"))}, // Debian's packages come in clear
		{"NO_PROXY", https.NoProxy},
	} {
		if v.value == "" || https.URL == "" {
			continue
		}
		if v.name != "NO_PROXY" {
			var here bool
			v.value, here = netproxy.InContainer(v.value, "")
			local = local || here
		}
		for _, name := range []string{v.name, strings.ToLower(v.name)} {
			flags = append(flags, "--build-arg", name)
			env = append(env, name+"="+v.value)
		}
	}
	if !local {
		return flags, env
	}
	// A step has its own loopback. Docker in this Linux can lend it the
	// computer's; from a virtual machine, the computer has a name.
	if virtual, err := d.dockerIsVirtual(ctx); err == nil && !virtual {
		return append(flags, "--network", "host"), env
	}
	for i, kv := range env {
		if name, value, _ := strings.Cut(kv, "="); !strings.EqualFold(name, "NO_PROXY") {
			value, _ = netproxy.InContainer(value, database.DockersName)
			env[i] = name + "=" + value
		}
	}
	return flags, env
}

// dockerIsVirtual reports whether Docker runs in a virtual machine of its own, not in this
// Linux.
func (d Deps) dockerIsVirtual(ctx context.Context) (bool, error) {
	if d.machine().OS != "linux" {
		return true, nil
	}
	out, err := d.Run(ctx, nil, nil, "docker", "info", "--format", "{{.OperatingSystem}}")
	return strings.Contains(string(out), "Docker Desktop"), err
}

// dockersProxy is how Docker itself learns of the network's proxy, "" without
// one: it fetches the images that others begin with, and knows nothing of
// this terminal's environment.
func (d Deps) dockersProxy() string {
	s := netproxy.FromEnv(d.Getenv)
	if s.URL == "" {
		return ""
	}
	if m := d.machine(); m.OS != "linux" || m.WSL != "" {
		return "Docker fetches this one itself, and has to know your network's proxy. In Docker Desktop: Settings > Resources > Proxies"
	}
	// Without the password: this may end up in a report.
	p, err := netproxy.New(s, nil, nil)
	if err != nil {
		return ""
	}
	return `Docker fetches this one itself, and has to know your network's proxy. Put this into /etc/docker/daemon.json: {"proxies": {"https-proxy": "http://` + p.Addr() + `"}}, then: sudo systemctl restart docker`
}

func (nw *hostNetwork) close() {
	if nw != nil && nw.relay != nil {
		nw.relay.Close()
	}
}

// tryModel connects to the hosts of the models a key is there for, as the
// container will. Where the network opens such a connection and signs it
// anew, this computer may know the CA from a place that isn't read here,
// such as macOS's keychain: the one it accepts for the host goes to cas. A
// network that stands in the way is explained; the agent would only see
// that its request failed.
func (d Deps) tryModel(ctx context.Context, dial netproxy.Dialer, cas *caList) (wrong []*Trouble) {
	for _, v := range vendor.Vendors {
		u, err := url.Parse(v.Upstream)
		if err != nil || strings.TrimSpace(d.Getenv(v.Env)) == "" {
			continue
		}
		c, err := netutil.DialTLS(dial, cas.pool(), 5*time.Second)(ctx, "tcp", net.JoinHostPort(u.Hostname(), "443"))
		if err == nil {
			chains := c.(*tls.Conn).ConnectionState().VerifiedChains
			cas.add(chains[0][len(chains[0])-1])
			c.Close()
			continue
		}
		why, hint := netproxy.Why(err)
		switch {
		case errors.Is(err, netproxy.ErrGone):
			return append(wrong, &Trouble{Cause: why, Fix: "in another network now? Then start without it: HTTPS_PROXY= redactproxy"})
		case why != "":
			wrong = append(wrong, &Trouble{Cause: u.Hostname() + ": " + why, Fix: hint})
		case unknownCA(err):
			wrong = append(wrong, &Trouble{Cause: u.Hostname() + ": something on the way opens the encrypted connection, your company's network or a virus scanner, and this computer's programs don't know its certificate",
				Fix: "ask for the file with its CA, then start again with: NODE_EXTRA_CA_CERTS=/path/to/that/file redactproxy"})
		}
	}
	return wrong
}

// unknownCA reports whether err says that this computer doesn't know who signed
// the server's certificate. macOS checks it itself, and says so in words alone
// unless the server sends its CA along, which few do: "x509: “api.anthropic.com”
// certificate is not trusted". What it says by a type is about something else.
func unknownCA(err error) bool {
	var failed *tls.CertificateVerificationError
	if !errors.As(err, &failed) {
		return false
	}
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	return !errors.As(err, &host) && !errors.As(err, &invalid)
}

// caList is a list of certificates, each once.
type caList struct {
	certs []*x509.Certificate
	pem   []byte
}

// read adds the certificates of a file, and nothing else of it: a private
// key may lie next to one.
func (l *caList) read(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	found := false
	take := func(der []byte) {
		if c, err := x509.ParseCertificate(der); err == nil {
			l.add(c)
			found = true
		}
	}
	take(b) // DER
	for block, rest := pem.Decode(b); block != nil; block, rest = pem.Decode(rest) {
		take(block.Bytes)
	}
	if !found {
		return fmt.Errorf("%s holds no certificate", file)
	}
	return nil
}

func (l *caList) add(c *x509.Certificate) {
	for _, k := range l.certs {
		if bytes.Equal(k.Raw, c.Raw) {
			return
		}
	}
	l.certs = append(l.certs, c)
	l.pem = append(l.pem, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
}

// pool is what this computer trusts, and the list.
func (l *caList) pool() *x509.CertPool {
	p, err := x509.SystemCertPool()
	if err != nil {
		p = x509.NewCertPool()
	}
	for _, c := range l.certs {
		p.AddCert(c)
	}
	return p
}

// relay hands the connections it gets on a socket on to addr until it is
// closed.
func relay(socket, addr string) (io.Closer, error) {
	os.Remove(socket) // of a launch that was cut off
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.DialTimeout("tcp", addr, 10*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				go func() {
					io.Copy(up, c)
					up.(*net.TCPConn).CloseWrite()
				}()
				io.Copy(c, up)
			}()
		}
	}()
	return l, nil
}
