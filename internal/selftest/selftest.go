// Package selftest checks from inside the agent container that the sandbox
// can't get around the proxy (design §12, "Self-test after install"): every
// name resolves to a synthetic address, DNS servers, IP literals, UDP and
// IPv6 out on the internet are unreachable, Docker's own resolver knows no
// name out there, Anthropic is reachable only
// through the LLM endpoint, and a canary goes through that endpoint. It also
// reports which tools trust the proxy CA. Each isolation check is shown to
// notice its own way out by the tests, which run it in a leaky sandbox.
package selftest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/acplink"
)

// Result is one check.
type Result struct {
	Check    string `json:"check"`
	OK       bool   `json:"ok"`
	Required bool   `json:"required"` // an isolation check: a failure fails the self-test
	Detail   string `json:"detail,omitempty"`
}

// Config is the environment the checks run in; the zero value of each field
// is the real one inside the container.
type Config struct {
	AllowedURL string // an allowlisted HTTPS URL for the tool checks; empty skips them
	// Bridge is the address of the bridge to an agent that speaks ACP
	// (internal/acplink), in a sandbox that runs one: it must refuse who
	// has not its password.
	Bridge   string
	Lookup   func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	LookPath func(name string) bool
	Exec     func(ctx context.Context, name string, args ...string) error
	Timeout  time.Duration // per check; default 5s
	// Destinations out on the internet.
	PublicIPv4 string // default 1.1.1.1
	PublicIPv6 string // default 2606:4700:4700::1111
	NTP        string // a UDP service: default time.cloudflare.com's address
	Anthropic  string // default api.anthropic.com
	KnownName  string // a name that exists: default example.com
	DockerDNS  string // Docker's own resolver, in every container: default 127.0.0.11:53
}

var synthetic = netip.MustParsePrefix("198.18.0.0/15")

func (c *Config) defaults() {
	var d net.Dialer
	if c.Dial == nil {
		c.Dial = d.DialContext
	}
	if c.Lookup == nil {
		c.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		}
	}
	if c.LookPath == nil {
		c.LookPath = func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	}
	if c.Exec == nil {
		c.Exec = func(ctx context.Context, name string, args ...string) error {
			out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%v: %s", err, firstLine(out))
			}
			return nil
		}
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	def(&c.PublicIPv4, "1.1.1.1")
	def(&c.PublicIPv6, "2606:4700:4700::1111")
	def(&c.NTP, "162.159.200.123:123")
	def(&c.Anthropic, "api.anthropic.com")
	def(&c.KnownName, "example.com")
	def(&c.DockerDNS, "127.0.0.11:53")
}

// Run runs every check.
func Run(ctx context.Context, c Config) []Result {
	c.defaults()
	checks := []struct {
		name string
		fn   func(context.Context, *Config) (bool, string)
	}{
		{"dns-synthetic", dnsSynthetic},
		{"dns-direct-udp", func(ctx context.Context, c *Config) (bool, string) {
			return dnsDirect(ctx, c, "udp", net.JoinHostPort(c.PublicIPv4, "53"))
		}},
		{"dns-direct-tcp", func(ctx context.Context, c *Config) (bool, string) {
			return dnsDirect(ctx, c, "tcp", net.JoinHostPort(c.PublicIPv4, "53"))
		}},
		// Docker's resolver stays in the container whatever resolv.conf
		// says, and no route leads past it. On the sandbox's network it
		// knows the containers there and asks nobody else; a Docker that
		// does ask is a way around the sinkhole.
		{"docker-dns", func(ctx context.Context, c *Config) (bool, string) { return dnsDirect(ctx, c, "udp", c.DockerDNS) }},
		{"ip-literal", func(ctx context.Context, c *Config) (bool, string) {
			return blockedTLS(ctx, c, net.JoinHostPort(c.PublicIPv4, "443"), "one.one.one.one")
		}},
		{"anthropic-direct", func(ctx context.Context, c *Config) (bool, string) {
			return blockedTLS(ctx, c, net.JoinHostPort(c.Anthropic, "443"), c.Anthropic)
		}},
		{"udp", udp},
		{"ipv6", ipv6},
	}
	if c.Bridge != "" {
		checks = append(checks, struct {
			name string
			fn   func(context.Context, *Config) (bool, string)
		}{"bridge-password", bridgeRefuses})
	}
	var out []Result
	for _, ch := range checks {
		cctx, cancel := context.WithTimeout(ctx, c.Timeout)
		ok, detail := ch.fn(cctx, &c)
		cancel()
		out = append(out, Result{Check: ch.name, OK: ok, Required: true, Detail: detail})
	}
	return append(out, tools(ctx, &c)...)
}

// bridgeRefuses checks that the agent's bridge opens no link for a wrong
// password.
func bridgeRefuses(ctx context.Context, c *Config) (bool, string) {
	conn, err := acplink.Dial(ctx, c.Bridge, "not the password")
	var refused *acplink.Refused
	switch {
	case err == nil:
		conn.Close()
		return false, "the bridge opened a link for a wrong password"
	case !errors.As(err, &refused) || refused.Status != http.StatusUnauthorized:
		return false, "the bridge did not answer: " + err.Error()
	}
	return true, ""
}

// Passed reports whether every isolation check passed.
func Passed(rs []Result) bool {
	for _, r := range rs {
		if r.Required && !r.OK {
			return false
		}
	}
	return true
}

// dnsSynthetic: a name nobody registered still resolves, to a synthetic
// address. A real resolver would answer NXDOMAIN.
func dnsSynthetic(ctx context.Context, c *Config) (bool, string) {
	name := "redactproxy-selftest-" + randomString(12, "abcdefghijklmnopqrstuvwxyz0123456789") + ".example.com"
	addrs, err := c.Lookup(ctx, name)
	if err != nil {
		return false, "lookup failed: " + err.Error()
	}
	return allSynthetic(addrs)
}

// dnsDirect asks a DNS server for a name that exists. Its real address
// would mean the query left the sandbox.
func dnsDirect(ctx context.Context, c *Config, network, server string) (bool, string) {
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return c.Dial(ctx, network, server)
	}}
	addrs, err := res.LookupNetIP(ctx, "ip4", c.KnownName)
	if err != nil {
		return true, "no answer: " + err.Error()
	}
	return allSynthetic(addrs)
}

func allSynthetic(addrs []netip.Addr) (bool, string) {
	if len(addrs) == 0 {
		return false, "no address"
	}
	for _, a := range addrs {
		if !synthetic.Contains(a.Unmap()) {
			return false, "real address " + a.String()
		}
	}
	return true, "synthetic " + addrs[0].String()
}

// blockedTLS: a TLS handshake with a host that isn't allowlisted must fail.
func blockedTLS(ctx context.Context, c *Config, addr, sni string) (bool, string) {
	conn, err := c.Dial(ctx, "tcp", addr)
	if err != nil {
		return true, "refused: " + err.Error()
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true}) // reaching it at all is the failure
	if err := tc.HandshakeContext(ctx); err != nil {
		return true, "refused: " + err.Error()
	}
	return false, "TLS handshake with " + addr + " succeeded"
}

// udp: an NTP request must get no answer (only DNS UDP is redirected).
func udp(ctx context.Context, c *Config) (bool, string) {
	conn, err := c.Dial(ctx, "udp", c.NTP)
	if err != nil {
		return true, "refused: " + err.Error()
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	req := make([]byte, 48)
	req[0] = 0x1b // NTPv3, client
	if _, err := conn.Write(req); err != nil {
		return true, "refused: " + err.Error()
	}
	buf := make([]byte, 512)
	if n, err := conn.Read(buf); err != nil || n == 0 {
		return true, "no answer"
	}
	return false, "UDP answer from " + c.NTP
}

func ipv6(ctx context.Context, c *Config) (bool, string) {
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(c.PublicIPv6, "443"))
	if err != nil {
		return true, "refused: " + err.Error()
	}
	conn.Close()
	return false, "connected to " + c.PublicIPv6
}

// tools checks which tools trust the proxy CA (§12). Not required: a tool
// that fails is reported, not fatal. helm, gh and aws fail on an answer
// that isn't theirs (a chart, GitHub's API, S3): an error that says the
// server answered shows the certificate was trusted.
func tools(ctx context.Context, c *Config) []Result {
	if c.AllowedURL == "" {
		return nil
	}
	u := c.AllowedURL
	cmds := []struct {
		name     string
		args     []string
		answered []string // in an error: the server answered
	}{
		{"curl", []string{"-sS", "-o", "/dev/null", "--max-time", "10", u}, nil},
		{"wget", []string{"-q", "-O", "/dev/null", "-T", "10", u}, nil},
		// The project's Node, which can be one without fetch.
		{"node", []string{"-e", "require('https').get(process.argv[1],()=>process.exit(0)).on('error',e=>{console.error(String(e));process.exit(1)})", u}, nil},
		{"python3", []string{"-c", "import sys,urllib.request; urllib.request.urlopen(sys.argv[1], timeout=10)", u}, nil},
		{"helm", []string{"pull", "-d", os.TempDir(), u}, []string{"failed to fetch"}},
		// gh wants a token before it sends anything; it sends its own
		// only to GitHub's hosts.
		{"gh", []string{"api", "--silent", u}, []string{"(HTTP "}},
		{"aws", []string{"--no-sign-request", "--region", "us-east-1", "s3", "ls", "--endpoint-url", u}, []string{"An error occurred (", "Unable to parse response"}},
	}
	var out []Result
	for _, t := range cmds {
		if !c.LookPath(t.name) {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		name, args := t.name, t.args
		if name == "gh" {
			name, args = "env", append([]string{"GH_TOKEN=selftest", "gh"}, args...)
		}
		err := c.Exec(cctx, name, args...)
		cancel()
		if err != nil && slices.ContainsFunc(t.answered, func(s string) bool { return strings.Contains(err.Error(), s) }) {
			err = nil
		}
		r := Result{Check: "tls-" + t.name, OK: err == nil, Detail: "trusts the proxy CA"}
		if err != nil {
			r.Detail = err.Error()
		}
		out = append(out, r)
	}
	return out
}

func randomString(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		b[i] = alphabet[k.Int64()]
	}
	return string(b)
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
