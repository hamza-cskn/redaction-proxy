package netutil

import (
	"context"
	"crypto/tls"
	"regexp"
	"strings"
	"time"
)

// whys are the ways a host can't be reached, in the words of Go, curl, apt,
// apk, npm and Docker, and in plain ones. The first that matches counts.
var whys = []struct {
	said *regexp.Regexp
	why  string
}{
	{regexp.MustCompile(`(?i)x509|certificate|\bSSL\b|\btls: `), "its certificate isn't trusted: a company proxy or a virus scanner seems to open the connection"},
	{regexp.MustCompile(`(?i)toomanyrequests|too many requests|\b429\b`), "it has had too many requests from your network: wait an hour"},
	{regexp.MustCompile(`(?i)\b40[137]\b|forbidden|unauthorized|proxy authentication`), "something on the way refuses it: a company proxy or a firewall"},
	{regexp.MustCompile(`(?i)no such host|could ?n.t resolve|could not resolve|unable to resolve|\bENOTFOUND\b|\bEAI_AGAIN\b|DNS lookup error|DNS: |server misbehaving|temporary failure (in name resolution|resolving)|lookup \S+: `), "its name isn't found: no internet, or a filter on DNS"},
	{regexp.MustCompile(`(?i)time(d)? ?out|deadline exceeded|\bETIMEDOUT\b`), "it doesn't answer: a slow network, or a firewall"},
	{regexp.MustCompile(`(?i)connection refused|\bECONNREFUSED\b|could ?n.t connect|failed to connect|could not connect`), "the connection is refused"},
	{regexp.MustCompile(`(?i)unreachable|no route to host|\bENETUNREACH\b`), "there is no way to it from this computer's network"},
	{regexp.MustCompile(`(?i)connection reset|\bECONNRESET\b|broken pipe|\bEOF\b|server closed`), "the connection was cut"},
}

// Why says in plain words why a host was not reached, from what a program or
// an error says of it; "" when that is about something else. Nothing of the
// text is in the answer.
func Why(text string) string {
	for _, w := range whys {
		if w.said.MatchString(text) {
			return w.why
		}
	}
	return ""
}

// hostRE finds the host in what programs say of a failed download.
var hostRE = regexp.MustCompile(`https?://([A-Za-z0-9.-]+)|(?i:resolve host:|resolve|connect to|lookup)\s+'?"?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)

// Unreached finds the last line of a program's output that says a host was
// not reached, and returns the host, "" if the line doesn't name it, and why.
func Unreached(output string) (host, why string) {
	lines := strings.Split(output, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		w := Why(lines[i])
		if w == "" {
			continue
		}
		if why == "" {
			why = w
		}
		if m := hostRE.FindStringSubmatch(lines[i]); m != nil {
			return strings.TrimSuffix(m[1]+m[2], "."), w
		}
	}
	return "", why
}

// Handshake opens an encrypted connection to host:port as a client that
// trusts what this system trusts, and closes it again.
func Handshake(ctx context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := (&tls.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}
