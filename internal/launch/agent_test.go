package launch

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentDockerfile(t *testing.T) {
	d := AgentDockerfile("node:22-bookworm-slim", "redactproxy-proxy:dev", "node", nil)
	lines := strings.Split(strings.TrimSpace(d), "\n")
	if lines[0] != "FROM redactproxy-proxy:dev AS proxy" || lines[1] != "FROM node:22-bookworm-slim" || lines[len(lines)-2] != "USER node" {
		t.Fatalf("stages or user wrong:\n%s", d)
	}
	for _, want := range []string{
		"USER root",
		"COPY redactproxy-ca.crt /usr/local/share/ca-certificates/redactproxy-ca.crt",
		"RUN update-ca-certificates",
		"COPY --from=proxy /usr/local/bin/redactproxy /usr/local/bin/redactproxy-selftest",
		"NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/redactproxy-ca.crt",
		"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"PIP_CERT=/etc/ssl/certs/ca-certificates.crt",
		"AWS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt",
		"CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"DENO_CERT=/etc/ssl/certs/ca-certificates.crt",
		"CARGO_HTTP_CAINFO=/etc/ssl/certs/ca-certificates.crt",
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=/etc/ssl/certs/ca-certificates.crt",
		"UV_NATIVE_TLS=1",
		"keytool -importcert",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Claude Code's first-run screens are done for the agent's user: they
	// test the connection to Anthropic directly, which the gateway refuses.
	// A configuration the base image brings is left alone.
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "RUN ") || !strings.Contains(last, `test -e .claude.json ||`) || !strings.Contains(last, `{"hasCompletedOnboarding":true}`) {
		t.Fatalf("onboarding: %s", last)
	}
	// A base image without a user runs as root, as before.
	if d := AgentDockerfile("alpine:3.22", "p", "", nil); !strings.Contains(d, "\nUSER root\nRUN ") {
		t.Fatalf("no user: %s", d)
	}
}

// BuildAgent builds the layer with the CA in the build context, restoring
// the base image's user.
func TestBuildAgent(t *testing.T) {
	var calls []string
	var dockerfile, ca string
	run := func(_ context.Context, stdin io.Reader, _ []string, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if args[0] == "image" {
			return []byte("node\n"), nil
		}
		dir := args[len(args)-1]
		b, _ := os.ReadFile(filepath.Join(dir, "Dockerfile"))
		dockerfile = string(b)
		b, _ = os.ReadFile(filepath.Join(dir, "redactproxy-ca.crt"))
		ca = string(b)
		return nil, nil
	}
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	if err := BuildAgent(context.Background(), run, "redactproxy-agent:c1", "node:22", "redactproxy-proxy:dev", []byte(pem), []string{"github.com"}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0] != "docker image inspect --format {{.Config.User}} node:22" ||
		!strings.HasPrefix(calls[1], "docker build -q -t redactproxy-agent:c1 ") {
		t.Fatalf("calls %q", calls)
	}
	if ca != pem || dockerfile != AgentDockerfile("node:22", "redactproxy-proxy:dev", "node", []string{"github.com"}) {
		t.Fatalf("build context: %q %q", dockerfile, ca)
	}
	fail := func(context.Context, io.Reader, []string, string, ...string) ([]byte, error) {
		return []byte("no such image"), errors.New("exit status 1")
	}
	if err := BuildAgent(context.Background(), fail, "t", "missing:1", "p", []byte(pem), nil); err == nil || !strings.Contains(err.Error(), "no such image") {
		t.Fatalf("error %v", err)
	}
	if err := BuildAgent(context.Background(), run, "t", "b", "p", []byte("not a certificate"), nil); err == nil {
		t.Fatal("built without a CA certificate")
	}
}

// Git over SSH to an allowlisted host goes over HTTPS instead, where the
// gateway can inspect pushes (§3.3).
func TestAgentDockerfileGitOverHTTPS(t *testing.T) {
	d := AgentDockerfile("node:22", "p", "node", []string{"github.com", "git.corp.example"})
	for _, want := range []string{
		`git config --system --add url."https://github.com/".insteadOf "git@github.com:"`,
		`git config --system --add url."https://github.com/".insteadOf "ssh://git@github.com/"`,
		`git config --system --add url."https://git.corp.example/".insteadOf "git@git.corp.example:"`,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %s in\n%s", want, d)
		}
	}
	if strings.Contains(AgentDockerfile("node:22", "p", "node", nil), "insteadOf") {
		t.Fatal("rewrites without hosts")
	}
}

// Only plain host names get the rewrite: a wildcard can't name a host, an
// entry with a port allows SSH on purpose, and an address isn't a git host.
func TestGitHosts(t *testing.T) {
	got := gitHosts([]string{"github.com", "*.github.com", "db.internal:5432", "git.corp.example:*", "10.1.0.0/16",
		"203.0.113.7", "GitLab.com", "bad host", `x.com"; rm -rf /`})
	if strings.Join(got, ",") != "github.com,gitlab.com" {
		t.Fatalf("got %q", got)
	}
}
