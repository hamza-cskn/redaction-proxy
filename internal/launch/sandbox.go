package launch

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runner runs a command with stdin and extra environment variables, and
// returns its combined output.
type Runner func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error)

// Exec is the real Runner.
func Exec(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	return cmd.CombinedOutput()
}

const (
	caFile = "/usr/local/share/ca-certificates/redactproxy-ca.crt"
	bundle = "/etc/ssl/certs/ca-certificates.crt"
	// sandboxHome is the sandbox user's home, a volume: OpenCode keeps its
	// sessions there, in marker form.
	sandboxHome = "/home/sandbox"
	// openCodePort is where the sandbox's OpenCode server listens.
	openCodePort = 4096
)

// sandboxEntrypoint gives the sandbox a repository of its own: a snapshot
// of the projection, markers only (brief §5.3). Its commits stay in the
// sandbox; the real repository is never projected. Then OpenCode's server.
var sandboxEntrypoint = `#!/bin/sh
set -e
cd /workspace
if [ ! -e .git ]; then
	git init -q -b main
	git add -A
	git -c user.name=sandbox -c user.email=sandbox@sandbox.invalid commit -q --allow-empty -m "the workspace as the sandbox sees it"
fi
exec opencode serve --hostname 0.0.0.0 --port ` + fmt.Sprint(openCodePort) + "\n"

// SandboxDockerfile is the layer the launcher puts on the sandbox's base
// image: the proxy CA in the trust stores (§12), the proxy binary for the
// self-test, the entrypoint, and a home owned by the user the sandbox runs
// as, so the home volume starts writable.
func SandboxDockerfile(base, proxyImage string, uid, gid int) string {
	return fmt.Sprintf(`FROM %[2]s AS proxy
FROM %[1]s
USER root
COPY redactproxy-ca.crt %[3]s
RUN update-ca-certificates
COPY --from=proxy /usr/local/bin/redactproxy /usr/local/bin/redactproxy-selftest
COPY entrypoint.sh /usr/local/bin/redactproxy-sandbox
RUN chmod 755 /usr/local/bin/redactproxy-sandbox && mkdir -p %[6]s && chown %[4]d:%[5]d %[6]s \
    && git config --system safe.directory /workspace
ENV NODE_EXTRA_CA_CERTS=%[7]s SSL_CERT_FILE=%[7]s REQUESTS_CA_BUNDLE=%[7]s CURL_CA_BUNDLE=%[7]s GIT_SSL_CAINFO=%[7]s \
    HOME=%[6]s
USER %[4]d:%[5]d
`, base, proxyImage, caFile, uid, gid, sandboxHome, bundle)
}

// BuildSandbox builds the sandbox image tag from base.
func BuildSandbox(ctx context.Context, run Runner, tag, base, proxyImage string, caPEM []byte, uid, gid int) error {
	if b, _ := pem.Decode(caPEM); b == nil || b.Type != "CERTIFICATE" {
		return errors.New("launch: the CA is not a PEM certificate")
	}
	dir, err := os.MkdirTemp("", "redactproxy-sandbox")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	files := map[string]string{
		"Dockerfile":         SandboxDockerfile(base, proxyImage, uid, gid),
		"redactproxy-ca.crt": string(caPEM),
		"entrypoint.sh":      sandboxEntrypoint,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	if out, err := run(ctx, nil, nil, "docker", "build", "-q", "-t", tag, dir); err != nil {
		return fmt.Errorf("launch: building %s: %v: %s", tag, err, strings.TrimSpace(string(out)))
	}
	return nil
}
