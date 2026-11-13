package launch

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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
)

// AgentDockerfile is the layer the launcher puts on the agent's base image:
// the proxy CA in every trust store it can reach (§12), and the proxy
// binary for the self-test, copied from the proxy image. user is the base
// image's user, restored at the end. Settings for tools that aren't
// installed do nothing; the self-test reports which tools trust the CA.
// Claude Code starts without its first-run screens. Git
// over SSH to gitHosts goes over HTTPS instead, where the gateway can
// inspect pushes (§3.3).
func AgentDockerfile(base, proxyImage, user string, gitHosts []string) string {
	if user == "" {
		user = "root"
	}
	env := []string{
		"NODE_EXTRA_CA_CERTS=" + caFile,
		"SSL_CERT_FILE=" + bundle,
		"REQUESTS_CA_BUNDLE=" + bundle,
		"PIP_CERT=" + bundle,
		"AWS_CA_BUNDLE=" + bundle,
		"GIT_SSL_CAINFO=" + bundle,
		"CURL_CA_BUNDLE=" + bundle,
		"DENO_CERT=" + bundle,
		"CARGO_HTTP_CAINFO=" + bundle,
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=" + bundle,
		"UV_NATIVE_TLS=1",
	}
	var git []string
	for _, h := range gitHosts {
		for _, from := range []string{"git@" + h + ":", "ssh://git@" + h + "/"} {
			git = append(git, `git config --system --add url."https://`+h+`/".insteadOf "`+from+`"`)
		}
	}
	gitRun := ""
	if len(git) > 0 {
		gitRun = "RUN if command -v git >/dev/null 2>&1; then " + strings.Join(git, " && ") + "; fi\n"
	}
	return "FROM " + proxyImage + " AS proxy\n" +
		"FROM " + base + "\n" +
		"USER root\n" +
		"COPY redactproxy-ca.crt " + caFile + "\n" +
		"RUN update-ca-certificates\n" +
		// Java keeps its own store.
		"RUN if command -v keytool >/dev/null 2>&1; then keytool -importcert -noprompt -cacerts -storepass changeit -alias redactproxy -file " + caFile + "; fi\n" +
		"COPY --from=proxy /usr/local/bin/redactproxy /usr/local/bin/redactproxy-selftest\n" +
		gitRun +
		// Git in the workspace is the proxy's (gitexec.Shim); /usr/local/bin
		// comes first on PATH.
		"RUN ln -sf redactproxy-selftest /usr/local/bin/git\n" +
		"ENV " + strings.Join(env, " \\\n    ") + "\n" +
		"USER " + user + "\n" +
		// Claude Code's first-run screens test the connection to Anthropic
		// directly, which the gateway refuses (D-83), and then stop. They
		// are marked done for the agent's user, unless the base image
		// brings a configuration of its own.
		`RUN cd 2>/dev/null && { test -e .claude.json || printf '{"hasCompletedOnboarding":true}\n' > .claude.json; } || true` + "\n"
}

// CommandLabel is the image label that names the command which starts the
// agent (LABEL redactproxy.agent.command=claude). The launcher prints it in
// its ready message; it names no agent of its own.
const CommandLabel = "redactproxy.agent.command"

// agentCommand returns the command image names with CommandLabel, or a
// placeholder when it names none.
func agentCommand(ctx context.Context, run Runner, image string) string {
	out, err := run(ctx, nil, nil, "docker", "image", "inspect", "--format", `{{index .Config.Labels "`+CommandLabel+`"}}`, image)
	s := strings.TrimSpace(string(out))
	if err != nil || s == "" || s == "<no value>" {
		return "<the agent's command>"
	}
	return s
}

var hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// gitHosts are the allowlist's plain host names. A wildcard names no host,
// an entry with a port allows SSH on purpose, and an address is no git host.
func gitHosts(allow []string) []string {
	var out []string
	for _, e := range allow {
		h := strings.ToLower(e)
		if _, err := netip.ParseAddr(h); err == nil || !hostRE.MatchString(h) || slices.Contains(out, h) {
			continue
		}
		out = append(out, h)
	}
	return out
}

// BuildAgent builds the agent image tag from base with the CA installed.
func BuildAgent(ctx context.Context, run Runner, tag, base, proxyImage string, caPEM []byte, gitHosts []string) error {
	if b, _ := pem.Decode(caPEM); b == nil || b.Type != "CERTIFICATE" {
		return errors.New("launch: the CA is not a PEM certificate")
	}
	out, err := run(ctx, nil, nil, "docker", "image", "inspect", "--format", "{{.Config.User}}", base)
	if err != nil {
		return fmt.Errorf("launch: agent base image %s: %v: %s", base, err, strings.TrimSpace(string(out)))
	}
	dir, err := os.MkdirTemp("", "redactproxy-agent")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	files := map[string]string{
		"Dockerfile":         AgentDockerfile(base, proxyImage, strings.TrimSpace(string(out)), gitHosts),
		"redactproxy-ca.crt": string(caPEM),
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
