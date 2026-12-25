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
	"time"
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
	// Ended with ctx for sure: what a command started itself, one of Docker's
	// plugins, may live on and hold its output open.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if errors.Is(err, exec.ErrWaitDelay) { // the command itself went well
		err = nil
	}
	return out, err
}

// docker runs a docker command.
func (run Runner) docker(ctx context.Context, args ...string) (string, error) {
	out, err := run(ctx, nil, nil, "docker", args...)
	return string(out), err
}

// gitConfig is a value of the host's git configuration for the workspace,
// "" if it has none.
func gitConfig(ctx context.Context, run Runner, workspace, key string) string {
	out, err := run(ctx, nil, nil, "git", "-C", workspace, "config", key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

const (
	caFile = "/usr/local/share/ca-certificates/redactproxy-ca.crt"
	bundle = "/etc/ssl/certs/ca-certificates.crt"
	// sandboxHome is the sandbox user's home, a volume: OpenCode keeps its
	// sessions there, in marker form.
	sandboxHome = "/home/sandbox"
	// sandboxPort is where the sandbox's server listens: OpenCode's, or
	// the bridge to an agent that speaks ACP.
	sandboxPort = 4096
	// homeFiles is where the sandbox finds the scrubbed credential files
	// of its home, read-only; its entrypoint copies them there.
	homeFiles = "/run/redactproxy-home"
	// nodeCA, in NODE_OPTIONS, makes Node read the system's certificate
	// store, where OpenSSL finds it without a variable: Turborepo hands its
	// tasks NODE_OPTIONS, but not NODE_EXTRA_CA_CERTS or SSL_CERT_FILE.
	// Every Node with NODE_OPTIONS knows it (8.0). The newer --use-system-ca
	// stops each Node before 22.15 that a project brings: an option it
	// doesn't know is an error. So is --use-bundled-ca next to this one.
	nodeCA = "--use-openssl-ca"
)

// sandboxEntrypoint starts the agent's server in the projection: its last
// line is the agent's (agent.start). The sandbox
// has no repository: the real one is never projected (brief §5.3), its .git
// is empty, and git in the workspace is a shim that asks the proxy
// (internal/gitexec).
var sandboxEntrypoint = `#!/bin/sh
set -e
# What the sandbox makes is the user's alone to write.
umask 022
# Credential files for the home directory: copied, so the tools that own
# them can write them (kubectl config use-context) and their directories
# are the user's. The next launch writes them afresh.
if [ -d ` + homeFiles + ` ]; then cp -R ` + homeFiles + `/. "$HOME"/; fi
cd /workspace
`

// SandboxDockerfile is the layer the launcher puts on the sandbox's base
// image: the proxy CA in the trust stores (§12), the proxy binary for the
// self-test, the entrypoint, and a home owned by the user the sandbox runs
// as, so the home volume starts writable, and a passwd entry for that user
// if the image has none. Settings for tools that aren't
// installed do nothing. Where the image has git, git over SSH to gitHosts
// goes over HTTPS instead, where the gateway can inspect it. The git shim
// goes in front of it. extra are the user's own lines (sandboxExtra), run
// as root before the launcher's environment and user are set.
func SandboxDockerfile(base, proxyImage string, uid, gid int, gitHosts []string, extra string) string {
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
	return fmt.Sprintf(`FROM %[2]s AS proxy
FROM %[1]s
USER root
COPY redactproxy-ca.crt %[3]s
RUN update-ca-certificates
%[8]sCOPY --from=proxy /usr/local/bin/redactproxy /usr/local/bin/redactproxy-selftest
# Git on the user's repository is the proxy's (gitexec.Shim): /usr/local/bin
# comes first on PATH. For all else the shim runs the image's own.
RUN ln -sf redactproxy-selftest /usr/local/bin/git
COPY entrypoint.sh /usr/local/bin/redactproxy-sandbox
RUN chmod 755 /usr/local/bin/redactproxy-sandbox && mkdir -p %[6]s && chown %[4]d:%[5]d %[6]s
# OpenSSH's client refuses a user without a passwd entry. Here, at build
# time: the sandbox runs without root and can't write /etc/passwd.
RUN (grep -q '^[^:]*:[^:]*:%[4]d:' /etc/passwd || echo 'sandbox:x:%[4]d:%[5]d::%[6]s:/bin/sh' >> /etc/passwd) \
    && (grep -q '^[^:]*:[^:]*:%[5]d:' /etc/group || echo 'sandbox:x:%[5]d:' >> /etc/group)
%[9]s# A login shell sets PATH anew, and some agents run their commands in one: the
# directories of the tools that were added stay on it.
RUN if [ -d /etc/profile.d ]; then printf 'export PATH="%%s"\n' "$PATH" > /etc/profile.d/redactproxy-path.sh; fi
# Java keeps its own store: after the user's lines, which may bring Java.
# By its path, for JDK 8: -cacerts came with JDK 9. In both it is below
# java.home, which only the JVM itself knows (JDK 8's is its jre directory).
RUN if command -v keytool >/dev/null 2>&1; then \
    home=$(keytool -J-XshowSettings:properties -help 2>&1 | sed -n 's/^ *java\.home = //p') && [ -n "$home" ] \
    && keytool -importcert -noprompt -keystore "$home/lib/security/cacerts" -storepass changeit -alias redactproxy -file %[3]s; fi
ENV NODE_EXTRA_CA_CERTS=%[7]s SSL_CERT_FILE=%[7]s REQUESTS_CA_BUNDLE=%[7]s CURL_CA_BUNDLE=%[7]s GIT_SSL_CAINFO=%[7]s \
    PIP_CERT=%[7]s AWS_CA_BUNDLE=%[7]s DENO_CERT=%[7]s CARGO_HTTP_CAINFO=%[7]s HEX_CACERTS_PATH=%[7]s \
    CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=%[7]s UV_SYSTEM_CERTS=1 \
    HOME=%[6]s
ENV NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }%[10]s"
USER %[4]d:%[5]d
`, base, proxyImage, caFile, uid, gid, sandboxHome, bundle, gitRun, extra, nodeCA)
}

var hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// gitHosts are the allowlist's plain host names. A wildcard names no host,
// an entry with a port allows SSH on purpose, and an address is no git host.
// A host also listed with port 22 is left out: that entry asks for SSH.
func gitHosts(allow []string) []string {
	ssh := map[string]bool{}
	for _, e := range allow {
		if h, ok := strings.CutSuffix(strings.ToLower(e), ":22"); ok {
			ssh[h] = true
		}
	}
	var out []string
	for _, e := range allow {
		h := strings.ToLower(e)
		if _, err := netip.ParseAddr(h); err == nil || !hostRE.MatchString(h) || slices.Contains(out, h) || ssh[h] {
			continue
		}
		out = append(out, h)
	}
	return out
}

// BuildSandbox builds the sandbox image tag from base. start is the
// command its entrypoint ends with.
func BuildSandbox(ctx context.Context, run Runner, tag, base, proxyImage, start string, caPEM []byte, uid, gid int, gitHosts []string, extra string) error {
	if b, _ := pem.Decode(caPEM); b == nil || b.Type != "CERTIFICATE" {
		return errors.New("launch: the CA is not a PEM certificate")
	}
	dir, err := os.MkdirTemp("", "redactproxy-sandbox")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	files := map[string]string{
		"Dockerfile":         SandboxDockerfile(base, proxyImage, uid, gid, gitHosts, extra),
		"redactproxy-ca.crt": string(caPEM),
		"entrypoint.sh":      sandboxEntrypoint + start + "\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	if out, err := run.docker(ctx, "build", "-q", "-t", tag, dir); err != nil {
		return &commandError{"building the sandbox's image", out, err}
	}
	return nil
}

// sandboxExtra reads the user's lines for the sandbox image
// (-sandbox-dockerfile): RUN, ENV and the like, for more tools. They are
// build instructions, in an image anyone with Docker can read: no secrets.
// FROM is refused: it would start another image, without the proxy's CA.
func sandboxExtra(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("launch: the sandbox's Dockerfile lines: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], "FROM") {
			return "", fmt.Errorf("launch: %s: FROM is not allowed; the lines are added to the sandbox's image", file)
		}
	}
	return "# From -sandbox-dockerfile.\n" + strings.TrimRight(string(b), "\n") + "\n", nil
}
