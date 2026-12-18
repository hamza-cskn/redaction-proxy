package launch

import (
	"strings"
	"testing"
)

// The layer on the sandbox's base image: the CA in every trust store a
// tool may use, Java's included where there is a keytool.
func TestSandboxDockerfileTrustStores(t *testing.T) {
	d := SandboxDockerfile("base:1", "proxy:1", 1000, 1000, nil, "")
	for _, want := range []string{
		"FROM proxy:1 AS proxy\nFROM base:1\n",
		"RUN if command -v keytool >/dev/null 2>&1; then keytool -importcert -noprompt -cacerts -storepass changeit -alias redactproxy -file " + caFile + "; fi\n",
		"PIP_CERT=" + bundle, "AWS_CA_BUNDLE=" + bundle, "DENO_CERT=" + bundle, "CARGO_HTTP_CAINFO=" + bundle,
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=" + bundle, "UV_NATIVE_TLS=1", "NODE_EXTRA_CA_CERTS=" + bundle,
		"USER 1000:1000\n",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q in\n%s", want, d)
		}
	}
	if strings.Contains(d, "%!") || strings.Contains(d, "insteadOf") {
		t.Fatalf("a formatting error, or rewrites without hosts:\n%s", d)
	}
	// Java the user's lines bring trusts the CA too (live-projects:
	// spring-petclinic's Maven got PKIX errors).
	d = SandboxDockerfile("base:1", "proxy:1", 1000, 1000, nil, "COPY --from=maven:3 /opt/java/openjdk /opt/java/openjdk\n")
	if i, j := strings.Index(d, "/opt/java/openjdk\n"), strings.Index(d, "keytool -importcert"); i < 0 || j < i {
		t.Errorf("the CA goes into Java's store before the user's lines:\n%s", d)
	}
}

// Git over SSH to an allowlisted host goes over HTTPS instead, where the
// gateway can inspect pushes; only where the image has git.
func TestSandboxDockerfileGitOverHTTPS(t *testing.T) {
	d := SandboxDockerfile("base:1", "proxy:1", 1000, 1000, []string{"github.com", "git.corp.example"}, "")
	for _, want := range []string{
		"RUN if command -v git >/dev/null 2>&1; then git config",
		`git config --system --add url."https://github.com/".insteadOf "git@github.com:"`,
		`git config --system --add url."https://github.com/".insteadOf "ssh://git@github.com/"`,
		`git config --system --add url."https://git.corp.example/".insteadOf "git@git.corp.example:"`,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %s in\n%s", want, d)
		}
	}
	if strings.Contains(d, "%!") {
		t.Fatalf("a formatting error:\n%s", d)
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

// A host listed bare and with port 22 keeps git over SSH: the explicit
// port asks for it, whichever entry comes first.
func TestGitHostsExplicitSSH(t *testing.T) {
	for _, allow := range [][]string{
		{"github.com", "GitHub.com:22", "gitlab.com", "git.corp.example:2222", "git.corp.example"},
		{"github.com:22", "gitlab.com", "github.com", "git.corp.example", "git.corp.example:2222"},
	} {
		if got := gitHosts(allow); strings.Join(got, ",") != "gitlab.com,git.corp.example" {
			t.Errorf("%q: got %q", allow, got)
		}
	}
}

// The sandbox needs no git of its own and has no repository: the entrypoint
// makes none, and the layer calls git only where an image brings it. Git in
// the workspace is the shim, in front of the image's on PATH.
func TestSandboxNeedsNoGit(t *testing.T) {
	if strings.Contains(sandboxEntrypoint, "git") {
		t.Fatalf("the entrypoint uses git:\n%s", sandboxEntrypoint)
	}
	df := SandboxDockerfile("base:1", "proxy:1", 1000, 1000, []string{"github.com"}, "")
	if !strings.Contains(df, "\nRUN ln -sf redactproxy-selftest /usr/local/bin/git\n") {
		t.Errorf("no git shim:\n%s", df)
	}
	for _, line := range strings.Split(df, "\n") {
		if strings.Contains(line, "git ") && !strings.HasPrefix(line, "RUN if command -v git >/dev/null 2>&1; then ") {
			t.Errorf("git without a guard: %s", line)
		}
	}
}

// OpenSSH's client needs a passwd entry for the user the sandbox runs as.
// The layer adds one where the image has none, at build time: the sandbox
// can't write /etc/passwd.
func TestSandboxDockerfilePasswdEntry(t *testing.T) {
	d := SandboxDockerfile("base:1", "proxy:1", 1234, 5678, nil, "")
	for _, want := range []string{
		`grep -q '^[^:]*:[^:]*:1234:' /etc/passwd || echo 'sandbox:x:1234:5678::` + sandboxHome + `:/bin/sh' >> /etc/passwd`,
		`grep -q '^[^:]*:[^:]*:5678:' /etc/group || echo 'sandbox:x:5678:' >> /etc/group`,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q in\n%s", want, d)
		}
	}
	if strings.Index(d, "/etc/passwd") > strings.Index(d, "USER 1234:5678") {
		t.Fatalf("the entry is added after the layer leaves root:\n%s", d)
	}
}
