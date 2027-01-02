package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyAllowlist(t *testing.T) {
	p, err := ParsePolicy(PolicyConfig{Allow: []string{
		"example.com", "*.github.com", "db.internal:5432", "cache.internal:*", "10.1.0.0/16:5432", "203.0.113.7",
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		port uint16
		want bool
	}{
		{"example.com", 443, true},
		{"EXAMPLE.com", 80, true},
		{"example.com", 22, false},      // a bare host allows only 80 and 443
		{"www.example.com", 443, false}, // exact entries don't cover subdomains
		{"api.github.com", 443, true},
		{"a.b.github.com", 443, true},
		{"github.com", 443, false}, // "*." needs at least one label
		{"evilgithub.com", 443, false},
		{"db.internal", 5432, true},
		{"db.internal", 443, false},
		{"cache.internal", 6379, true},
		{"10.1.2.3", 5432, true},
		{"10.2.0.1", 5432, false},
		{"203.0.113.7", 443, true},
		{"203.0.113.8", 443, false},
		{"example.com.", 443, true}, // a trailing dot is the same name
		{"", 443, false},
	} {
		if got := p.Allowed(c.host, c.port); got != c.want {
			t.Errorf("Allowed(%q, %d) = %v, want %v", c.host, c.port, got, c.want)
		}
	}
}

// Nothing reaches Anthropic except through the LLM endpoint, which redacts
// (R2, §5 rule 5): its hosts are refused even when allowlisted.
func TestPolicyNeverAllowsAnthropic(t *testing.T) {
	p, err := ParsePolicy(PolicyConfig{Allow: []string{"api.anthropic.com", "*.anthropic.com", "claude.ai", "*.claude.ai", "anthropic.com:*"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"api.anthropic.com", "statsig.anthropic.com", "anthropic.com", "claude.ai", "API.Anthropic.COM."} {
		if p.Allowed(h, 443) {
			t.Errorf("%s allowed", h)
		}
	}
}

func TestPolicyPatternsAndLists(t *testing.T) {
	p, err := ParsePolicy(PolicyConfig{
		Allow:       []string{"*.example.com"},
		Passthrough: []string{"pinned.example.com", "*.bank.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Passthrough("pinned.example.com") || !p.Passthrough("api.bank.example") || p.Passthrough("other.example.com") {
		t.Error("passthrough matching wrong")
	}
	for _, h := range []string{"github.com", "api.github.com", "raw.githubusercontent.com", "registry.npmjs.org",
		"pypi.org", "upload.pypi.org", "hooks.slack.com", "discord.com", "mybucket.s3.amazonaws.com",
		"mybucket.s3.eu-west-1.amazonaws.com", "s3.us-east-2.amazonaws.com", "pastebin.com", "webhook.site", "gitlab.com",
		"registry-1.docker.io"} {
		if !p.PublicSurface(h) {
			t.Errorf("%s is not on the public-surface list", h)
		}
	}
	for _, h := range []string{"api.stripe.com", "sts.amazonaws.com", "db.internal", "example.com"} {
		if p.PublicSurface(h) {
			t.Errorf("%s is on the public-surface list", h)
		}
	}
}

func TestParsePolicyRejects(t *testing.T) {
	for _, bad := range [][]string{
		{"*"}, {"*.com:443x"}, {"exa mple.com"}, {"example.com:0"}, {"example.com:70000"}, {"10.0.0.0/33"}, {""}, {"*.a.*.b.*.c"},
	} {
		if _, err := ParsePolicy(PolicyConfig{Allow: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParsePolicy(PolicyConfig{Mode: "lenient"}); err == nil {
		t.Error("unknown mode accepted")
	}
}

func TestRegistriesAndDataHosts(t *testing.T) {
	p, err := ParsePolicy(PolicyConfig{Registries: []string{"artifacts.corp.example"}, DataHosts: []string{"*.s3.amazonaws.com", "db.internal"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"registry.npmjs.org", "files.pythonhosted.org", "proxy.golang.org", "static.crates.io",
		"repo.maven.apache.org", "registry-1.docker.io", "deb.debian.org", "binaries.prisma.sh", "artifacts.corp.example"} {
		if !p.Registry(h) {
			t.Errorf("%s is not a registry", h)
		}
	}
	if p.Registry("api.github.com") || p.Registry("example.com") {
		t.Error("ordinary host treated as a public registry")
	}
	if !p.DataHost("backups.s3.amazonaws.com") || !p.DataHost("db.internal") || p.DataHost("example.com") {
		t.Error("data host matching wrong")
	}
	if _, err := ParsePolicy(PolicyConfig{DataHosts: []string{"*"}}); err == nil {
		t.Error("bad data host pattern accepted")
	}
}

// A policy file: unknown fields are errors, so a misspelled key can't
// silently drop a rule.
func TestLoadPolicy(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, err := LoadPolicy(write("ok.json", `{"mode":"paranoid","allow":["github.com","db.internal:5432"]}`))
	if err != nil || p.Mode != ModeParanoid || !p.Allowed("db.internal", 5432) {
		t.Fatalf("%+v %v", p, err)
	}
	for name, path := range map[string]string{
		"unknown field": write("unknown.json", `{"allow":["a.com"],"alow":["b.com"]}`),
		"bad entry":     write("bad.json", `{"allow":["*"]}`),
		"not json":      write("notjson.json", `allow: a.com`),
		"absent":        dir + "/absent.json",
	} {
		if _, err := LoadPolicy(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A policy file can open databases, each by its address. A launch without one opens none.
func TestPolicyOnDatabases(t *testing.T) {
	for policy, want := range map[string]string{
		`{}`: "", `{"databases": ["localhost:5432", "db.dev.corp:6543"]}`: "localhost:5432 db.dev.corp:6543",
		`{"databases": ["localhost"]}`: "refused", `{"databases": ["*.dev.corp:5432"]}`: "refused", `{"databases": true}`: "refused",
	} {
		file := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(file, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		got := "refused"
		if p, err := LoadPolicy(file); err == nil {
			got = strings.Join(p.Databases(), " ")
		}
		if got != want {
			t.Errorf("%s: %s, want %s", policy, got, want)
		}
	}
	if p, err := LoadPolicy("../../deploy/default-policy.json"); err != nil || len(p.Databases()) != 0 {
		t.Errorf("the default policy opens some, %v", err)
	}
}

// deploy/default-policy.json, the policy to start from: package registries
// and GitHub's downloads, so installs work and nothing else is reachable.
func TestDefaultPolicyFile(t *testing.T) {
	p, err := LoadPolicy("../../deploy/default-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "index.crates.io", "services.gradle.org",
		// Gradle's hosts redirect here: distributions and plugin artifacts.
		"downloads.gradle.org", "plugins-artifacts.gradle.org",
		// Node for a Maven build (jhipster/jhipster-sample-app), its headers for
		// node-gyp (RobinBlomberg/kysely-codegen), the list of its versions
		// (semantic-release/semantic-release).
		"nodejs.org"} {
		if !p.Allowed(host, 443) {
			t.Errorf("%s is not allowed", host)
		}
		if !p.Registry(host) {
			t.Errorf("%s is no public registry for the gateway", host)
		}
	}
	// ./gradlew downloads Gradle first, and go a large module: both registries
	// send on to a host where anybody can put files. The proxy follows them
	// there (egress, sendon.go), so that these stay closed to the sandbox.
	for _, host := range []string{"services.gradle.org", "proxy.golang.org"} {
		if !p.SendsOn(host) {
			t.Errorf("%s: its redirects aren't followed", host)
		}
	}
	// Fonts and libraries that a build fetches: to read from, over HTTPS.
	for _, host := range []string{"fonts.googleapis.com", "fonts.gstatic.com", "fonts.bunny.net", "cdn.jsdelivr.net", "api.cdnjs.com", "cdn.sheetjs.com", "registry.npmjs.com", "packagist.org"} {
		if !p.Allowed(host, 443) || !p.ReadOnly(host) || p.Allowed(host, 80) || p.Allowed(host, 22) {
			t.Errorf("%s: isn't open for downloads over HTTPS, or for more", host)
		}
		if evil := host + ".evil.example"; p.Allowed(evil, 443) || p.Allowed("x."+host, 443) || p.Allowed("x"+host, 443) {
			t.Errorf("a host that looks like %s is open", host)
		}
	}
	if p.ReadOnly("registry.npmjs.org") {
		t.Error("the npm registry takes no POST any more")
	}
	if err := p.Allow("cdn.jsdelivr.net"); err != nil || p.ReadOnly("cdn.jsdelivr.net") || !p.Allowed("cdn.jsdelivr.net", 80) {
		t.Errorf("the user's allow doesn't open the rest of a host: %v", err)
	}
	for _, host := range []string{"github.com", "release-assets.githubusercontent.com", "storage.googleapis.com", "example.com", "api.anthropic.com",
		"gstatic.com", "www.gstatic.com", "cdnjs.cloudflare.com", "npmjs.com", "googleapis.com"} {
		if p.Allowed(host, 443) {
			t.Errorf("%s is allowed", host)
		}
	}
	// Composer, prebuilt files and install scripts: GitHub is open for what
	// needs no login (egress, github.go), which is no allow entry.
	for _, host := range []string{"github.com", "api.github.com", "codeload.github.com", "raw.githubusercontent.com"} {
		if !p.PublicGitHub(host) || p.Registry(host) {
			t.Errorf("%s: open for downloads %v, a registry %v", host, p.PublicGitHub(host), p.Registry(host))
		}
	}
}

// Only what the program names of GitHub's hosts, only if the policy says so,
// and never what the policy says something else about.
func TestPublicGitHub(t *testing.T) {
	hosts := []string{"github.com", "api.github.com", "codeload.github.com", "raw.githubusercontent.com", "GitHub.com."}
	others := []string{"gist.github.com", "uploads.github.com", "gist.githubusercontent.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
		"ghcr.io", "npm.pkg.github.com", "www.github.com", "o.github.io", "github.com.evil.example", "xgithub.com", "gitlab.com", "github.corp.example", ""}
	for _, c := range []struct {
		policy string
		open   bool
	}{
		{`{"public_github": true}`, true},
		{`{"public_github": true, "allow": ["github.com"]}`, true},
		{`{"public_github": false}`, false},
		{`{}`, false}, // a policy file from before it had the key, or that leaves it out
		{`{"allow": ["github.com", "api.github.com"]}`, false},
		{`{"public_github": true, "data_hosts": ["github.com", "*.github.com", "*.githubusercontent.com"]}`, false},
		{`{"public_github": true, "passthrough": ["github.com", "*.github.com", "*.githubusercontent.com"]}`, false},
		{`{"public_github": true, "uninspected": ["github.com", "*.github.com", "*.githubusercontent.com"]}`, false},
	} {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(c.policy), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := LoadPolicy(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if got := p.PublicGitHub(h); got != c.open {
				t.Errorf("%s: %s is open: %v", c.policy, h, got)
			}
		}
		for _, h := range others {
			if p.PublicGitHub(h) {
				t.Errorf("%s: %s is open", c.policy, h)
			}
		}
	}
}

// The paths whose files are shown as they are come through the policy as written.
func TestPolicyUnredacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"unredacted": ["demo/seeds/", "e2e/*/users.sql"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Unredacted(), " "); got != "demo/seeds/ e2e/*/users.sql" {
		t.Errorf("Unredacted() = %q", got)
	}
	if p, err := LoadPolicy("../../deploy/default-policy.json"); err != nil || len(p.Unredacted()) != 0 {
		t.Errorf("the default policy shows %v as it is, %v", p.Unredacted(), err)
	}
}
