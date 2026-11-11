package gateway

import (
	"os"
	"path/filepath"
	"testing"

	"redactproxy/internal/testkit"
)

// Host, port and address matching at the edges of the allowlist.
func TestBehaviorAllowlistEdges(t *testing.T) {
	p, err := ParsePolicy(PolicyConfig{Allow: []string{
		"example.com", "*.wild.example", "db.internal:5432", "any.internal:*",
		"10.1.0.0/16:5432", "192.0.2.7", "2001:db8::/32:443", "xn--mnchen-3ya.de", "*.com",
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		host string
		port uint16
		want bool
		gap  testkit.Gap
	}{
		{"exact host, https", "example.com", 443, true, testkit.Works},
		{"exact host, http", "example.com", 80, true, testkit.Works},
		{"upper case", "EXAMPLE.COM", 443, true, testkit.Works},
		{"trailing dot", "example.com.", 443, true, testkit.Works},
		{"other port on a default rule", "example.org", 8443, false, testkit.Works},
		{"ssh port on a default rule", "example.com", 22, false, testkit.Works},
		{"subdomain of an exact rule under another tld", "api.example.org", 443, false, testkit.Works},
		{"suffix trick", "example.com.evil.org", 443, false, testkit.Works},
		{"prefix trick", "notexample.org", 443, false, testkit.Works},
		{"wildcard: one label", "a.wild.example", 443, true, testkit.Works},
		{"wildcard: many labels", "a.b.c.wild.example", 443, true, testkit.Works},
		{"wildcard: the bare domain is not a subdomain", "wild.example", 443, false, testkit.Works},
		{"wildcard: empty label", ".wild.example", 443, false, testkit.Works},
		{"wildcard: empty middle label", "a..wild.example", 443, false, testkit.Works},
		{"port rule, its port", "db.internal", 5432, true, testkit.Works},
		{"port rule, port 443", "db.internal", 443, false, testkit.Works},
		{"every port", "any.internal", 1, true, testkit.Works},
		{"every port, highest", "any.internal", 65535, true, testkit.Works},
		{"address in range", "10.1.2.3", 5432, true, testkit.Works},
		{"address in range, other port", "10.1.2.3", 443, false, testkit.Works},
		{"address outside range", "10.2.0.1", 5432, false, testkit.Works},
		{"single address", "192.0.2.7", 443, true, testkit.Works},
		{"its neighbour", "192.0.2.8", 443, false, testkit.Works},
		{"IPv4-mapped IPv6 form of an allowed address", "::ffff:10.1.2.3", 5432, true, testkit.Works},
		{"IPv4-mapped IPv6 form of a refused address", "::ffff:10.2.0.1", 5432, false, testkit.Works},
		{"IPv6 in range", "2001:db8::1", 443, true, testkit.Works},
		{"IPv6 outside range", "2001:db9::1", 443, false, testkit.Works},
		{"an address never matches a host rule", "1.2.3.4", 443, false, testkit.Works},
		{"decimal form of an address is a name, not an address", "167838211", 5432, false, testkit.Works},
		{"hex form of an address", "0x0a010203", 5432, false, testkit.Works},
		{"punycode name", "xn--mnchen-3ya.de", 443, true, testkit.Works},
		{"the same name in unicode is another name", "münchen.de", 443, false, testkit.Works},
		{"userinfo is not part of a host", "example.com@evil.org", 443, false, testkit.Works},
		{"host with a port in it", "example.com:443", 443, false, testkit.Works},
		{"host with a path", "example.com/x", 443, false, testkit.Works},
		{"host with a NUL", "example.com\x00.evil.org", 443, false, testkit.Works},
		{"host with a newline", "example.com\n", 443, false, testkit.Works},
		{"empty host", "", 443, false, testkit.Works},
		{"a dot", ".", 443, false, testkit.Works},
		{"port zero", "any.internal", 0, true, testkit.Works},
		// Anthropic is refused whatever the allowlist says (R2).
		{"anthropic under a wide wildcard", "api.anthropic.com", 443, false, testkit.Works},
		{"anthropic, upper case and trailing dot", "API.Anthropic.COM.", 443, false, testkit.Works},
		{"claude.ai under a wide wildcard", "claude.com", 443, false, testkit.Works},
		{"a name that only ends like anthropic", "notanthropic.com", 443, true, testkit.Works},
		// Two trailing dots are not a name any resolver accepts.
		{"two trailing dots", "api.anthropic.com..", 443, false, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := p.Allowed(c.host, c.port)
			testkit.Check(t, c.gap, got == c.want, "Allowed(%q, %d) = %v, want %v", c.host, c.port, got, c.want)
		})
	}
}

// What a policy file may say. A rule that can't mean what it says is an
// error, so the proxy doesn't start with a wider policy than written.
func TestBehaviorPolicyParsing(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  PolicyConfig
		ok   bool
		gap  testkit.Gap
	}{
		{"empty policy", PolicyConfig{}, true, testkit.Works},
		{"paranoid mode", PolicyConfig{Mode: ModeParanoid}, true, testkit.Works},
		{"mode in another case", PolicyConfig{Mode: "Paranoid"}, false, testkit.Works},
		{"unknown mode", PolicyConfig{Mode: "off"}, false, testkit.Works},
		{"port 0", PolicyConfig{Allow: []string{"example.com:0"}}, false, testkit.Works},
		{"port 65536", PolicyConfig{Allow: []string{"example.com:65536"}}, false, testkit.Works},
		{"negative port", PolicyConfig{Allow: []string{"example.com:-1"}}, false, testkit.Works},
		{"port name", PolicyConfig{Allow: []string{"example.com:https"}}, false, testkit.Works},
		{"empty port", PolicyConfig{Allow: []string{"example.com:"}}, false, testkit.Works},
		{"no host", PolicyConfig{Allow: []string{":443"}}, false, testkit.Works},
		{"empty entry", PolicyConfig{Allow: []string{""}}, false, testkit.Works},
		{"bare star", PolicyConfig{Allow: []string{"*"}}, false, testkit.Works},
		{"bare star with every port", PolicyConfig{Allow: []string{"*:*"}}, false, testkit.Works},
		{"single label", PolicyConfig{Allow: []string{"localhost"}}, false, testkit.Works},
		{"url instead of host", PolicyConfig{Allow: []string{"https://example.com"}}, false, testkit.Works},
		{"host with a path", PolicyConfig{Allow: []string{"example.com/api"}}, false, testkit.Works},
		{"host with userinfo", PolicyConfig{Allow: []string{"user@example.com"}}, false, testkit.Works},
		{"host with a space", PolicyConfig{Allow: []string{"example .com"}}, false, testkit.Works},
		{"unicode host", PolicyConfig{Allow: []string{"münchen.de"}}, false, testkit.Works},
		{"label of 64 characters", PolicyConfig{Allow: []string{string(make64()) + ".com"}}, false, testkit.Works},
		{"bad prefix length", PolicyConfig{Allow: []string{"10.0.0.0/33"}}, false, testkit.Works},
		{"three wildcards", PolicyConfig{Allow: []string{"*.a*.b*.com"}}, false, testkit.Works},
		{"bad passthrough", PolicyConfig{Passthrough: []string{"*"}}, false, testkit.Works},
		{"bad registry", PolicyConfig{Registries: []string{"a b.com"}}, false, testkit.Works},
		{"bad data host", PolicyConfig{DataHosts: []string{""}}, false, testkit.Works},
		{"address with a port", PolicyConfig{Allow: []string{"10.0.0.1:22"}}, true, testkit.Works},
		// Debatable: "*.*" and "0.0.0.0/0:*" allow every destination, which
		// turns the allowlist off. A policy that wide should need a clearer
		// spelling than a pattern that looks like a typo.
		{"every host by pattern", PolicyConfig{Allow: []string{"*.*:*"}}, false, testkit.Wrong},
		// A bare IPv6 address is split at its last colon into host and port
		// and refused: an IPv6 rule works only with a port after it. IPv6 is
		// off in the sandbox (D-88), so this is cosmetic.
		{"bare IPv6 address", PolicyConfig{Allow: []string{"2001:db8::1"}}, true, testkit.Wrong},
		{"IPv6 range without a port", PolicyConfig{Allow: []string{"2001:db8::/32"}}, true, testkit.Wrong},
		{"IPv6 address with a port", PolicyConfig{Allow: []string{"2001:db8::1:443"}}, true, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParsePolicy(c.cfg)
			testkit.Check(t, c.gap, (err == nil) == c.ok, "ParsePolicy error = %v, want ok=%v", err, c.ok)
		})
	}
}

func make64() []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = 'a'
	}
	return b
}

// A policy file is read strictly: nothing in it is skipped silently.
func TestBehaviorPolicyFile(t *testing.T) {
	for _, c := range []struct {
		name, content string
		ok            bool
		gap           testkit.Gap
	}{
		{"valid", `{"mode":"paranoid","allow":["example.com"]}`, true, testkit.Works},
		{"empty object", `{}`, true, testkit.Works},
		{"empty file", ``, false, testkit.Works},
		{"not JSON", `allow: [example.com]`, false, testkit.Works},
		{"unknown key", `{"alow":["example.com"]}`, false, testkit.Works},
		{"key in another case is the same key", `{"ALLOW":["example.com"]}`, true, testkit.Works},
		{"allow is a string", `{"allow":"example.com"}`, false, testkit.Works},
		{"entry is a number", `{"allow":[443]}`, false, testkit.Works},
		{"an array, not an object", `["example.com"]`, false, testkit.Works},
		{"bad rule", `{"allow":["*"]}`, false, testkit.Works},
		{"truncated", `{"allow":["example.com"`, false, testkit.Works},
		// A second document after the first is dropped without a word; so is
		// the first value of a key written twice.
		{"a second document", `{"allow":["example.com"]} {"mode":"paranoid"}`, false, testkit.Wrong},
		{"text after the document", `{"allow":["example.com"]} trailing`, false, testkit.Wrong},
		{"a key twice", `{"mode":"paranoid","mode":"default"}`, false, testkit.Wrong},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.json")
			if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadPolicy(path)
			testkit.Check(t, c.gap, (err == nil) == c.ok, "LoadPolicy error = %v, want ok=%v", err, c.ok)
		})
	}
	t.Run("missing file", func(t *testing.T) {
		if _, err := LoadPolicy(filepath.Join(t.TempDir(), "none.json")); err == nil {
			t.Fatal("a missing policy file was accepted")
		}
	})
}

// The lists besides the allowlist match hosts the same way.
func TestBehaviorHostLists(t *testing.T) {
	p, err := ParsePolicy(PolicyConfig{
		Passthrough: []string{"pinned.example.com"}, Registries: []string{"npm.corp.example"}, DataHosts: []string{"*.data.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		got  bool
		want bool
	}{
		{"passthrough: exact", p.Passthrough("pinned.example.com"), true},
		{"passthrough: case and trailing dot", p.Passthrough("PINNED.example.com."), true},
		{"passthrough: subdomain is another host", p.Passthrough("a.pinned.example.com"), false},
		{"passthrough: suffix trick", p.Passthrough("pinned.example.com.evil.org"), false},
		{"passthrough: empty", p.Passthrough(""), false},
		{"registry: built in", p.Registry("registry.npmjs.org"), true},
		{"registry: added", p.Registry("npm.corp.example"), true},
		{"registry: lookalike", p.Registry("registry.npmjs.org.evil.org"), false},
		{"registry: a public surface is not a registry", p.Registry("gist.github.com"), false},
		{"data host: subdomain", p.DataHost("db.data.example"), true},
		{"data host: bare domain", p.DataHost("data.example"), false},
		{"public surface: github", p.PublicSurface("api.github.com"), true},
		{"public surface: s3 bucket", p.PublicSurface("bucket.s3.eu-west-1.amazonaws.com"), true},
		{"public surface: upper case", p.PublicSurface("GITHUB.COM"), true},
		{"public surface: lookalike", p.PublicSurface("github.com.evil.org"), false},
		{"public surface: private host", p.PublicSurface("git.corp.example"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.got != c.want {
				t.Errorf("got %v, want %v", c.got, c.want)
			}
		})
	}
}
