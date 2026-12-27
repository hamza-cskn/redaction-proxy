package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"redactproxy/internal/database"
	"redactproxy/internal/netutil"
)

// Mode is the de-redaction mode.
type Mode string

const (
	ModeDefault  Mode = "default"
	ModeParanoid Mode = "paranoid"
)

// PolicyConfig is the gateway's policy as written in its config file.
//
// Allow entries name the destinations the agent may reach:
//
//	example.com          the host on ports 80 and 443
//	*.example.com        any subdomain (one or more labels), ports 80 and 443
//	db.internal:5432     one port; "host:*" allows every port
//	10.1.0.0/16:5432     addresses, for connections to IP literals
type PolicyConfig struct {
	Mode  Mode     `json:"mode"`
	Allow []string `json:"allow"`
	// Downloads are hosts, written as in Allow and without a port, that a
	// program may only read from: GET and HEAD, on port 443.
	Downloads   []string `json:"downloads"`
	Passthrough []string `json:"passthrough"` // TLS not decrypted: pinned or embedded roots
	Registries  []string `json:"registries"`  // public package registries besides the built-in ones
	DataHosts   []string `json:"data_hosts"`  // hosts that hold your data: unscannable responses are blocked
	// Uninspected are hosts the sandbox may reach without inspection: raw
	// TCP, passthrough TLS, binary and archive responses. Their responses
	// are not redacted; strict mode refuses all of these
	// for any other host.
	Uninspected []string `json:"uninspected"`
	// PublicGitHub opens GitHub for what it gives to everybody: downloads
	// without a login (egress, github.go). Anything else there takes an allow
	// entry, as on every host.
	PublicGitHub bool `json:"public_github"`
	// Databases are open for a login that the proxy does, and for nothing else: "host:port"
	// each, localhost for the user's own computer (internal/database).
	Databases []string `json:"databases,omitempty"`
	// Unredacted are paths in the workspace whose files the agent reads as they are, beyond
	// the tests that are known by their names (detect.CheckShownPath says how a path is
	// written). Paranoid mode takes no notice of them.
	Unredacted []string `json:"unredacted,omitempty"`
}

// Policy decides where connections may go. It is safe for concurrent use.
type Policy struct {
	Mode        Mode
	mu          sync.RWMutex // guards allow, which the console adds to (Allow)
	allow       []allowRule
	downloads   []*regexp.Regexp
	passthrough []*regexp.Regexp
	registries  []*regexp.Regexp
	dataHosts   []*regexp.Regexp
	uninspected []*regexp.Regexp
	github      bool // PolicyConfig.PublicGitHub
	databases   []string
	unredacted  []string
}

type allowRule struct {
	entry  string         // as written
	host   *regexp.Regexp // nil for address rules
	prefix netip.Prefix
	ports  []uint16 // nil = every port
}

// neverAllowed are Anthropic's hosts. The agent reaches Anthropic only
// through the LLM endpoint, which redacts.
var neverAllowed = mustPatterns("anthropic.com", "*.anthropic.com", "claude.ai", "*.claude.ai", "claude.com", "*.claude.com")

// publicSurface are services where a request body can become public:
// de-redaction there goes into header and auth positions only.
var publicSurface = mustPatterns(
	"github.com", "*.github.com", "*.githubusercontent.com", "gist.github.com",
	"gitlab.com", "*.gitlab.com", "bitbucket.org", "*.bitbucket.org",
	"slack.com", "*.slack.com", "discord.com", "*.discord.com", "discordapp.com", "*.discordapp.com",
	"npmjs.org", "*.npmjs.org", "npmjs.com", "*.npmjs.com",
	"pypi.org", "*.pypi.org", "files.pythonhosted.org",
	"docker.io", "*.docker.io", "docker.com", "*.docker.com",
	"s3.amazonaws.com", "*.s3.amazonaws.com", "s3.*.amazonaws.com", "*.s3.*.amazonaws.com", "s3-*.amazonaws.com",
	"pastebin.com", "*.pastebin.com", "paste.ee", "hastebin.com", "webhook.site", "*.webhook.site",
	"requestbin.com", "*.requestbin.com", "*.pipedream.net", "ngrok.io", "*.ngrok.io", "*.ngrok-free.app",
	"transfer.sh", "file.io", "0x0.st",
)

// publicRegistries serve public packages: their archives pass unscanned.
var publicRegistries = mustPatterns(
	"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com", "files.pythonhosted.org", "pypi.org",
	"proxy.golang.org", "sum.golang.org", "crates.io", "static.crates.io", "index.crates.io",
	"rubygems.org", "*.rubygems.org", "repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org",
	"registry-1.docker.io", "production.cloudflare.docker.com", "auth.docker.io",
	"deb.debian.org", "security.debian.org", "archive.ubuntu.com", "security.ubuntu.com",
	"ports.ubuntu.com", "dl-cdn.alpinelinux.org", "packages.microsoft.com", "nuget.org", "api.nuget.org",
	"repo.anaconda.com", "conda.anaconda.org", "pkg.go.dev", "hex.pm", "repo.hex.pm", "builds.hex.pm", "packagist.org", "repo.packagist.org",
	"binaries.prisma.sh", // Prisma's engines, which its npm package fetches on install and generate
	"nodejs.org",         // Node and its headers, which Maven and Gradle builds and node-gyp fetch
)

// publishedFiles are the public registries that serve published files and
// nothing else: the same bytes to everyone, which the installer checks
// against a hash. The others answer with documents of their own as well.
var publishedFiles = mustPatterns(
	"files.pythonhosted.org", "proxy.golang.org", "sum.golang.org", "index.rubygems.org", "static.crates.io",
	"repo.maven.apache.org", "repo1.maven.org",
)

// sendingOn are the registries that keep files somewhere else and answer with
// a redirect to them, where the operator alone decides where that leads: the
// proxy follows it in the client's place (egress, sendon.go), so the host it
// leads to needn't be allowed.
//
//   - proxy.golang.org, Google's mirror of Go modules, sends the larger ones on
//     to its own bucket at storage.googleapis.com, with a URL that it signs. An
//     author chooses a module's path and versions, which show in the object's
//     name, and nothing of the host.
//   - services.gradle.org, Gradle's own, sends every distribution on to the
//     releases of its repository on GitHub, and GitHub to its host for them.
//     Nobody but Gradle publishes there.
//
// Both send on to hosts where anybody can put files, or read what is asked of
// them: a bucket, a repository. Allowing those would open them whole. The
// other registries of the default policy send on to registries (crates.io,
// plugins.gradle.org) or nowhere, and their redirects go to the client.
//
// It is a list of the program's, not of the policy's: a host that somebody
// else can make redirect must not get on it by a line in a file.
var sendingOn = mustPatterns("proxy.golang.org", "services.gradle.org")

// publicGitHub are the hosts that public_github opens, each for downloads
// without a login only. npm, pnpm and Yarn ask codeload themselves, for a
// dependency that is a repository on GitHub.
var publicGitHub = mustPatterns("github.com", "api.github.com", "codeload.github.com", "raw.githubusercontent.com")

// OnlyDownloads says what public_github opens, to the user and to the client.
const OnlyDownloads = "GitHub is open for downloads without a login only (release files, archives, raw files, git clone and fetch), over HTTPS"

// githubFiles are where GitHub sends such a download on to. The proxy follows,
// so the ones that hold a release's files stay closed to the sandbox: no
// program asks them on its own, GitHub signs each of their addresses.
var githubFiles = mustPatterns("codeload.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")

// LoadPolicy reads and validates a policy file.
func LoadPolicy(path string) (*Policy, error) {
	c, err := ReadPolicyConfig(path)
	if err != nil {
		return nil, err
	}
	return ParsePolicy(c)
}

// ReadPolicyConfig reads a policy file (JSON). Unknown fields are errors, so
// a misspelled key can't silently drop a rule.
func ReadPolicyConfig(path string) (PolicyConfig, error) {
	var c PolicyConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("policy: %w", err)
	}
	return c, nil
}

// ParsePolicy validates a policy.
func ParsePolicy(c PolicyConfig) (*Policy, error) {
	p := &Policy{Mode: c.Mode, registries: slices.Clone(publicRegistries), github: c.PublicGitHub, databases: c.Databases, unredacted: c.Unredacted}
	for _, e := range c.Databases {
		if _, err := database.Parse(e); err != nil {
			return nil, fmt.Errorf("policy databases %q: %w", e, err)
		}
	}
	switch p.Mode {
	case "":
		p.Mode = ModeDefault
	case ModeDefault, ModeParanoid:
	case "proxied": // a file, which may lie in the project, can't take the sandbox away
		return nil, errors.New("policy: \"proxied\" is no mode of a policy: it takes the sandbox away, so only the command line can ask for it, each time (redactproxy -proxied)")
	default:
		return nil, fmt.Errorf("policy: unknown mode %q", c.Mode)
	}
	for _, e := range c.Allow {
		r, err := parseAllow(e)
		if err != nil {
			return nil, err
		}
		p.allow = append(p.allow, r)
	}
	for _, list := range []struct {
		in  []string
		out *[]*regexp.Regexp
	}{{c.Downloads, &p.downloads}, {c.Passthrough, &p.passthrough}, {c.Registries, &p.registries}, {c.DataHosts, &p.dataHosts}, {c.Uninspected, &p.uninspected}} {
		for _, e := range list.in {
			re, err := hostPattern(e)
			if err != nil {
				return nil, err
			}
			*list.out = append(*list.out, re)
		}
	}
	return p, nil
}

// Allow adds one allow entry while the proxy runs: the console's "allow".
// The entry is checked as one of the policy file is. It allows a
// destination and nothing more: what is uninspected, passed through or a
// vendor's stays as the file says.
func (p *Policy) Allow(entry string) error {
	r, err := parseAllow(entry)
	if err != nil {
		return err
	}
	if host, _, _ := strings.Cut(entry, ":"); r.host != nil && p.Anthropic(host) {
		return fmt.Errorf("policy: %q: Anthropic's hosts are reached only through the proxy's LLM endpoint", entry)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.allow = append(p.allow, r)
	return nil
}

// Anthropic reports whether host is one of Anthropic's, which no allow
// entry opens.
func (p *Policy) Anthropic(host string) bool { return matchAny(neverAllowed, netutil.NormHost(host)) }

func parseAllow(e string) (allowRule, error) {
	host, port := e, ""
	if i := strings.LastIndexByte(e, ':'); i >= 0 {
		host, port = e[:i], e[i+1:]
	}
	r := allowRule{entry: e, ports: []uint16{80, 443}}
	switch port {
	case "":
		if strings.Contains(e, ":") {
			return r, fmt.Errorf("policy: %q: empty port", e)
		}
	case "*":
		r.ports = nil
	default:
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return r, fmt.Errorf("policy: %q: bad port", e)
		}
		r.ports = []uint16{uint16(n)}
	}
	if pfx, err := netip.ParsePrefix(host); err == nil {
		r.prefix = pfx.Masked()
		return r, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		r.prefix = netip.PrefixFrom(a, a.BitLen())
		return r, nil
	}
	if strings.Contains(host, "/") {
		return r, fmt.Errorf("policy: %q: bad address range", e)
	}
	re, err := hostPattern(host)
	if err != nil {
		return r, err
	}
	r.host = re
	return r, nil
}

var labelRE = regexp.MustCompile(`^(?:\*|[a-z0-9_*](?:[a-z0-9_*\-]{0,61}[a-z0-9_*])?)$`)

// hostPattern compiles a host pattern: a leading "*." matches one or more
// labels, and a "*" inside a label matches any run of label characters.
func hostPattern(p string) (*regexp.Regexp, error) {
	p = netutil.NormHost(p)
	labels := strings.Split(p, ".")
	if p == "" || p == "*" || len(labels) < 2 {
		return nil, fmt.Errorf("policy: %q: not a host pattern", p)
	}
	var b strings.Builder
	b.WriteString("^")
	wild := 0
	for i, l := range labels {
		if !labelRE.MatchString(l) {
			return nil, fmt.Errorf("policy: %q: bad label %q", p, l)
		}
		if strings.Contains(l, "*") {
			wild++
		}
		switch {
		case i == 0 && l == "*":
			b.WriteString(`(?:[a-z0-9_\-]+\.)+`)
			continue
		case l == "*":
			b.WriteString(`[a-z0-9_\-]+`)
		default:
			b.WriteString(strings.ReplaceAll(regexp.QuoteMeta(l), `\*`, `[a-z0-9_\-]*`))
		}
		if i < len(labels)-1 {
			b.WriteString(`\.`)
		}
	}
	if wild > 2 {
		return nil, errors.New("policy: " + p + ": too many wildcards")
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

func mustPatterns(ps ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(ps))
	for i, p := range ps {
		re, err := hostPattern(p)
		if err != nil {
			panic(err)
		}
		out[i] = re
	}
	return out
}

func matchAny(res []*regexp.Regexp, host string) bool {
	return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(host) })
}

// Allowed reports whether the agent may connect to host (a name or an IP
// literal) on port.
func (p *Policy) Allowed(host string, port uint16) bool {
	_, ok := p.AllowedBy(host, port)
	return ok
}

// AllowedBy is Allowed, with the allow entry that lets the connection
// through.
func (p *Policy) AllowedBy(host string, port uint16) (string, bool) {
	host = netutil.NormHost(host)
	if host == "" || matchAny(neverAllowed, host) {
		return "", false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, r := range p.allow {
		if r.matches(host, port) {
			return r.entry, true
		}
	}
	if port == 443 && matchAny(p.downloads, host) {
		return downloadsEntry, true
	}
	return "", false
}

// downloadsEntry is what AllowedBy says of a host that is open by PolicyConfig.Downloads.
const downloadsEntry = "downloads"

// ReadOnly reports whether host is open for GET and HEAD alone: an allow entry, the
// console's too, opens it for everything.
func (p *Policy) ReadOnly(host string) bool {
	entry, _ := p.AllowedBy(host, 443)
	return entry == downloadsEntry
}

// OnlyReads says of such a host what is open there, to the user and to the client.
const OnlyReads = "this host is open for downloads only (GET and HEAD, over HTTPS)"

// matches reports whether the rule allows host (normalized) on port.
func (r allowRule) matches(host string, port uint16) bool {
	if r.ports != nil && !slices.Contains(r.ports, port) {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return r.host == nil && r.prefix.Contains(addr.Unmap())
	}
	return r.host != nil && r.host.MatchString(host)
}

// Passthrough reports whether TLS to host is tunneled undecrypted.
func (p *Policy) Passthrough(host string) bool {
	return matchAny(p.passthrough, netutil.NormHost(host))
}

// Uninspected reports whether the user let host go uninspected.
func (p *Policy) Uninspected(host string) bool {
	return matchAny(p.uninspected, netutil.NormHost(host))
}

// Registry reports whether host is a public package registry.
func (p *Policy) Registry(host string) bool { return matchAny(p.registries, netutil.NormHost(host)) }

// PublishedFiles reports whether host serves nothing but files published to
// everyone. A registry that the user's policy adds never counts as one: it
// may be the company's own.
func (p *Policy) PublishedFiles(host string) bool {
	return matchAny(publishedFiles, netutil.NormHost(host))
}

// SendsOn reports whether the proxy follows host's redirects itself.
func (p *Policy) SendsOn(host string) bool { return matchAny(sendingOn, netutil.NormHost(host)) }

// Databases returns PolicyConfig.Databases.
func (p *Policy) Databases() []string { return p.databases }

// Unredacted returns PolicyConfig.Unredacted, as it was written: who reads the
// files says whether a path means anything.
func (p *Policy) Unredacted() []string { return p.unredacted }

// PublicGitHub reports whether host is one of GitHub's that is open for
// downloads without a login. A host that the policy says something about
// itself (it holds the user's data, or nobody looks into its connections) is
// what the policy says, and not this.
func (p *Policy) PublicGitHub(host string) bool {
	return p.github && matchAny(publicGitHub, netutil.NormHost(host)) &&
		!p.DataHost(host) && !p.Passthrough(host) && !p.Uninspected(host)
}

// GitHubFiles reports whether GitHub keeps on host what it sends a download
// on to.
func GitHubFiles(host string) bool { return matchAny(githubFiles, netutil.NormHost(host)) }

// DataHost reports whether host holds the user's data.
func (p *Policy) DataHost(host string) bool { return matchAny(p.dataHosts, netutil.NormHost(host)) }

// PublicSurface reports whether host is on the built-in list of services
// with public surfaces.
func (p *Policy) PublicSurface(host string) bool { return PublicSurface(host) }

// PublicSurface is that list itself.
func PublicSurface(host string) bool { return matchAny(publicSurface, netutil.NormHost(host)) }
