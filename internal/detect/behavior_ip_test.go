package detect

import (
	"fmt"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Behaviour of IP address detection (D-03: every IP address is a secret).
// The hostname and cloud-name suites (behavior_host_test.go,
// behavior_cloud_test.go) use the same case type and runner.

// ipCase is one case. It states the wanted behaviour; gap marks a case the
// code doesn't meet today.
type ipCase struct {
	name    string
	text    string
	domains []string // declared domains
	profile Profile
	// want lists the wanted findings of Scan as "type=value", in order,
	// with exact spans. ipNone wants no finding and an unchanged text; nil
	// leaves the spans open (gap cases, where a fix may choose its span).
	want []string
	hide []string // must not be readable after Redact
	keep []string // must be readable after Redact; a marker reads <type>
	gap  testkit.Gap
	note string // "accepted", "catchable" or "debatable", with the reason
}

var ipNone = []string{}

// ipShow replaces each marker with <type>, so a marker's hex digits can't
// be mistaken for text.
func ipShow(s string) string { return marker.Pattern.ReplaceAllString(s, "<$1>") }

func ipSpans(fs []Finding) string {
	var parts []string
	for _, f := range fs {
		parts = append(parts, fmt.Sprintf("%s:%s[%d:%d]=%q", f.Rule, f.Type, f.Start, f.End, f.Value))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// ipProblems compares the engine's behaviour on c with the wanted one.
func ipProblems(t *testing.T, e *Engine, c ipCase) []string {
	t.Helper()
	var problems []string
	fs := e.Scan(c.text, c.profile)
	if c.want != nil {
		ok := len(fs) == len(c.want)
		from := 0
		for i := 0; ok && i < len(c.want); i++ {
			typ, value, _ := strings.Cut(c.want[i], "=")
			at := strings.Index(c.text[from:], value)
			if at < 0 {
				t.Fatalf("bad case: %q is not in the text after offset %d", value, from)
			}
			start := from + at
			from = start + len(value)
			ok = fs[i].Start == start && fs[i].End == from && string(fs[i].Type) == typ
		}
		if !ok {
			problems = append(problems, fmt.Sprintf("findings %s, want %q", ipSpans(fs), c.want))
		}
	}
	res, err := e.Redact(c.text, c.profile, store.Origin{})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	out := ipShow(standin.Markers(e.store, res.Text))
	if c.want != nil && len(c.want) == 0 && res.Text != c.text {
		problems = append(problems, "the text changed")
	}
	for _, h := range c.hide {
		if strings.Contains(out, h) {
			problems = append(problems, fmt.Sprintf("%q is readable", h))
		}
	}
	for _, k := range c.keep {
		if !strings.Contains(out, k) {
			problems = append(problems, fmt.Sprintf("%q is not readable", k))
		}
	}
	if len(problems) > 0 {
		problems = append(problems, fmt.Sprintf("output %q", out))
		if c.note != "" {
			problems = append(problems, "note: "+c.note)
		}
	}
	return problems
}

func ipRun(t *testing.T, cases []ipCase) {
	t.Helper()
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.name] {
			t.Fatalf("duplicate case name %q", c.name)
		}
		seen[c.name] = true
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t, Config{DeclaredDomains: c.domains})
			problems := ipProblems(t, e, c)
			testkit.Check(t, c.gap, len(problems) == 0, "%q: %s", c.text, strings.Join(problems, "; "))
		})
	}
}

// ipSeq runs steps on one engine, so that later steps see the values the
// earlier ones registered (D-79).
func ipSeq(t *testing.T, name string, domains []string, steps []ipCase) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		e, _ := newEngine(t, Config{DeclaredDomains: domains})
		for _, c := range steps {
			problems := ipProblems(t, e, c)
			t.Run(c.name, func(t *testing.T) {
				testkit.Check(t, c.gap, len(problems) == 0, "%q: %s", c.text, strings.Join(problems, "; "))
			})
		}
	})
}

func TestBehaviorIPv4Ranges(t *testing.T) {
	// D-03: private and public ranges alike. Loopback and unspecified
	// addresses are every machine's, and no secrets; nor are the addresses
	// everyone knows (store.NonSecret).
	ranges := []struct{ name, addr string }{
		{"private 10/8", "10.0.0.5"},
		{"private 172.16/12", "172.16.254.3"},
		{"private 192.168/16", "192.168.1.10"},
		{"public", "52.14.23.67"},
		{"netmask", "255.255.255.0"},
		{"link-local", "169.254.10.20"},
		{"CGNAT", "100.64.0.1"},
	}
	cases := []ipCase{
		{name: "loopback", text: "connect to 127.0.0.1 now", want: ipNone},
		{name: "unspecified", text: "connect to 0.0.0.0 now", want: ipNone},
		{name: "public resolver", text: "connect to 8.8.8.8 now", want: ipNone},
		{name: "broadcast", text: "connect to 255.255.255.255 now", want: ipNone},
		{name: "metadata service", text: "connect to 169.254.169.254 now", want: ipNone},
		{name: "multicast", text: "connect to 224.0.0.251 now", want: ipNone},
		{name: "documentation TEST-NET-1", text: "connect to 192.0.2.1 now", want: ipNone},
		{name: "documentation TEST-NET-2", text: "connect to 198.51.100.2 now", want: ipNone},
		{name: "documentation TEST-NET-3", text: "connect to 203.0.113.7 now", want: ipNone},
	}
	for _, r := range ranges {
		cases = append(cases, ipCase{name: r.name, text: "connect to " + r.addr + " now",
			want: []string{"ip=" + r.addr}, keep: []string{"connect to <ip> now"}})
	}
	ipRun(t, cases)
}

func TestBehaviorIPv4Context(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "with port", text: "10.0.0.5:8080", want: []string{"ip=10.0.0.5"}, keep: []string{"<ip>:8080"}},
		{name: "CIDR mask is part of the value", text: "allow 10.0.0.0/8;", want: []string{"ip=10.0.0.0/8"}, keep: []string{"allow <ip>;"}},
		{name: "host route /32", text: "192.168.1.1/32", want: []string{"ip=192.168.1.1/32"}},
		{name: "interface address with mask", text: "10.0.0.5/24 dev eth0", want: []string{"ip=10.0.0.5/24"}, keep: []string{"dev eth0"}},
		{name: "mask over 32 is not a mask", text: "10.0.0.0/33", want: []string{"ip=10.0.0.0"}, keep: []string{"<ip>/33"}},
		{name: "dotted netmask", text: "192.168.1.10/255.255.255.0", want: []string{"ip=192.168.1.10", "ip=255.255.255.0"}},
		{name: "CIDR list", text: "192.168.1.0/24,192.168.2.0/24", want: []string{"ip=192.168.1.0/24", "ip=192.168.2.0/24"}},
		{name: "in a URL", text: "http://10.0.0.5/admin", want: []string{"ip=10.0.0.5"}, keep: []string{"http://<ip>/admin"}},
		{name: "in a URL with port and query", text: "http://10.0.0.5:8080/admin?x=1", want: []string{"ip=10.0.0.5"}, keep: []string{"http://<ip>:8080/admin?x=1"}},
		{name: "URL path that starts with digits", text: "http://10.0.0.5/24h-report", hide: []string{"10.0.0.5"}, keep: []string{"/24h-report"},
			gap: testkit.Wrong, note: "the path start /24 is taken for a CIDR mask; the model sees http://<ip>h-report"},
		{name: "URL path of one digit", text: "GET http://10.0.0.5/2 HTTP/1.1", hide: []string{"10.0.0.5"}, keep: []string{"<ip>/2 HTTP"},
			gap: testkit.Wrong, note: "debatable: /2 could be a mask, but after a URL host it is a path"},
		{name: "in square brackets", text: "[10.0.0.5]", want: []string{"ip=10.0.0.5"}, keep: []string{"[<ip>]"}},
		{name: "in parentheses", text: "Connected to host (10.0.0.5) port 5432", want: []string{"ip=10.0.0.5"}, keep: []string{"(<ip>) port 5432"}},
		{name: "in quotes", text: `"10.0.0.5"`, want: []string{"ip=10.0.0.5"}},
		{name: "glued to letters", text: "host10.0.0.5port", want: []string{"ip=10.0.0.5"}, keep: []string{"host<ip>port"}},
		{name: "key=value", text: "addr=10.0.0.5;", want: []string{"ip=10.0.0.5"}, keep: []string{"addr=<ip>;"}},
		{name: "comma list", text: "10.0.0.5,10.0.0.6,10.0.0.7", want: []string{"ip=10.0.0.5", "ip=10.0.0.6", "ip=10.0.0.7"}},
		{name: "a section's number", text: `0.0.0.0/32,"""This host on this network""","[RFC 1122, Section 3.2.1.3]",1981-09`, want: ipNone,
			note: "plausible's registry of special networks; catchable: Section before four short numbers"},
		{name: "range of two addresses", text: "10.0.0.1-10.0.0.9", want: []string{"ip=10.0.0.1", "ip=10.0.0.9"}, keep: []string{"<ip>-<ip>"}},
		{name: "range with dots", text: "10.0.0.1..10.0.0.9", want: []string{"ip=10.0.0.1", "ip=10.0.0.9"}},
		{name: "range with a short end", text: "10.0.0.1-9", want: []string{"ip=10.0.0.1"}, keep: []string{"<ip>-9"}},
		{name: "end of a sentence", text: "It listens at 10.0.0.5. Next step", want: []string{"ip=10.0.0.5"}, keep: []string{"<ip>. Next"}},
		{name: "before a line break", text: "192.168.1.1\n", want: []string{"ip=192.168.1.1"}},
		{name: "ssh user at address", text: "ssh root@10.0.0.5 -p 22", want: []string{"ip=10.0.0.5"}, keep: []string{"ssh root@<ip> -p 22"}},
		{name: "scp target", text: "10.0.0.5:/srv/data", want: []string{"ip=10.0.0.5"}, keep: []string{"<ip>:/srv/data"}},
		{name: "ifconfig line", text: "inet 10.0.0.5 netmask 255.255.255.0 broadcast 10.0.0.255",
			want: []string{"ip=10.0.0.5", "ip=255.255.255.0", "ip=10.0.0.255"}},
		{name: "dns server with port sign", text: "10.0.0.5#53", want: []string{"ip=10.0.0.5"}, keep: []string{"<ip>#53"}},
		{name: "docker port mapping", text: "-p 10.0.0.5:8080:80", want: []string{"ip=10.0.0.5"}, keep: []string{"<ip>:8080:80"}},
		{name: "two public resolvers", text: "dns 1.1.1.1 and 8.8.4.4", want: ipNone},
		{name: "reverse lookup command", text: "dig -x 10.128.0.5", want: []string{"ip=10.128.0.5"}},
		{name: "wildcard DNS suffix xip.io", text: "192.168.1.1.xip.io", want: []string{"ip=192.168.1.1"}, keep: []string{"<ip>.xip.io"}},
	})
}

func TestBehaviorIPv4Malformed(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "octet over 255 first", text: "256.1.1.1", want: ipNone},
		{name: "octet 999", text: "999.20.30.40", want: ipNone},
		{name: "octet over 255 last", text: "10.0.0.256", want: ipNone},
		{name: "five parts", text: "1.2.3.4.5", want: ipNone},
		{name: "six parts", text: "10.0.0.5.6.7", want: ipNone},
		{name: "three parts", text: "1.2.3", want: ipNone},
		{name: "decimal number", text: "12.34", want: ipNone},
		{name: "thousands separators", text: "price 1.250.000.000", want: ipNone},
		{name: "comma separated numbers", text: "1,2,3,4", want: ipNone},
		{name: "two decimals glued", text: "lat 41.0082.28.9784", want: ipNone},
		// ping and curl accept leading zeros (some read them as octal), so the
		// address is still usable and still an address.
		{name: "leading zeros in every octet", text: "010.000.000.005", hide: []string{"010.000.000.005"}, gap: testkit.Leak,
			note: "catchable: four dotted groups of at most three digits"},
		{name: "leading zero in the last octet", text: "ping 10.0.0.05", hide: []string{"10.0.0.05"}, gap: testkit.Leak, note: "catchable"},
		{name: "leading zero in the middle", text: "192.168.01.1", hide: []string{"192.168.01.1"}, gap: testkit.Leak, note: "catchable"},
		// A network written without its host part tells as much as its CIDR
		// block, which is redacted.
		{name: "host part as x", text: "192.168.1.x", hide: []string{"192.168.1"}, gap: testkit.Leak, note: "catchable: three octets and a placeholder"},
		{name: "host part as star", text: "192.168.1.*", hide: []string{"192.168.1"}, gap: testkit.Leak, note: "catchable"},
		{name: "host part as bracket range", text: "10.0.0.[1-9]", hide: []string{"10.0.0."}, gap: testkit.Leak, note: "catchable"},
		{name: "three octets and a dot", text: "192.168.1.", want: ipNone, note: "accepted: a three-part number is a version far more often"},
		{name: "short form 10.1", text: "ping 10.1", want: ipNone, note: "accepted: inet_aton short forms look like decimals"},
	})
}

func TestBehaviorIPv4LookAlikes(t *testing.T) {
	// Kept today.
	for _, text := range []string{
		"v1.2.3.4", "V1.2.3.4", "version 1.2.3.4", "version: 10.2.3.4", `Version="1.2.3.4"`, "ver 1.2.3.4",
		"pkg==1.2.3.4", "pkg>=1.2.3.4", "pkg~=1.2.3.4", `"dep": "^1.2.3.4"`, `"dep": "~1.2.3.4"`,
		"golang.org/x/tools v0.1.2.3", "node-v18.17.1.0", "assembly version 4.0.0.0",
		// These are safe only because one part is over 255.
		"Chrome/120.0.6099.71", "Mozilla/5.0 (X11) Chrome/120.0.6099.71 Safari/537.36",
		"Microsoft Windows [Version 10.0.19045.3803]", "Edge 120.0.2210.91", "release 4.18.0.305",
		"OID 1.3.6.1.4.1", "1.3.6.1.4.1.311.21.20",
		"2024.01.02.3", "build 2024.1.2.3",
	} {
		t.Run("kept/"+text, func(t *testing.T) { expectKept(t, testkit.Works, Config{}, text, ProfileDefault) })
	}
	// Redacted today although the context says "version", "OID" or "section".
	ipRun(t, []ipCase{
		{name: "interpreter version", text: "python 3.11.4.1", want: ipNone, gap: testkit.FalsePositive, note: "catchable: follows a program name"},
		{name: "interpreter banner", text: "Python 3.11.4.1 on darwin", want: ipNone, gap: testkit.FalsePositive},
		{name: "user agent product", text: "Firefox/121.0.1.2", want: ipNone, gap: testkit.FalsePositive, note: "catchable: Name/x.y.z.w"},
		{name: "kernel version", text: "kernel 5.15.0.91", want: ipNone, gap: testkit.FalsePositive},
		{name: "firmware version", text: "firmware 1.2.3.4", want: ipNone, gap: testkit.FalsePositive},
		{name: "package with version", text: "nuget Newtonsoft.Json 13.0.3.1", want: ipNone, gap: testkit.FalsePositive},
		{name: "assembly attribute", text: `AssemblyVersion("1.0.0.0")`, want: ipNone, gap: testkit.FalsePositive, note: "catchable: the word Version is glued to the bracket"},
		{name: "short OID", text: "OID 1.3.6.1", want: ipNone},
		{name: "X.509 extension OID", text: "2.5.29.17", want: []string{"ip=2.5.29.17"}, note: "accepted: without context it is an address"},
		{name: "section number", text: "see section 1.2.3.4 of the spec", want: ipNone},
		{name: "section sign", text: "§ 3.2.1.4 Overview", want: ipNone},
		{name: "semver build metadata", text: "1.0.0+build.1.2.3.4", want: ipNone, gap: testkit.FalsePositive, note: "catchable: part of a longer dotted token"},
		{name: "semver pre-release", text: "1.0.0-rc.1.2.3.4", want: ipNone, gap: testkit.FalsePositive},
		{name: "snapshot version", text: "1.2.3.4-SNAPSHOT", want: ipNone, gap: testkit.FalsePositive},
		{name: "shared library name", text: "libfoo.so.1.2.3.4", want: ipNone, gap: testkit.FalsePositive},
		{name: "tarball name", text: "foo-1.2.3.4.tar.gz", want: ipNone, gap: testkit.FalsePositive, note: "catchable: name-version.ext"},
		{name: "deb package name", text: "foo_1.2.3.4_amd64.deb", want: ipNone, gap: testkit.FalsePositive},
		{name: "minified script name", text: "jquery-1.2.3.4.min.js", want: ipNone, gap: testkit.FalsePositive},
		{name: "docker image tag", text: "image: nginx:1.25.3.1", want: ipNone},
		{name: "node stack trace path", text: "at Object.<anonymous> (/app/node_modules/pkg-1.2.3.4/index.js:10:5)", want: ipNone, gap: testkit.FalsePositive},
		{name: "python traceback path", text: `File "/usr/lib/python3/site-packages/foo-1.2.3.4-py3.11.egg/foo.py", line 12`, want: ipNone, gap: testkit.FalsePositive},
		{name: "lockfile resolved URL", text: "resolved https://registry.npmjs.org/x/-/x-1.2.3.4.tgz", want: ipNone, gap: testkit.FalsePositive},
		// Without any context four small numbers are an address (D-03).
		{name: "bare four-part number", text: "1.2.3.4", want: []string{"ip=1.2.3.4"}, note: "accepted: nothing says it is a version"},
		{name: "assigned four-part number", text: "x=1.2.3.4", want: []string{"ip=1.2.3.4"}},
		{name: "reversed octets are an address too", text: "1.1.168.192", want: []string{"ip=1.1.168.192"}},
	})
}

func TestBehaviorIPInJSON(t *testing.T) {
	ipRun(t, []ipCase{
		// A JSON document is redacted string by string, so the value loses
		// the key that says it is a version.
		{name: "package.json version", text: `{"version": "1.2.3.4"}`, want: ipNone},
		{name: "version key in a JSON fragment", text: `"version": "1.2.3.4"`, want: ipNone},
		{name: "dependency version", text: `{"dependencies": {"left-pad": "1.2.3.4"}}`, want: ipNone, gap: testkit.FalsePositive,
			note: "debatable: only the file (package.json) says these are versions"},
		{name: "server address", text: `{"server": "10.0.0.5"}`, want: []string{"ip=10.0.0.5"}, keep: []string{`{"server": "<ip>"}`}},
		{name: "address in an escaped nested document", text: testkit.NestedArgs("ping 10.0.0.5"), hide: []string{"10.0.0.5"}},
	})
}

func TestBehaviorIPv4Notations(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "IPv4-mapped IPv6", text: "::ffff:192.168.1.1", want: []string{"ip=::ffff:192.168.1.1"}},
		{name: "IPv4-mapped IPv6 in hex", text: "::ffff:c0a8:101", want: []string{"ip=::ffff:c0a8:101"}},
		{name: "decimal integer", text: "ip 3232235777", hide: []string{"3232235777"}, gap: testkit.Leak,
			note: "accepted: a bare integer can't be known to be an address"},
		{name: "decimal integer as URL host", text: "http://3232235777/", hide: []string{"3232235777"}, gap: testkit.Leak,
			note: "catchable: an all-digit URL host"},
		{name: "hex integer", text: "0xC0A80101", hide: []string{"C0A80101"}, gap: testkit.Leak, note: "accepted: any 32-bit hex constant looks the same"},
		{name: "hex integer as URL host", text: "http://0xC0A80101/admin", hide: []string{"C0A80101"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "dotted octal", text: "0300.0250.0001.0001", hide: []string{"0300.0250"}, gap: testkit.Leak, note: "catchable: four dotted groups with leading zeros"},
		{name: "dotted hex", text: "0xC0.0xA8.0x01.0x01", hide: []string{"0xC0.0xA8"}, gap: testkit.Leak, note: "catchable"},
		{name: "dashed", text: "192-168-1-1", hide: []string{"192-168-1-1"}, gap: testkit.Leak,
			note: "accepted without context (dates, part numbers); catchable after ip- or before a cloud suffix, see the cloud suite"},
		{name: "underscored", text: "192_168_1_1", hide: []string{"192_168_1_1"}, gap: testkit.Leak, note: "accepted without context"},
		{name: "underscored after ip", text: "ip_10_0_1_23", hide: []string{"10_0_1_23"}, gap: testkit.Leak, note: "catchable: the ip prefix"},
		{name: "space separated", text: "192 168 1 1", hide: []string{"192 168 1 1"}, gap: testkit.Leak, note: "accepted: four numbers"},
		{name: "spaces around the dots", text: "192 . 168 . 1 . 1", hide: []string{"168 . 1"}, gap: testkit.Leak, note: "accepted"},
		{name: "defanged with square brackets", text: "192[.]168[.]1[.]1", hide: []string{"192[.]168"}, gap: testkit.Leak,
			note: "catchable: a fixed notation of incident reports"},
		{name: "defanged last dot", text: "192.168.1[.]1", hide: []string{"192.168.1"}, gap: testkit.Leak, note: "catchable"},
		{name: "defanged with parentheses", text: "192(.)168(.)1(.)1", hide: []string{"192(.)168"}, gap: testkit.Leak, note: "catchable"},
	})
}

func TestBehaviorIPv6(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "full", text: "2a01:04f8:85a3:0000:0000:8a2e:0370:7334", want: []string{"ip=2a01:04f8:85a3:0000:0000:8a2e:0370:7334"}},
		{name: "compressed", text: "2a01:4f8:85a3::8a2e:370:7334", want: []string{"ip=2a01:4f8:85a3::8a2e:370:7334"}},
		{name: "in a sentence", text: "server 2a01:4f8::1 ok", want: []string{"ip=2a01:4f8::1"}, keep: []string{"server <ip> ok"}},
		{name: "upper case", text: "2A01:4F8::1", want: []string{"ip=2A01:4F8::1"}},
		{name: "eight short groups", text: "2a01:4f8:0:0:0:0:0:1", want: []string{"ip=2a01:4f8:0:0:0:0:0:1"}},
		{name: "loopback", text: "::1", want: ipNone},
		{name: "documentation", text: "server 2001:db8::1 ok", want: ipNone},
		{name: "unspecified in brackets", text: "bind [::]:8080", want: ipNone},
		{name: "unspecified bare", text: "listen ::", want: ipNone, note: "accepted: a bare :: is the scope operator in code and tells nothing"},
		{name: "link-local", text: "fe80::1", want: []string{"ip=fe80::1"}},
		{name: "unique local", text: "fd12:3456:789a::1", want: []string{"ip=fd12:3456:789a::1"}},
		{name: "multicast", text: "ff02::1", want: ipNone},
		{name: "with zone", text: "fe80::1%eth0", want: []string{"ip=fe80::1%eth0"}},
		{name: "with URL-encoded zone", text: "fe80::1%25eth0", want: []string{"ip=fe80::1%25eth0"}},
		{name: "with zone in brackets", text: "[fe80::1%eth0]:22", want: []string{"ip=fe80::1%eth0"}, keep: []string{"[<ip>]:22"}},
		{name: "network with prefix length", text: "2a01:4f8::/32", want: []string{"ip=2a01:4f8::/32"}},
		{name: "address with prefix length", text: "2a01:4f8::1/64", want: []string{"ip=2a01:4f8::1/64"}},
		{name: "short network", text: "fd00::/8", want: []string{"ip=fd00::/8"}},
		{name: "in a URL bracket", text: "http://[2a01:4f8::1]:8080/", want: []string{"ip=2a01:4f8::1"}, keep: []string{"http://[<ip>]:8080/"}},
		{name: "loopback in a URL bracket", text: "http://[::1]/", want: ipNone},
		{name: "bracket with port", text: "[2a01:4f8::1]:443", want: []string{"ip=2a01:4f8::1"}, keep: []string{"[<ip>]:443"}},
		{name: "IPv4-mapped", text: "::ffff:10.0.0.5", want: []string{"ip=::ffff:10.0.0.5"}},
		{name: "IPv4-mapped in a URL", text: "http://[::ffff:10.0.0.5]/", want: []string{"ip=::ffff:10.0.0.5"}},
		{name: "NAT64", text: "64:ff9b::198.18.0.33", want: []string{"ip=64:ff9b::198.18.0.33"}},
		{name: "end of a sentence", text: "Use 2a01:4f8::1. Then", want: []string{"ip=2a01:4f8::1"}, keep: []string{"<ip>. Then"}},
		{name: "comma list", text: "2a01:4f8::1,2a01:4f8::2", want: []string{"ip=2a01:4f8::1", "ip=2a01:4f8::2"}},
		{name: "key=value", text: "addr=2a01:4f8::1;", want: []string{"ip=2a01:4f8::1"}},
		{name: "unbracketed port is swallowed", text: "2a01:4f8::1:8080", want: []string{"ip=2a01:4f8::1:8080"},
			note: "accepted: without brackets the port is a valid last group"},
		{name: "nine groups", text: "1:2:3:4:5:6:7:8:9", want: ipNone},
		// Not the numbers of a colour (TestBehaviorIPv6LookAlikes).
		{name: "where a colour can stand", text: `parameters: "fd38:2::255:0:0"`, want: []string{"ip=fd38:2::255:0:0"}},
		{name: "a colour's start and a letter", text: `parameters: "38:2::25f:0:0"`, want: []string{"ip=38:2::25f:0:0"}},
		{name: "a colour's start and a number over 255", text: `parameters: "38:2::256:0:0"`, want: []string{"ip=38:2::256:0:0"}},
		{name: "behind a word and a colon", text: "v=spf1 ip6:2a01:4f8::/32 -all", hide: []string{"2a01:4f8"}, gap: testkit.Leak,
			note: "catchable: the word before the colon is no group; an address known from elsewhere is found"},
		{name: "a colon behind it", text: "From 2a01:4f8::1: icmp_seq=1 Destination unreachable", hide: []string{"2a01:4f8"}, gap: testkit.Leak,
			note: "catchable: what follows the colon is no group; an address known from elsewhere is found"},
		{name: "not hex", text: "2a01:4f8::g", want: ipNone},
		// Short forms are valid addresses, but in practice they are code.
		{name: "short form 1::2", text: "1::2", want: ipNone, note: "accepted: Python slices look the same"},
		{name: "short form ::2", text: "::2", want: ipNone, note: "accepted"},
		{name: "letters only", text: "dead:beef::cafe", hide: []string{"dead:beef::cafe"}, gap: testkit.Leak,
			note: "debatable: a valid address, and with two separators it is unlikely to be code; rare in practice"},
		{name: "letters only, one separator", text: "cafe::babe", want: ipNone, note: "accepted: reads as a scoped identifier"},
	})
}

func TestBehaviorIPv6LookAlikes(t *testing.T) {
	// A MAC address is kept: the design lists IP addresses and hostnames as
	// network secrets, not hardware addresses. Debatable: it identifies a
	// device and its vendor. It must at least never get an ip marker.
	for _, text := range []string{
		"at 12:34:56", "12:34:56.789", "2024-01-02T12:34:56Z", "2024-01-02 12:34:56,789", "00:00:00", "uptime 1:02:03", "1:02:03:04",
		"mac 00:1a:2b:3c:4d:5e", "ether 02:42:ac:11:00:02", "00:1A:2B:3C:4D:5E", "00-1A-2B-3C-4D-5E", "001a.2b3c.4d5e",
		"std::vector<int> v;", "a::b::c", "Foo::Bar::baz()", "std::chrono::seconds(5)", "abc::def", "db::add", "T::Output",
		"use std::collections::HashMap;", "crate::a::b", "impl fmt::Display for X", "io::Error",
		":symbol", "Foo::Bar.new(:a, :b)",
		"p::before { color: red }", "a::after", "::selection", "div::first-line",
		"SHA256:ab:cd:ef:01:23:45:67:89",
		"fingerprint ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89",
		"MD5 16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48",
		"SHA1 Fingerprint=AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01",
		"nginx@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		"x = a[1::2]", "a[::2]", "a[::-1]", "{a: 1, b: 2}",
		"ratio 16:9:4", "verse 3:16:2", "port mapping 8080:80:tcp", "0000:00:1f.2 SATA controller", "ID 1234:5678", "10::20",
		`C:\Users\x`,
		// Colours of a terminal, with nothing or a number for their space.
		`raw_sequence: "\x1B[38:2::255:0:0m", parameters: "38:2::255:0:0"`, // sharkdp/bat
		`"1;48:2::10:20:30"`, `"58:2::0:0:255"`, `"38:2:1::20:30"`, `"38:2:0:255:0:0:0:1"`,
	} {
		t.Run("kept/"+text, func(t *testing.T) { expectKept(t, testkit.Works, Config{}, text, ProfileDefault) })
	}
	ipRun(t, []ipCase{
		{name: "Rust float method", text: "f64::add(1.0, 2.0)", want: ipNone, gap: testkit.FalsePositive,
			note: "catchable: two groups, the second without a digit, followed by a bracket"},
		{name: "C++ scope of hex-like names", text: "Abc1::Def2", want: ipNone, gap: testkit.FalsePositive, note: "debatable: valid as an address"},
		{name: "year scope", text: "2024::01", want: ipNone, gap: testkit.FalsePositive, note: "debatable"},
		{name: "eight-byte key id", text: "key id 01:23:45:67:89:ab:cd:ef", want: ipNone, gap: testkit.FalsePositive,
			note: "catchable: eight groups of exactly two digits are bytes, not an address"},
		{name: "EUI-64 hardware address", text: "00:1a:2b:ff:fe:3c:4d:5e", want: ipNone, gap: testkit.FalsePositive, note: "same rule as the 6-byte MAC, which is kept"},
		{name: "fibre channel WWN", text: "wwn 50:06:01:60:3b:a0:1c:2f", want: ipNone, gap: testkit.FalsePositive, note: "catchable: eight two-digit groups"},
		{name: "truncated fingerprint", text: "ab:cd:ef:01:23:45:67:89", want: ipNone, gap: testkit.FalsePositive},
	})
}

func TestBehaviorIPKnownValues(t *testing.T) {
	// Once an address is in the store it is matched as a plain substring
	// (D-79), without the boundaries and the version context of the rule.
	ipSeq(t, "address seen first", nil, []ipCase{
		{name: "first sight", text: "10.0.0.5", want: []string{"ip=10.0.0.5"}},
		{name: "same marker again", text: "ping 10.0.0.5", want: []string{"ip=10.0.0.5"}},
		{name: "inside a five-part number", text: "110.0.0.5.2", want: ipNone, gap: testkit.FalsePositive,
			note: "a fresh engine keeps this; the known address is cut out of the middle, the safe side, and is put back there (address_test.go)"},
		{name: "after the version prefix", text: "v10.0.0.5", want: ipNone, gap: testkit.FalsePositive,
			note: "debatable: a fresh engine keeps it as a version; hiding a known address everywhere is the safe side"},
		{name: "dashed form of a known address", text: "10-0-0-5.nip.io", hide: []string{"10-0-0-5"}, gap: testkit.Leak,
			note: "catchable: the dotted form is known, the dashed form could be matched as one of its encodings"},
		{name: "ip- form of a known address", text: "ip-10-0-0-5", want: []string{"ip=10-0-0-5"}},
	})
	ipSeq(t, "address inside a longer number", nil, []ipCase{
		{name: "first sight", text: "192.168.1.10", want: []string{"ip=192.168.1.10"}},
		{name: "digits on both sides", text: "2192.168.1.100", want: ipNone, gap: testkit.FalsePositive,
			note: "the output is 2<ip>0: not an address, and the known one is cut out of a number, the safe side"},
		{name: "a number behind it", text: "build 192.168.1.10.7", want: []string{"ip=192.168.1.10"},
			note: "a build number to a fresh engine; tcpdump writes an address and its port so"},
	})
}
