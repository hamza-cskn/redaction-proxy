package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Four numbers that are no address, and say so by where they stand. As one,
// a browser's version became 198.19.x.x, which no site knows, an algorithm one
// that no program knows, and an image one that no registry has. And from then
// on it was a known value: three PDF files with 141.0.0.0 in them were
// withheld (Stirling-Tools/Stirling-PDF).
func TestNumberIsNoAddressByItsPlace(t *testing.T) {
	for _, text := range []string{
		// The version of a generator (neozhu/CleanArchitectureWithBlazorServer).
		"    [global::System.CodeDom.Compiler.GeneratedCodeAttribute(\"System.Resources.Tools.StronglyTypedResourceBuilder\", \"17.0.0.0\")]\r\n",
		"<Assembly: GeneratedCode(\"xsd\", \"4.6.81.0\")>\n",
		// A program's version in a user agent (charmbracelet/crush,
		// Stirling-Tools/Stirling-PDF, faker-js/faker, pypi/warehouse,
		// lobsters/lobsters, thechangelog/changelog.com).
		"const BrowserUserAgent = \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\"\n",
		"      \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0\",\n",
		"exports[`userAgent 1`] = `\"Mozilla/5.0 (Linux; Android 6; SM-G998B) AppleWebKit/568.32 (KHTML, like Gecko) Chrome/94.2.20.15 Mobile Safari/544.38\"`;\n",
		"                    \"twine/3.1.1 pkginfo/1.5.0.1 requests/2.22.0 setuptools/45.2.0 \"\n",
		"  header User-Agent \"Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.0.1) Gecko/2008071615 Fedora/3.0.1-1.fc9 Firefox/3.0.1\"\n",
		"    \"Mozilla/5.0 (X11; U; Linux x86_64; fr; rv:1.8.1.3) Gecko/20070322 Firefox/2.0.0.3\": 0.07,\n",
		"        \"AppleCoreMedia/1.0.0.19E239 (iPhone; U; CPU OS 15_4 like Mac OS X; en_us)\",\n",
		"  assert_agent \"CEBrowser/2.5.2.4 CFNetwork/711.1.12 Darwin/14.0.0\"\n",
		"User-Agent: RestSharp/107.1.2.0\n",
		// The string of one, folded, and a piece of one (excalidraw/excalidraw,
		// composer/packagist).
		"  \"(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\";\n",
		"{% if 'Chrome/112.0.0.0' in app.request.headers.get('User-Agent') %}\n",
		// An algorithm, an extension of a certificate, an attribute
		// (node-saml/node-saml, Stirling-Tools/Stirling-PDF, brianc/node-postgres,
		// hashicorp/terraform-provider-aws, toss/es-toolkit).
		" *       \"@Name\": \"urn:oid:2.5.4.42\",\n",
		"const OID_COMMON_NAME = \"2.5.4.3\";\n",
		"          ObjectIdentifier = \"2.5.29.30\",\n",
		"The key usage has the OID 2.5.29.15.\n",
		"    case '1.3.101.110':\n",
		"        byte[] ext = cert.getExtensionValue(\"2.5.29.32\");\n",
		"ny=d7(),HCt=\"2.5.29.14\",jCt=\"2.5.29.15\",GCt=\"2.5.29.17\";ic.EXT=1\n",
		// A section of a standard, and the link to it (node-saml/node-saml,
		// authelia/authelia, go-gitea/gitea, drogonframework/drogon,
		// api-platform/demo, jesseduffield/lazygit).
		"// SAML 2.0 Metadata, sections 2.4.4 and 2.4.4.1, and its schema.\n",
		"// temporarily_unavailable is borrowed from RFC 6749 §4.1.2.1 because its\n",
		"\t// https://datatracker.ietf.org/doc/html/rfc6749#section-4.2.2.1\n",
		" * the requests were received. rfc2616-8.1.1.2\n",
		"which OIDC Core 1.0, Section 3.1.3.7, item 6 only allows\n",
		"\tAllOf []*Schema `json:\"allOf,omitempty\"` // section 10.2.1.1\n",
		// An image's tag (plausible/analytics, mindwendel/mindwendel,
		// paperless-ngx/paperless-ngx, typeorm/typeorm).
		"        image: clickhouse/clickhouse-server:25.11.5.8-alpine\n",
		"FROM hexpm/elixir:1.20.5-erlang-28.5.0.9-alpine-3.23.8 AS builder\n",
		"FROM --platform=$BUILDPLATFORM hexpm/elixir:1.20.5-erlang-28.5.0.9-alpine-3.23.8\n",
		"    container: hexpm/elixir:1.18.6-erlang-27.3.4.21-alpine-3.24.4\n",
		"  - image: docker.io/apache/tika:3.3.1.0\n",
		"    image: \"container-registry.oracle.com/database/free:23.26.3.0-lite\"\n",
		// A release: the link to it, what raised it, and its place in a list
		// of changes (lavalink-devs/Lavalink, gotson/komga,
		// paperless-ngx/paperless-ngx, auth0/java-jwt).
		"* Update lavaplayer to [`1.3.98.4`](https://github.com/Walkyst/lavaplayer-fork/releases/tag/1.3.98.4) which fixes\n",
		"app.url = \"https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_mac_hotspot_25.0.5.1_2.tar.gz\"\n",
		"- bump sqlite-jdbc from 3.45.0.0 to 3.46.1.3 ([b9cb0fe](https://github.com/gotson/komga/commits/b9cb0fe))\n",
		"- docker-compose(deps): bump apache/tika from 3.2.3.0 to 3.3.1.0 in /docker/compose\n",
		"- Bump `com.fasterxml.jackson.core:jackson-databind` to 2.13.4.2\n",
		"## 3.3.2.5\n* Update to a new version of Lavaplayer\n\n## 3.3.2.4\n* Update udp-queue\n\n## 3.3.2\n* Replaced /stats\n",
		"## 3.3.2.5\r\n* Update udp-queue\r\n\r\n## 3.3.2\r\n* Replaced /stats\r\n",
		"# Changes\n\n## [2.1.0.4] - 2024-03-01\n\n- Fix the build\n",
	} {
		if got := redactAll(t, ProfileDefault, text)[0]; got != text {
			t.Errorf("%q\nbecame %q", text, got)
		}
	}
}

// The counter-test: an address in the same places, or in ones that look
// like them, stays hidden.
func TestAddressWhereANumberWouldStand(t *testing.T) {
	for _, text := range []string{
		// The arguments of any other call than a generator's mark.
		"    [InlineData(\"StronglyTypedResourceBuilder\", \"%\")]\n",
		"var db = new GeneratedCodeServer(\"db-prod\", \"%\");\n",
		"[GeneratedCode(\"tool\", \"1.0\")] string host = \"%\";\n",
		// Java writes a host and its address with a slash between them, a
		// shell opens a connection by a path, and an address has one in one.
		"Connection to node 1 (kafka/%:9092) could not be established.\n",
		"Connected to db-prod/%\n",
		"Cluster(nodes=[kafka-1/52.14.23.61:9092 kafka-2/%:9092])\n",
		"[kafka-1/52.14.23.61 kafka-2/% kafka-3/52.14.23.63]\n",
		"exec 3<>/dev/tcp/%/5432\n",
		"GET https://api.corp-tools.io/hosts/%/status\n",
		"[%](https://wiki.corp-tools.io/hosts/%)\n",
		"\"GET / HTTP/1.1 web-1/%\"\n",
		"tcp/443 web-1/%\n",
		"java/17.0.2 web-1/%:8443 started\n",
		// The client beside its browser.
		"% - - [22/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 \"Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0 Safari/537.36\"\n",
		"\"Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0 Safari/537.36\" % 200\n",
		"Mozilla/5.0 (compatible; ourbot/1.0; +http://%/bot)\n",
		"srv:%\n",
		// A network, a range, and names that hold the words.
		"the RFC 1918 range (%/24), and\n",
		"section %/24\n",
		"[section]\nhost = %\n",
		"avoid %\n", "android: %\n", "void: %\n",
		"HOST=% OID=1.3.6.1.4.1\n",
		// A registry, and a host of a container.
		"    image: %:5000/app:1.4\n",
		"FROM %:5000/app:1.4\n",
		"    extra_hosts:\n      - \"db:%\"\n",
		"docker run --add-host db:% app\n",
		// A sentence that says "to".
		"- bump the timeout of connections to %\n",
		"Update the proxy to %\n",
		"Upgrade the gateway from % to a new machine\n",
		// A page about machines.
		"# Machines\n\n## %\n\nThe web server.\n\n## 52.14.23.61\n\nThe mail server.\n",
		"## %\n\n" + strings.Repeat("What the web server is there for.\n", 80) + "\n## 1.4.2\n\n- Fixes\n",
		"## % - the web server\n",
		"# % is down\n",
	} {
		for _, addr := range []string{"52.14.23.67", "10.4.8.15", "5.9.12.7", "10.0.0.5"} {
			if strings.Contains(text, "/24") {
				addr = addr[:strings.LastIndexByte(addr, '.')] + ".0"
			}
			line := strings.ReplaceAll(text, "%", addr)
			if got := redactAll(t, ProfileDefault, line)[0]; strings.Contains(got, addr) {
				t.Errorf("%q\nshows it: %q", line, got)
			}
		}
	}
	// An object's number has no shape of its own: without its word or
	// quotes it is an address (TestBehaviorIPv4LookAlikes).
	for _, text := range []string{"host = 2.5.4.10\n", "ping 2.5.29.17\n", "host: \"2.5.200.17\"\n", "'1.3.101.7'\n"} {
		if got := redactAll(t, ProfileDefault, text)[0]; got == text {
			t.Errorf("%q is shown", text)
		}
	}
}

// An address that another file has is one in these places too.
func TestKnownAddressWhereANumberWouldStand(t *testing.T) {
	const addr = "52.14.23.67"
	for _, line := range []string{
		"bump gateway to %\n",
		"urn:oid:%\n",
		"see /releases/tag/%\n",
		"    image: apache/tika:%\n",
		"## % - 2024-03-01\n",
		"Mozilla/5.0 (X11; en-US; rv:%) Gecko/20100101\n",
	} {
		line = strings.ReplaceAll(line, "%", addr)
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q by itself is %q", line, got)
		}
		if got := redactAll(t, ProfileDefault, "host: "+addr+"\n", line)[1]; strings.Contains(got, addr) {
			t.Errorf("%q shows a known address", line)
		}
	}
}

// A number that may as well be a version is hidden where it is, and is no known
// value: a registry's answer names every version of a package, and the request for
// one was held back when a comment had the same number.
func TestNumberLikeAVersionIsKnownNowhere(t *testing.T) {
	lists := []string{"{\"versions\":[\"%.1\",\"%\"]}", "activestorage-%.gem", "/org/aspectj/aspectjweaver/%/aspectjweaver-%.jar"}
	known := func(t *testing.T, p Profile, line, addr string) bool {
		t.Helper()
		eng, _ := newEngine(t, Config{})
		res, err := eng.RedactFile("notes.txt", strings.ReplaceAll(line, "%", addr), p, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Text, addr) {
			t.Errorf("%q shows %s: %q", line, addr, res.Text)
		}
		n := 0
		for _, list := range lists {
			list = strings.ReplaceAll(list, "%", addr)
			if got, _ := eng.MaskKnown(list); got != list {
				n++
			}
		}
		if n != 0 && n != len(lists) {
			t.Errorf("%q: %s is known in %d of %d places", line, addr, n, len(lists))
		}
		return n != 0
	}
	for _, line := range []string{
		"# (activestorage/app/models/active_storage/blob.rb, activestorage %).\n", // pglombardo/PasswordPusher
		"  # mattr_accessor :urls_expire_in, activestorage %), which\n",
		"- Update jackson-databind to % (fixes CVE-2020-25649) [\\#463](https://github.com/auth0/java-jwt)\n",          // auth0/java-jwt
		"| Storage | AWSSDK.S3 | % |\n",                                                                                // fullstackhero/dotnet-starter-kit
		"\"sourceUrl\": \"https://repo.jellyfin.org/releases/plugin/cover-art-archive/cover-art-archive_%.zip\",\n",    // jellyfin/jellyfin
		"\"moduleUrl\": \"https://repo1.maven.org/maven2/org/aspectj/aspectjweaver/%/aspectjweaver-%-sources.jar\",\n", // Stirling-Tools/Stirling-PDF
		"Kernel: from 4.4.63.30 to %\n",
	} {
		for _, v := range []string{"8.1.4.1", "4.6.85.25"} {
			if known(t, ProfileDefault, line, v) {
				t.Errorf("%q makes %s known", line, v)
			}
		}
		// What is written like an address is one here too, and so is a private one.
		for _, addr := range []string{"52.14.23.67", "10.4.8.15"} {
			if !known(t, ProfileDefault, line, addr) {
				t.Errorf("%q leaves %s unknown", line, addr)
			}
		}
	}
	// An address by what stands beside it.
	for _, line := range []string{
		"host = %\n", "server_ip: %\n", "\"REMOTE_ADDR\": \"%\",\n", "remote % 1194\n", "route %\n", "allow %;\n", "nameserver %\n",
		"see http://%/status\n", "ssh deploy@%\n", "connect to %:5432\n", "exec 3<>/dev/tcp/%/5432\n",
		"GET https://api.corp-tools.io/hosts/%/status\n",
		"machines:\n%\n5.9.12.8\n", "  %\r\n",
	} {
		if !known(t, ProfileDefault, line, "5.9.12.7") {
			t.Errorf("%q leaves the address unknown", line)
		}
	}
	if !known(t, ProfileDefault, "the urls of storage %, which\n", "5.9.12.7") {
		t.Error("a word for an address without a gem's name leaves it unknown")
	}
	// In a secret file each value is one.
	if !known(t, ProfileSecretHeavy, "UPSTREAM=%\n", "5.9.12.7") {
		t.Error("an address in a secret file is unknown")
	}
}

// Numbers that are no address either, where the place could be one's. They stay
// hidden.
func TestNumbersLeftHidden(t *testing.T) {
	for _, c := range []struct{ name, text string }{
		{"a string of its own may be a host, its address and a program", "[\"CEBrowser/2.5.2.4 CFNetwork/711.1.12 Darwin/14.0.0\"]"}, // thechangelog/changelog.com
		{"a path has an address in it too", "url=f\"https://www.perekrestok.ru/api/customer/1.4.1.0/shop?page=1\"\n"},                // alltheplaces/alltheplaces
		{"an address follows 'update … to' too", "- v8: update to 3.14.5.9\n"},                                                       // nodejs/nodejs.org
		{"a name with a number may be a machine's", "  - Travis: jruby-9.1.8.0\n"},                                                   // rubygems/gemstash
		{"a line of a name and a number", "erlang 27.3.4.1\n"},                                                                       // elixirschool/school_house
		{"the key of a JSON string is not seen", "{\"oid\": \"2.5.4.3\"}"},
		{"headings of four numbers alone may be machines", "## 1.15.0.0\n\n- Fixes\n\n## 1.14.0.0\n\n- More fixes\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := redactAll(t, ProfileDefault, c.text)[0]
			testkit.Check(t, testkit.FalsePositive, got == c.text, "%q became %q", c.text, got)
		})
	}
}
