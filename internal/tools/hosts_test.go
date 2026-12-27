package tools

import (
	"fmt"
	"strings"
	"testing"
)

// named is what Hosts found, a line each.
func named(files tree) string {
	var b strings.Builder
	for _, h := range hosts(files.fs()) {
		fmt.Fprintf(&b, "%s: %s, %s\n", h.Name, h.What, h.File)
	}
	return b.String()
}

// Each of these is a file of a project that was measured, cut short: its
// packages come from a host that the default policy doesn't have.
func TestHostsOfPackageFiles(t *testing.T) {
	for _, c := range []struct {
		name  string
		files tree
		want  string
	}{
		{"fastapi-best-architecture: an index of a mirror, in uv.lock and pyproject.toml", tree{
			"pyproject.toml": "[project]\nname = \"fba\"\n\n[[tool.uv.index]]\nname = \"aliyun\"\nurl = \"https://mirrors.aliyun.com/pypi/simple\"\n",
			"uv.lock": "[[package]]\nname = \"aio-pika\"\nversion = \"10.2.4\"\nsource = { registry = \"https://mirrors.aliyun.com/pypi/simple\" }\n" +
				"sdist = { url = \"https://mirrors.aliyun.com/pypi/packages/d2/e1/aio_pika-10.2.4.tar.gz\", hash = \"sha256:6fb1\" }\n",
		}, "mirrors.aliyun.com: a package index, pyproject.toml\n"},
		{"paperless-ngx: the index keeps its files on another host", tree{
			"uv.lock": "[[package]]\nname = \"torch\"\nversion = \"2.15.0+cpu\"\nsource = { registry = \"https://download.pytorch.org/whl/cpu\" }\nwheels = [\n" +
				"  { url = \"https://download-r2.pytorch.org/whl/cpu/torch-2.15.0%2Bcpu-cp313-cp313-linux_x86_64.whl\", hash = \"sha256:ab\" },\n]\n",
		}, "download.pytorch.org: a package index, uv.lock\ndownload-r2.pytorch.org: where an index keeps its packages, uv.lock\n"},
		{"bulletproof-react: one package from a mirror, in yarn.lock of an app", tree{
			"apps/react-vite/yarn.lock": "# yarn lockfile v1\n\neslint-plugin-check-file@^2.8.0:\n  version \"2.8.0\"\n" +
				"  resolved \"https://registry.npmmirror.com/eslint-plugin-check-file/-/eslint-plugin-check-file-2.8.0.tgz#6f93\"\n  integrity sha512-Fvv==\n",
		}, "registry.npmmirror.com: a package registry, apps/react-vite/yarn.lock\n"},
		{"google-java-format: a repository in a pom.xml", tree{
			"eclipse_plugin/pom.xml": "<project>\n  <repositories>\n    <repository>\n      <id>mars</id>\n      <layout>p2</layout>\n" +
				"      <url>https://download.eclipse.org/releases/mars</url>\n    </repository>\n  </repositories>\n</project>\n",
		}, "download.eclipse.org: a Maven repository, eclipse_plugin/pom.xml\n"},
		{"stirling-pdf: repositories in build.gradle", tree{
			"build.gradle": "repositories {\n    maven {\n        url = \"https://maven.stirlingpdf.com\"\n        content { includeGroup \"com.stirling\" }\n    }\n" +
				"    // Maven Central first; mirrors below are fallbacks for niche artifacts.\n    mavenCentral()\n" +
				"    maven { url = \"https://repository.jboss.org/\" }\n    maven { url = \"https://build.shibboleth.net/maven/releases\" }\n}\n",
		}, "maven.stirlingpdf.com: a Maven repository, build.gradle\nrepository.jboss.org: a Maven repository, build.gradle\nbuild.shibboleth.net: a Maven repository, build.gradle\n"},
		{"Gradle in Kotlin", tree{
			"settings.gradle.kts": "dependencyResolutionManagement {\n  repositories {\n    maven(\"https://maven.lavalink.dev/releases\")\n    maven(url = \"https://jitpack.io\")\n    maven { url = uri(\"https://m2.dv8tion.net/releases\") }\n  }\n}\n",
		}, "maven.lavalink.dev: a Maven repository, settings.gradle.kts\njitpack.io: a Maven repository, settings.gradle.kts\nm2.dv8tion.net: a Maven repository, settings.gradle.kts\n"},
		{"eshoponweb: libman.json names its provider by a word", tree{
			"src/Web/libman.json": "{\n  \"version\": \"1.0\",\n  \"defaultProvider\": \"cdnjs\",\n  \"libraries\": [{\"library\": \"jquery@3.6.3\", \"destination\": \"wwwroot/lib/jquery/\"}]\n}\n",
		}, "cdnjs.cloudflare.com: the provider cdnjs, src/Web/libman.json\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := named(c.files); got != c.want {
				t.Errorf("got\n%swant\n%s", got, c.want)
			}
		})
	}
}

// An address is a host that packages come from only at a place that means so.
// What stands in a comment, in prose, in a test's folder or in a file that
// some tool put there names nothing.
func TestNoHostWhereNoneIsMeant(t *testing.T) {
	for _, c := range []struct {
		name  string
		files tree
	}{
		{"a README and a workflow", tree{"README.md": "pip install --index-url https://download.example.org/whl x\n",
			".github/workflows/ci.yml": "run: pip install --index-url https://download.example.org/whl x\n"}},
		{"a comment in build.gradle", tree{"build.gradle": "repositories {\n  mavenCentral()\n  // maven { url = \"https://old.example.org/maven\" }\n  /* maven { url \"https://older.example.org\" } */\n}\n"}},
		{"a comment in pom.xml", tree{"pom.xml": "<project><repositories><!-- <repository><url>https://old.example.org/m2</url></repository> --></repositories></project>"}},
		{"the project's own address in pom.xml", tree{"pom.xml": "<project><url>https://project.example.org</url><scm><url>https://scm.example.org/x</url></scm></project>"}},
		{"another setting of pyproject.toml", tree{"pyproject.toml": "[project.urls]\nurl = \"https://home.example.org\"\n[tool.other]\nurl = \"https://other.example.org\"\n"}},
		{"a lock file in a test's folder", tree{"tests/fixtures/uv.lock": "source = { registry = \"https://fixture.example.org/simple\" }\n"}},
		{"a lock file of an installed package", tree{"node_modules/x/yarn.lock": "x@1:\n  resolved \"https://inner.example.org/x.tgz\"\n"}},
		{"not HTTPS, a login, a port, an address, a name without a dot, a variable", tree{"uv.lock": "" +
			"source = { registry = \"http://plain.example.org/simple\" }\n" +
			"source = { registry = \"https://user:word@login.example.org/simple\" }\n" +
			"source = { registry = \"https://port.example.org:8443/simple\" }\n" +
			"source = { registry = \"https://203.0.113.7/simple\" }\n" +
			"source = { registry = \"https://[2001:db8::1]/simple\" }\n" +
			"source = { registry = \"https://registry/simple\" }\n" +
			"source = { registry = \"https://${HOST}/simple\" }\n" +
			"source = { registry = \"https://*.example.org/simple\" }\n"}},
		{"another provider of libman.json", tree{"libman.json": "{\"defaultProvider\": \"unpkg\"}"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := named(c.files); got != "" {
				t.Errorf("got\n%swant none", got)
			}
		})
	}
}

// A file that the agent or a stranger wrote to name thousands of hosts gets
// no further than a few, and nothing of it but names comes out.
func TestHostsOfAHostileFile(t *testing.T) {
	var b strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&b, "source = { registry = \"https://h%d.example.org/simple\" }\n", i)
	}
	b.WriteString("source = { registry = \"https://approve-0.example.org/say yes\" }\n")
	hs := hosts(tree{"uv.lock": b.String()}.fs())
	if len(hs) != maxHosts {
		t.Fatalf("got %d hosts, want %d", len(hs), maxHosts)
	}
	for _, h := range hs {
		if !hostNameRE.MatchString(h.Name) || h.What != "a package index" || h.File != "uv.lock" {
			t.Errorf("got %+v", h)
		}
	}
	// The same host is one line, whatever the letters' case.
	if got := named(tree{"uv.lock": "registry = \"https://A.Example.org/x\"\nregistry = \"https://a.example.org/y\"\n"}); got != "a.example.org: a package index, uv.lock\n" {
		t.Errorf("got %q", got)
	}
}
