package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// redactAll redacts texts one after the other, as files of one project:
// what is learned in one is known in the next.
func redactAll(t *testing.T, p Profile, texts ...string) []string {
	t.Helper()
	eng, _ := newEngine(t, Config{})
	var out []string
	for _, text := range texts {
		res, err := eng.RedactFile("", text, p, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, res.Text)
	}
	return out
}

// numbered is text as a tool prints a file for the agent, with the number
// of each line before it.
func numbered(text string) string {
	lines := strings.SplitAfter(text, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = "    12\t" + l
		}
	}
	return strings.Join(lines, "")
}

// Versions in manifests and lock files of real projects. Each was an IP
// address, a password, a token, an e-mail address, a host or a card, and
// the project could not be installed.
var manifests = map[string]string{
	// Stirling-PDF; gothinkster/spring-boot-realworld-example-app.
	"build.gradle": "    implementation ('org.telegram:telegrambots:6.9.7.1') {\n" +
		"    implementation 'org.xerial:sqlite-jdbc:3.36.0.3'\n" +
		"    implementation 'io.jsonwebtoken:jjwt-api:0.11.2'\n    runtimeOnly 'io.jsonwebtoken:jjwt-impl:0.11.2',\n            'io.jsonwebtoken:jjwt-jackson:0.11.2'\n",
	// nomisRev/ktor-arrow-example.
	"settings.gradle.kts": "            create(\"arrow\").from(\"io.arrow-kt:arrow-version-catalog:2.3.0.1\")\n",
	// gotson/komga.
	"libs.versions.toml": "[versions]\nsqliteJdbc = \"3.54.1.0\"\nnightmonkeys = \"1.1.0\"\n",
	// dani-garcia/vaultwarden.
	"Cargo.toml": "[dependencies]\n# Reading a password from stdin\nrpassword = \"7.5.5\"\n\n[dev-dependencies]\nserde = \"1.0\"\n",
	// n8n-io/n8n; atinux/atidone; NarHakobyan/awesome-nest-boilerplate;
	// vercel/ai-chatbot.
	"pnpm-lock.yaml": "importers:\n\n  .:\n    dependencies:\n      libphonenumber-js: npm:empty-npm-package@1.0.0\n\nsnapshots:\n\n  homedir-polyfill@1.0.3:\n" +
		"    dependencies:\n      parse-passwd: 1.0.0\n\n  typescript-native-bridge@6.0.3-bridge.19.tsgo.7.0.2:\n    optionalDependencies:\n" +
		"      '@typescript-native-bridge/darwin-arm64': 6.0.3-bridge.19.tsgo.7.0.2\n\n  '@nestjs/jwt@11.0.0':\n    dependencies:\n      jsonwebtoken: 9.0.2\n" +
		"      next-auth: 5.0.0-beta.25(next@16.2.10(react@19.2.0))(react@19.2.0)\n",
	// insistence/RuoYi-Vue3-FastAPI: the digits pass a card's checksum.
	"pnpm-lock.yaml with a long number": "    dependencies:\n      '@dcloudio/uni-app':\n        specifier: 2.0.2-5030820261130001\n" +
		"        version: 2.0.2-5030820261130001(@dcloudio/types@3.4.32)\n\npackages:\n\n  '@dcloudio/uni-app@2.0.2-5030820261130001':\n",
	// atinux/atidone; n8n-io/n8n.
	"pnpm-workspace.yaml": "overrides:\n  typescript: npm:typescript-native-bridge@6.0.3-bridge.19.tsgo.7.0.2\n\npatchedDependencies:\n  bull@4.16.4: patches/bull@4.16.4.patch\n" +
		"  '@types/ws@8.18.1': patches/@types__ws@8.18.1.patch\n",
	// mastodon/mastodon; outline/outline.
	"yarn.lock": "\"@mastodon/mastodon@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"@mastodon/mastodon@workspace:.\"\n  dependencies:\n" +
		"    jsdom: \"npm:^30.1.3\"\n    jsonwebtoken: \"npm:^9.0.3\"\n  languageName: node\n\n\"jsonwebtoken@npm:^9.0.3\":\n  version: 9.0.3\n",
	// fastapi-practices/fastapi_best_architecture;
	// fastapi/full-stack-fastapi-template.
	"uv.lock": "[[package]]\nname = \"click-plugins\"\nversion = \"1.1.1.2\"\nsdist = { url = \"https://files.pythonhosted.org/packages/c3/a4/34847b59/click_plugins-1.1.1.2.tar.gz\", hash = \"sha256:d7af3984a99d243c131aa1a828331e7630f4a88a9741fd05c927b204bcf92261\" }\n" +
		"wheels = [\n    { url = \"https://files.pythonhosted.org/packages/3d/9a/2abecb28/click_plugins-1.1.1.2-py2.py3-none-any.whl\", hash = \"sha256:008d65743833ffc1f5417bf0e78e8d2c23aab04d9745ba817bd3e71b0feb6aa6\" },\n]\n" +
		"requires-dist = [\n    { name = \"email-validator\", specifier = \">=2.1.0.post1,<3.0.0.0\" },\n]\n",
	// sinaptik-ai/pandas-ai.
	"poetry.lock": "files = [\n    {file = \"nvidia_curand_cu12-10.3.5.147-py3-none-win_amd64.whl\", hash = \"sha256:f307cc191f96efe9e8f05a87096abc20d08845a841889ef78cb06924437f6771\"},\n]\n\n" +
		"[package.dependencies]\ngoogle-auth = \">=2.14.1,<3.0.dev0\"\nproto-plus = \">=1.22.3,<2.0.0dev\"\ntyping-extensions = \">=3.7.4.3\"\n",
	// fastapi/full-stack-fastapi-template.
	"pyproject.toml": "dependencies = [\n    \"email-validator<3.0.0.0,>=2.1.0.post1\",\n]\n",
	// fastapi-practices/fastapi_best_architecture.
	"requirements.txt": "click==8.1.7\n    # via click-plugins\nclick-plugins==1.1.1.2 \\\n    --hash=sha256:008d65743833ffc1f5417bf0e78e8d2c23aab04d9745ba817bd3e71b0feb6aa6\n",
	// chatwoot/chatwoot.
	"Gemfile": "gem 'rails', '8.0.5.2'\n",
	// huginn/huginn; chatwoot/chatwoot; pglombardo/PasswordPusher.
	"Gemfile.lock": "GEM\n  specs:\n    libv8-node (24.12.0.1)\n    libv8-node (24.12.0.1-x86_64-linux)\n    mini_racer (0.20.0)\n      libv8-node (~> 24.12.0.1)\n" +
		"    rails (8.0.5.2)\n      railties (= 8.0.5.2)\n\nDEPENDENCIES\n  rails (= 8.0.5.2)\n\nCHECKSUMS\n" +
		"  rails (8.0.5.2) sha256=007670f7297973e94809e9f32a56624a7aa60b6e9d6696cd078064ce86d1c7fc\n",
	// gotson/komga; mindwendel/mindwendel, a build argument and a comment on
	// a package's URL.
	"conveyor.conf":   "    feature-version = 25\n    version = 25.0.5.1\n    build = 2\n",
	"Dockerfile":      "ARG ELIXIR_VERSION=1.18.6\nARG OTP_VERSION=27.3.4.21\n",
	"strip-emails.jq": "# or pkg:npm/foo@1.0.0-alpha.beta. jq exits with an error when any other\n",
	// sqlc-dev/sqlc.
	"clickhouse.go": "\tclickhouseVersion = \"25.8.2.29\"\n",
	// elunez/eladmin; spring-petclinic/spring-petclinic-rest.
	"pom.xml": "        <version>2.7.18.9</version>\n    <maven.spotbugs-plugin.version>4.8.6.6</maven.spotbugs-plugin.version>\n",
	// Kareadita/Kavita; fullstackhero/dotnet-starter-kit.
	"csproj": "    <AssemblyVersion>0.9.2.0</AssemblyVersion>\n    <PackageVersion Include=\"SonarAnalyzer.CSharp\" Version=\"10.35.0.4138\" />\n    <PackageVersion Include=\"AWSSDK.S3\" Version=\"4.0.104.8\" />\n",
	// Kareadita/Kavita; expressjs/express; vercel/ai-chatbot.
	"package.json": "{\n  \"version\": \"0.7.12.1\",\n  \"dependencies\": {\n    \"cookie-signature\": \"^1.2.1\",\n    \"next-auth\": \"5.0.0-beta.25\"\n  },\n" +
		"  \"devDependencies\": {\n    \"pbkdf2-password\": \"1.2.1\"\n  }\n}\n",
	// semantic-release/semantic-release; bchavez/Bogus.
	"package-lock.json": "{\n  \"packages\": {\n    \"node_modules/homedir-polyfill\": {\n      \"version\": \"1.0.3\",\n      \"dependencies\": {\n        \"parse-passwd\": \"^1.0.0\"\n      }\n    },\n" +
		"    \"node_modules/parse-passwd\": {\n      \"version\": \"1.0.0\",\n      \"resolved\": \"https://registry.npmjs.org/parse-passwd/-/parse-passwd-1.0.0.tgz\"\n    }\n  }\n}\n",
	// composer/packagist; firefly-iii/firefly-iii.
	"composer.lock": "{\n  \"packages\": [\n    {\n      \"require-dev\": {\n        \"jshttp/mime-db\": \"1.54.0.1\",\n        \"symplify/phpstan-rules\": \"11.2.3.72\"\n      },\n" +
		"      \"autoload\": {\n        \"psr-4\": {\n          \"Laravel\\\\Ui\\\\\": \"src/\",\n          \"Illuminate\\\\Foundation\\\\Auth\\\\\": \"auth-backend/\"\n        }\n      }\n    }\n  ]\n}\n",
}

func TestVersionsInManifestsStayVersions(t *testing.T) {
	for name, text := range manifests {
		if got := redactAll(t, ProfileDefault, text)[0]; got != text {
			t.Errorf("%s:\n%s\nbecame\n%s", name, text, got)
		}
		// The agent reads it with line numbers, which is no file's text, and
		// learns nothing that is hidden in the file afterwards.
		eng, _ := newEngine(t, Config{})
		got, err := eng.Redact(numbered(text), ProfileDefault, store.Origin{Source: store.SourceUser})
		if err != nil || got.Text != numbered(text) {
			t.Errorf("%s, numbered:\n%s\nbecame\n%s, %v", name, numbered(text), got.Text, err)
		}
		if got, err = eng.RedactFile("", text, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil || got.Text != text {
			t.Errorf("%s after its numbered lines:\n%s\nbecame\n%s, %v", name, text, got.Text, err)
		}
	}
}

// What a text without such a structure taught stays a version in the
// manifest: an address in the docs (chatwoot, komga), and a password in the
// one line that a search printed.
func TestKnownVersionStaysInManifest(t *testing.T) {
	for _, before := range []string{
		"The Rails 8.0 checkpoint targets **8.0.5.2**, the latest patch.\n- bump sqlite-jdbc to 3.54.1.0 ([14406bc](https://example.org))\n" +
			"click-plugins went to 1.1.1.2, telegrambots to 6.9.7.1, mime-db to 1.54.0.1, email-validator is under 3.0.0.0\n" +
			"typing-extensions needs 3.7.4.3, libv8-node is at 24.12.0.1\n",
		"41934:      parse-passwd: 1.0.0\n",
		"    \"pbkdf2-password\": \"1.2.1\"\n",
		"    \"cookie-signature\": \"^1.2.1\",\n",
		"    jsonwebtoken: \"npm:^9.0.3\"\n",
		"rpassword = \"7.5.5\"\n",
		"{\"next-auth\": \"5.0.0-beta.25\"}",
	} {
		for name, text := range manifests {
			if got := redactAll(t, ProfileDefault, before, text); got[1] != text {
				t.Errorf("%s after %q:\n%s\nbecame\n%s", name, before, text, got[1])
			}
		}
	}
}

// Such a line alone says no more than "password: 1.0.0" does: the value is
// hidden in it, and matched nowhere else. A date is a known value.
func TestVersionWithoutItsBlockIsNoKnownValue(t *testing.T) {
	const elsewhere = "a 1.0.0 b ^1.2.1 c npm:^9.0.3 d 5.0.0-beta.25 e 24.12.1985 f 24.12.85\n"
	for _, tc := range []struct {
		line, value string
		known       bool
	}{
		{"parse-passwd: 1.0.0\n", "1.0.0", false},
		{"\"cookie_password\": \"^1.2.1\",\n", "^1.2.1", false},
		{"db_password = \"npm:^9.0.3\"\n", "npm:^9.0.3", false},
		{"{\"db_password\": \"5.0.0-beta.25\"}", "5.0.0-beta.25", false},
		{"db_password: 24.12.1985\n", "24.12.1985", true},
		{"db_password: 24.12.85\n", "24.12.85", true},
	} {
		got := redactAll(t, ProfileDefault, tc.line, elsewhere)
		if strings.Contains(got[0], tc.value) {
			t.Errorf("%s: %s is in clear: %s", tc.line, tc.value, got[0])
		}
		if known := !strings.Contains(got[1], tc.value); known != tc.known {
			t.Errorf("%s: known elsewhere %v, want %v: %s", tc.line, known, tc.known, got[1])
		}
	}
	// In a secret file it is a value like any other (D-64).
	if got := redactAll(t, ProfileSecretHeavy, "DB_PASSWORD=1.0.0\n", elsewhere); strings.Contains(got[0]+got[1], "1.0.0") {
		t.Errorf("a password of a secret file is in clear: %q", got)
	}
}

// Versions that nothing in their line or block tells from an address or a
// password: hidden, and the project may not be installed for it.
func TestVersionsLeftHidden(t *testing.T) {
	for _, tc := range []struct{ text, note string }{
		// elixirschool/school_house, plausible/analytics.
		{"erlang 27.3.4.1\nelixir 1.18.4-otp-27\n", "only the file's name (.tool-versions) says it: a status prints \"version 1.2.3\" and \"ip 10.0.0.1\" the same way"},
		// expressjs/express.
		{"    \"pbkdf2-password\": \"1.2.1\"\n", "one line of package.json, as a search prints it"},
		{"dependencies:\n  - click-plugins=1.1.1.2\n", "conda's environment.yml: IP=10.0.0.1 is an address"},
		{"[dependencies]\nprivate-tool = \"10.3.5.147\"\n", "a private address where a service's address could be"},
	} {
		got := redactAll(t, ProfileDefault, tc.text)[0]
		testkit.Check(t, testkit.FalsePositive, got == tc.text, "%q became %q (%s)", tc.text, got, tc.note)
	}
}

// .NET's versions have four numbers. A list says by its name what is in it, a lock
// file by its blocks, and a project file has a range in brackets.
func TestVersionsOfFourPartsInNuGet(t *testing.T) {
	for _, text := range []string{
		"{\"versions\": [\"4.0.0\", \"%\", \"4.0.24\"]}",                         // what api.nuget.org says of AWSSDK.S3
		"{\"data\": {\"availableVersions\": [\"%\"], \"latestVersion\": \"%\"}}", // fullstackhero/dotnet-starter-kit needs it
		"{\"version\": 2, \"dependencies\": {\"net10.0\": {\"AWSSDK.S3\": {\"type\": \"Direct\", \"requested\": \"[%, )\", \"resolved\": \"%\", \"contentHash\": \"\"}}}}",
		"{\"dependencies\": {\"net10.0\": {\"A\": {\"requested\": \"[4.0, %)\"}}}}",
		"<PackageReference Include=\"AWSSDK.S3\" Version=\"[%,5.0)\" />\n<PackageVersion Include=\"AWSSDK.S3\" Version=\"[4.0, %)\" />\n",
	} {
		line := strings.ReplaceAll(text, "%", "4.0.23.4")
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
		if strings.HasPrefix(text, "<") {
			continue // there the name says version, and whatever stands behind it is one
		}
		for _, addr := range []string{"10.1.2.3", "52.14.23.67", "192.168.1.9"} {
			line := strings.ReplaceAll(text, "%", addr)
			if got := redactAll(t, ProfileDefault, line)[0]; strings.Contains(strings.Replace(got, "\"latestVersion\": \""+addr, "", 1), addr) {
				t.Errorf("%q shows %s: %q", line, addr, got)
			}
		}
	}
	// Elsewhere, and once it is known, an address is one.
	for _, text := range []string{
		"{\"hosts\": [\"%\"]}", "{\"versions\": {\"hosts\": [\"%\"]}}", "{\"resolved\": \"%\"}", "{\"dependencies\": {\"db\": {\"resolved\": \"%\"}}}",
		"{\"dependencies\": {\"net10.0\": {\"db\": {\"host\": \"%\"}}}}",
	} {
		line := strings.ReplaceAll(text, "%", "5.9.12.7")
		if got := redactAll(t, ProfileDefault, line)[0]; strings.Contains(got, "5.9.12.7") {
			t.Errorf("%q shows it: %q", line, got)
		}
	}
	password, token := testkit.Entropy(20, 1), testkit.GitHub(2)
	line := "{\"versions\": [\"4.0.0\", \"postgres://app:" + password + "@db/app\", \"" + token + "\"]}"
	testkit.AssertNoLeak(t, redactAll(t, ProfileDefault, line)[0], "a list of versions", password, token)
}

// What the places of a version let through, were it none: accepted, because
// a version looks the same there. before is a text that made the value known.
func TestSecretsLeftReadableInManifests(t *testing.T) {
	for _, tc := range []struct{ before, text, secret, note string }{
		{"", "[dependencies]\nrpassword = \"7.5.5\"\ndb_password = \"1.2.3\"\n", "1.2.3", "a password that is a version, beside packages"},
		{"the database is at 52.14.23.67\n", "version = \"52.14.23.67\"\n", "52.14.23.67", "a known address under a key that says version"},
		{"the database is at 52.14.23.67\n", "<Version>52.14.23.67</Version>\n", "52.14.23.67", "a known address in an element that says version"},
		{"db_password: 1.2.3\n", "login(\"1.2.3\")\n", "1.2.3", "a password that is a version, outside of the place it was found in"},
	} {
		got := redactAll(t, ProfileDefault, tc.before, tc.text)[1]
		testkit.Check(t, testkit.Leak, !strings.Contains(got, tc.secret), "%q became %q (%s)", tc.text, got, tc.note)
	}
}

// A known address stays hidden where only its place in the line is a
// version's: a filter compares addresses, an inventory has them in brackets.
// A manifest's structure is more than that (TestKnownVersionStaysInManifest).
func TestKnownAddressStaysHidden(t *testing.T) {
	for _, addr := range []string{"52.14.23.67", "10.0.12.7"} {
		for _, text := range []string{
			"ip.addr == %\n", "ip.src==% \nip.dst==%\n", "if [[ $ip == % ]]; then\n", "  web (%)\n", "hosts:\n  web (%)\n  db (= %)\n",
			"server version %\n", "v%\n", "/srv/gems/web-%/\n", "Using web %\n", "tcp.port>=1.0,ip.addr==%\n",
			"hosts:\n  - web==%\n", "[hosts]\nweb = \"%\"\n", "require:\n  web: %\n", "{\"requires\": {\"web\": \"%\"}}",
			"[dependencies]\nweb = \"%\"\n", "\"src>=10.0.0.1,<%\"\n", "\"src<%,>=10.0.0.1\"\n",
		} {
			text = strings.ReplaceAll(text, "%", addr)
			for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
				if got := redactAll(t, p, "server "+addr+"\n", text)[1]; strings.Contains(got, addr) {
					t.Errorf("%s: %s\nbecame %s", p, text, got)
				}
			}
		}
	}
}

// The counter-test: a secret, an address or a person where a manifest has a
// version, and a version's form where none is due.
func TestSecretsInManifestsStayHidden(t *testing.T) {
	key, gh := testkit.Entropy(32, 51), testkit.GitHub(7)
	for _, tc := range []struct{ text, secret string }{
		// No version, under a package's name.
		{"[dependencies]\nrpassword = \"hunter2-Sunshine\"\n", "hunter2-Sunshine"},
		{"[dependencies]\nrpassword = \"" + key + "\"\n", key},
		{"    dependencies:\n      parse-passwd: Tiger42\n", "Tiger42"},
		{"{\"dependencies\": {\"pbkdf2-password\": \"hunter2-Sunshine\"}}", "hunter2-Sunshine"},
		// A version's form, but no manifest's structure: a birthday is a
		// common password.
		{"[database]\npassword = \"24.12.1985\"\n", "24.12.1985"},
		{"[dependencies.db]\npassword = \"24.12.1985\"\n", "24.12.1985"},
		{"[dependencies]\nserde = \"1.0\"\n\n[database]\npassword = \"24.12.1985\"\n", "24.12.1985"},
		{"[dependencies]\npassword = \"24.12.1985\"\n", "24.12.1985"},
		{"[dependencies]\ndb_password = \"24.12.1985\"\n", "24.12.1985"},
		{"database:\n  passwd: 24.12.1985\n", "24.12.1985"},
		{"dependencies:\n  password: 24.12.1985\n", "24.12.1985"},
		{"dependencies:\n  db_password: 24.12.1985\n", "24.12.1985"},
		{"dependencies:\n  redis:\n    password: 24.12.1985\n", "24.12.1985"},
		{"dependencies:\n  redis: 7.2.4\ndb_passwd: 24.12.1985\n", "24.12.1985"},
		{"overrides:\n  db_password: 24.12.1985\n", "24.12.1985"},
		{"{\"db\": {\"password\": \"24.12.1985\"}}", "24.12.1985"},
		{"{\"dependencies\": {\"db\": {\"password\": \"24.12.1985\"}}}", "24.12.1985"},
		{"{\"dependencies\": {}, \"db\": {\"password\": \"24.12.1985\"}}", "24.12.1985"},
		{"{\"x\": [{\"requires\": \"1.0\"}, {\"db_password\": \"24.12.1985\"}]}", "24.12.1985"},
		{"{\"dependencies\": {\"password\": \"24.12.1985\"}}", "24.12.1985"},
		{"{\"dependencies\": {\"db_password\": \"24.12.1985\"}}", "24.12.1985"},
		{"{\"dependencies\": {\"db_password\": \"1985.12.24\"}}", "1985.12.24"},
		{"{\"overrides\": {\"db_password\": \"24.12.1985\"}}", "24.12.1985"},
		{"'app.dbpassword:24.12.1985'\n", "24.12.1985"},
		// A password that reads like a package and its version, and a token
		// in what looks like one.
		{"password = \"Tiger@1.2.3-horse\"\n", "Tiger@1.2.3-horse"},
		{"password: 'com.example:staple:1.2.3'\n", "staple"},
		{"db_password: 'com.example:staple:24.12.1985'\n", "24.12.1985"},
		{"version = \"1.0.0-" + gh + "\"\n", gh},
		{"{\"version\": \"1.0.0-" + gh + "\"}", gh},
		{"{\"dependencies\": {\"x\": \"1.0.0-" + gh + "\"}}", gh},
		{"x@1.0.0-" + gh + "\n", gh},
		// An address where a version could be.
		{"[servers]\ndb = \"10.0.12.7\"\n", "10.0.12.7"},
		{"[dependencies]\nredis = \"10.0.12.7\"\n", "10.0.12.7"},
		{"[dependencies]\nredis = \"52.14.23.67\"\n", "52.14.23.67"},
		{"dependencies:\n  redis: 192.168.1.10\n", "192.168.1.10"},
		{"dependencies:\n  redis: 52.14.23.67\n", "52.14.23.67"},
		{"hosts:\n  redis: 10.0.12.7\n", "10.0.12.7"},
		{"{\"hosts\": {\"redis\": \"10.0.12.7\"}}", "10.0.12.7"},
		{"{\"dependencies\": {\"redis\": \"10.0.12.7\"}}", "10.0.12.7"},
		{"{\"dependencies\": {\"redis\": \"52.14.23.67\"}}", "52.14.23.67"},
		{"{\"require\": {\"corp/redis\": \"10.0.12.7\"}}", "10.0.12.7"},
		{"connect 'tcp:backend:10.0.12.7'\n", "10.0.12.7"},
		{"ports: [\"127.0.0.1:5432:10.0.12.7:5432\"]\n", "10.0.12.7"},
		{"ssh -L '127.0.0.1:5432:52.14.23.67:5432' bastion\n", "52.14.23.67"},
		{"tar xzf backup-10.0.12.7.tar.gz\n", "10.0.12.7"},
		{"<server>10.0.12.7</server>\n", "10.0.12.7"},
		{"listen on <10.0.12.7>, <10.0.12.8>\n", "10.0.12.7"},
		{"listen on <10.0.12.7>,<10.0.12.8>\n", "10.0.12.8"},
		{"listen on <10.0.12.7>, <52.14.23.67>\n", "52.14.23.67"},
		{"if (ip < 10.0.12.7) {\n", "10.0.12.7"},
		{"    12\tdb = 10.0.12.7\n", "10.0.12.7"},
		{"  version: db7.corp.internal\n", "db7.corp.internal"},
		{"ssh root@10.1.corp.internal\n", "10.1.corp.internal"},
		{"dependencies:\n  redis: 10.1.corp.internal\n", "10.1.corp.internal"},
		{"implementation 'db7.corp.internal:driver:1.2.3'\n", "db7.corp.internal"},
		// A person, and a card.
		{"{\"name\": \"x\", \"version\": \"1.0.0\", \"author\": \"Jane Doe <jane.doe@example-mail.com>\"}", "jane.doe@"},
		{"  author: jane.doe@4.example-mail.com\n", "jane.doe@4"},
		{"maintainer jane@6.0.3.dyn.example-mail.com\n", "jane@6.0.3"},
		{"  version: 4111 1111 1111 1111\n", "4111 1111"},
		// Credentials of a registry, in a manifest or beside one.
		{"[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = { registry = \"https://ci:hunter22@pypi.example-corp.com/simple\" }\n", "hunter22"},
		{"--extra-index-url https://ci:hunter22@pypi.example-corp.com/simple\nclick-plugins==1.1.1.2\n", "hunter22"},
		{"{\"dependencies\": {\"x\": \"git+https://ci:hunter22@git.example-corp.com/x.git#1.2.3\"}}", "hunter22"},
		{"//npm.example-corp.com/:_authToken=" + key + "\n", key},
		{"npmAuthToken: \"" + key + "\"\n", key},
		{"[registries.corp]\ntoken = \"" + key + "\"\n", key},
		// A namespace is no setting's name, a setting under one is.
		{"{\"App\\\\Auth\": \"" + key + "\"}", key},
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			if got := redactAll(t, p, tc.text)[0]; strings.Contains(got, tc.secret) {
				t.Errorf("%s, %s\nbecame %s", p, tc.text, got)
			}
		}
	}
}

// What is asked about one finding takes no longer in a longer text, nor for a
// longer finding: a line of the sandbox's can have one at every place, each up
// to its end.
func TestAFindingTakesTheSameTime(t *testing.T) {
	address := func(before, behind string) func(size int) (string, Finding) {
		return func(size int) (string, Finding) {
			front := strings.Repeat(before, size/2)
			return front + "10.4.7.8" + strings.Repeat(behind, size/2), Finding{Start: len(front), End: len(front) + 8, Type: marker.IP}
		}
	}
	all := func(unit string, typ marker.Type) func(size int) (string, Finding) {
		return func(size int) (string, Finding) {
			s := strings.Repeat(unit, size/len(unit))
			return s, Finding{Start: 0, End: len(s), Type: typ}
		}
	}
	for name, c := range map[string]struct {
		text func(size int) (string, Finding)
		ask  func(text string, f Finding)
	}{
		"its whole address":           {address("a:", ".7"), func(text string, f Finding) { wholeAddress(text, f) }},
		"a well-known one":            {all("pwd=", marker.Password), func(text string, f Finding) { store.NonSecret(text[f.Start:f.End]) }},
		"a well-known one, a network": {all("10.4.7.8/", marker.IP), func(text string, f Finding) { store.NonSecret(text[f.Start:f.End]) }},
		"a version":                   {address("a:", ".7"), func(text string, f Finding) { (&versions{text: text}).place(f) }},
		"a version as long":           {all("1.198.19.", marker.IP), func(text string, f Finding) { (&versions{text: text}).place(f) }},
		"a password as long":          {all("1.198.19.", marker.Password), func(text string, f Finding) { (&versions{text: text}).place(f) }},
	} {
		const most = 2.5 // it is 1, or 4 if all is read
		by := testkit.Growth(64<<10, most, func(size int) func() {
			text, f := c.text(size)
			return func() {
				for range 200 {
					c.ask(text, f)
				}
			}
		})
		if by >= most {
			t.Errorf("%s: in a text four times as long it takes %.1f times as long", name, by)
		}
	}
}
