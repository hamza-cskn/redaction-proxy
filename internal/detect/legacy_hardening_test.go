package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Ported from the legacy proxy's test/redaction-hardening.test.mjs, the
// IPv4 corpus in test/mapping-store.test.mjs, test/url-schemes.test.mjs and
// test/url-prose-boundaries.test.mjs.

func TestLegacyHardeningLeaks(t *testing.T) {
	pemBody := "QUJDREVGRw=="
	awsKey := "AKIA" + "Z7Q3EXAMPLE4KEY2"
	leaks := []struct {
		name, input string
		fragments   []string
	}{
		{"token followed by a hyphen suffix", "ghp_" + key + "-old", []string{key}},
		{"token preceded by an underscore prefix", "MY_ghp_" + key, []string{key}},
		{"Stripe key followed by an underscore suffix", "sk_live_" + key + "_old", []string{key}},
		{"Anthropic key followed by a dot suffix", "sk-ant-api03-" + key + ".bak", []string{key}},
		{"five-part JWE", "eyJhbGciOiJSU0EtT0FFUCJ9." + key + "." + key + "x." + key + "y." + key + "z", []string{key}},
		{"PGP private key block", testkit.PEM("BEGIN PGP PRIVATE KEY BLOCK") + "\n\n" + pemBody + "\n" + testkit.PEM("END PGP PRIVATE KEY BLOCK"), []string{pemBody}},
		{"PuTTY private key", "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPublic-Lines: 1\nAAAAC3NzaC1lZDI1NTE5AAAAIA==\nPrivate-Lines: 1\n" + pemBody + "\nPrivate-MAC: " + key, []string{pemBody, key}},
		{"indented PEM in YAML", "tls:\n  key: |\n    " + testkit.PEM("BEGIN PRIVATE KEY") + "\n    " + pemBody + "\n    " + testkit.PEM("END PRIVATE KEY"), []string{pemBody}},
		{"AWS access key ID", "aws_access_key_id = " + awsKey, []string{awsKey}},
		{"Google OAuth access token", "ya29." + key + "_synthetic-tail", []string{key}},
		{"Hugging Face token", "hf_" + key, []string{key}},
		{"Slack incoming webhook", "https://hooks.slack.com/services/T01ABCDEF/B01ABCDEF/" + key, []string{key}},
		{"percent-encoded credential URL", "next=postgres%3A%2F%2Falice%3Ahunter2%40db.example%2Fapp", []string{"hunter2"}},
		{"git token as userinfo password", "https://x-access-token:ghs_" + key + "@github.com/org/repo.git", []string{key}},
		{"git token as bare userinfo", "https://ghp_" + key + "@github.com/org/repo.git", []string{key}},
		// From the request-path variants: IPs in secret context.
		{"URL password and host IP", "mongo://alice:hunter2@10.20.30.40:27017/app", []string{"hunter2", "10.20.30.40"}},
		{"libpq DSN with host IP", "host=10.20.30.40 user=alice password=hunter2", []string{"10.20.30.40"}},
		{"token beside IP", "10.20.30.40 ghp_" + key + "-old", []string{key, "10.20.30.40"}},
	}
	fresh := engines(t)
	for _, c := range leaks {
		for _, shape := range []struct {
			name string
			wrap func(string) string
		}{{"plain", func(s string) string { return s }}, {"nested tool arguments", testkit.NestedArgs}} {
			t.Run("hardening leak ("+shape.name+"): "+c.name, func(t *testing.T) {
				got, n := legacyRedact(t, fresh(), shape.wrap(c.input))
				for _, f := range c.fragments {
					if strings.Contains(got, f) {
						t.Fatalf("fragment %q survived in %q", f, got)
					}
				}
				if n < 1 {
					t.Fatal("nothing was redacted")
				}
			})
		}
	}
}

func TestLegacyHardeningBenign(t *testing.T) {
	same := func(name, in string) legacyCase { return legacyCase{name: name, input: in, want: in} }
	cases := []legacyCase{
		{name: "AWS secret assignment names are not classifiers", input: "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/" + key,
			want: "aws_secret_access_key = [REDACTED_API_KEY]", count: 1, why: "D-59: a secret-named key marks a random-looking value"},
		{name: "libpq assignment names are not classifiers", input: "host=db.example user=alice password=hunter2 dbname=app",
			want: "host=db.example user=alice password=REDACTED_PASSWORD dbname=app", count: 1, why: "D-59"},
		{name: "ADO.NET assignment names are not classifiers", input: "Server=db.example;User Id=alice;Password=hunter2;Encrypt=true",
			want: "Server=db.example;User Id=alice;Password=REDACTED_PASSWORD;Encrypt=true", count: 1, why: "D-59"},
		{name: "ODBC assignment names are not classifiers", input: "Driver={PostgreSQL};Server=db.example;Uid=alice;Pwd=hunter2;",
			want: "Driver={PostgreSQL};Server=db.example;Uid=alice;Pwd=REDACTED_PASSWORD;", count: 1, why: "D-59"},
		same("JavaScript URL template", "http://${HOST}:${PORT}/api"),
		same("Python URL template", `f"http://{host}:{port}"`),
		same("shell port variable", "http://localhost:$PORT"),
		same("deployment filename", "task-queue-worker-production-deployment.yaml"),
		same("deployment filename in an edit instruction", "Edit ./deploy/task-queue-worker-production-deployment.yaml"),
		same("scp-style git remote", "git@github.com:org/repo.git"),
		same("SSH URL with user and port", "ssh://git@github.com:22/org/repo"),
		same("Windows file URL", "file:///C:/Users/alice/project"),
		same("at-sign in URL path after port", "http://localhost:3000/users/@alice"),
		same("username and port without password", "https://alice@host.example:8443/path"),
		same("angle-bracket password placeholder", "postgres://alice:<password>@db.example/app"),
		{name: "SSH public key", input: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + key + " alice@laptop",
			want: "[publickey] alice@laptop", count: 1, why: "D-02: public keys are secrets"},
		same("container digest", "sha256:"+strings.Repeat("ab12cd34", 8)),
		same("pagination query", "https://api.example/items?page=2&sort=asc&limit=50"),
		same("clock time", "Deploy at 12:30:45 UTC."),
		same("Windows path", `C:\Users\alice\project`),
		same("mailto and URN", "mailto:alice@example.com urn:ietf:rfc:3986"),
		same("token-like prose words", "The token count and password policy are documented."),
	}
	for _, name := range []string{"access_token", "refresh_token", "id_token", "auth_token", "client_secret", "private_token", "sig"} {
		cases = append(cases, same(name+" query name is not a classifier", "https://api.example/cb?state=abc&"+name+"=opaqueValue123&mode=read"))
	}
	runLegacy(t, "hardening benign text is unchanged: ", cases)
}

func TestLegacyHardeningIPv4NeverSurvives(t *testing.T) {
	fresh := engines(t)
	for _, c := range []struct{ name, input, fragment string }{
		{"IPv4-mapped IPv6", "::ffff:10.20.30.40", "10.20.30.40"},
		{"nip.io hostname", "http://10.20.30.40.nip.io:8080/", "10.20.30.40"},
		{"reverse DNS name", "40.30.20.10.in-addr.arpa", "40.30.20.10"},
		{"AWS private DNS hostname", "ssh ec2-user@ip-10-20-30-40.ec2.internal", "10-20-30-40"},
	} {
		if got, _ := legacyRedact(t, fresh(), c.input); strings.Contains(got, c.fragment) {
			t.Errorf("%s: %q survived in %q", c.name, c.fragment, got)
		}
	}
	// The legacy proxy also masked "v10.20.30.40". The design skips
	// v-prefixed version strings (§10.2), so it stays.
	if got, _ := legacyRedact(t, fresh(), "v10.20.30.40"); got != "v10.20.30.40" {
		t.Errorf("version-prefixed address: got %q", got)
	}
}

func TestLegacyHardeningSkipsUnparseableURLs(t *testing.T) {
	fresh := engines(t)
	for in, want := range map[string]string{
		"mongo://alice:hunter2 see me@example.com": "mongo://alice:hunter2 see me@example.com",
		"mongo://alice:hunter 2@10.20.30.40/app":   "mongo://alice:hunter 2@[REDACTED_IP]/app",
	} {
		if got, _ := legacyRedact(t, fresh(), in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestLegacyIPv4Text(t *testing.T) {
	cases := []legacyCase{
		{name: "private address", input: "10.20.30.40", want: ipM, count: 1},
		{name: "loopback", input: "127.0.0.1", want: "127.0.0.1", count: 0},
		{name: "public address", input: "52.14.23.67", want: ipM, count: 1},
		{name: "public resolver", input: "8.8.8.8", want: "8.8.8.8", count: 0},
		{name: "zero octets", input: "0.0.0.0", want: "0.0.0.0", count: 0},
		{name: "maximum octets", input: "255.255.255.255", want: "255.255.255.255", count: 0},
		{name: "octet digit boundaries", input: "9.10.99.100 199.200.249.250", want: ipM + " " + ipM, count: 2},
		{name: "CIDR", input: "10.20.30.40/24", want: ipM, count: 1, why: "the prefix length is part of the value"},
		{name: "host and port", input: "10.20.30.40:27017", want: ipM + ":27017", count: 1},
		{name: "punctuation", input: "(10.20.30.40),[10.20.30.40];10.20.30.40!", want: "(" + ipM + "),[" + ipM + "];" + ipM + "!", count: 3},
		{name: "sentence ending", input: "Connect to 10.20.30.40.", want: "Connect to " + ipM + ".", count: 1},
		{name: "ellipsis", input: "...10.20.30.40...", want: "..." + ipM + "...", count: 1},
		{name: "letter boundaries", input: "host10.20.30.40internal", want: "host" + ipM + "internal", count: 1},
		{name: "Unicode context", input: "host「10.20.30.40」adres", want: "host「" + ipM + "」adres", count: 1},
		{name: "newlines and tabs", input: "10.20.30.40\r\n\t10.20.30.40", want: ipM + "\r\n\t" + ipM, count: 2},
		{name: "multi-host URL", input: "mongodb://alice:REDACTED_PASSWORD@10.20.30.40:27017,10.20.30.41:27017/app?ssl=true",
			want: "mongodb://alice:REDACTED_PASSWORD@" + ipM + ":27017," + ipM + ":27017/app?ssl=true", count: 3,
			why: "the legacy marker text REDACTED_PASSWORD sits in the password position, so the new engine redacts it too"},
		{name: "URL path and query", input: "https://host.example/10.20.30.40?target=10.20.30.41", want: "https://host.example/" + ipM + "?target=" + ipM, count: 2},
		{name: "same address reused", input: "10.20.30.40 10.20.30.41 10.20.30.40", want: ipM + " " + ipM + " " + ipM, count: 3},
		{name: "JSON property and value", input: `{"10.20.30.40":"10.20.30.40","n":9007199254740993}`, want: `{"` + ipM + `":"` + ipM + `","n":9007199254740993}`, count: 2},
		{name: "JSON array", input: `["10.20.30.40",null,true,42,"ordinary"]`, want: `["` + ipM + `",null,true,42,"ordinary"]`, count: 1},
		{name: "JSON escaped digits and dots", input: `{"ip":"\u0031\u0030\u002e20\u002e30\u002e40"}`, want: `{"ip":"` + ipM + `"}`, count: 1},
		{name: "nested JSON", input: testkit.NestedArgs("10.20.30.40"), want: testkit.NestedArgs(ipM), count: 1},
		{name: "malformed JSON containing literal IP", input: `{"host":"10.20.30.40",`, want: `{"host":"` + ipM + `",`, count: 1},
		{name: "mixed invalid and valid IPs", input: "999.20.30.40 10.20.30.40 10.20.30.999", want: "999.20.30.40 " + ipM + " 10.20.30.999", count: 1},
		{name: "empty", input: "", want: ""},
		{name: "ordinary prose", input: "connect to db.example", want: "connect to db.example"},
		{name: "all reserved documentation ranges", input: "192.0.2.1 198.51.100.254 203.0.113.255", want: "192.0.2.1 198.51.100.254 203.0.113.255"},
		{name: "first octet too large", input: "256.20.30.40", want: "256.20.30.40"},
		{name: "second octet too large", input: "10.256.30.40", want: "10.256.30.40"},
		{name: "third octet too large", input: "10.20.256.40", want: "10.20.256.40"},
		{name: "fourth octet too large", input: "10.20.30.256", want: "10.20.30.256"},
		{name: "too few octets", input: "10.20.30", want: "10.20.30"},
		{name: "too many octets", input: "1.10.20.30.40", want: "1.10.20.30.40"},
		{name: "digits attached on the left", input: "99910.20.30.40", want: "99910.20.30.40"},
		{name: "digits attached on the right", input: "10.20.30.40999", want: "10.20.30.40999"},
		{name: "timestamp", input: "2026-09-27T14:41:51.055Z", want: "2026-09-27T14:41:51.055Z"},
		{name: "five dotted groups", input: "1.2.3.4.5", want: "1.2.3.4.5"},
		{name: "last octet glued to digits", input: "10.0.0.1999", want: "10.0.0.1999"},
	}
	runLegacy(t, "IPv4 text: ", cases)
}

func TestLegacyStatelessIPv4Check(t *testing.T) {
	fresh := engines(t)
	for in, want := range map[string]bool{
		"10.20.30.40":                                     true,
		"ip-10-20-30-40.ec2.internal":                     true,
		`{"input":"10\u002e20\u002e30\u002e40"}`:          true,
		testkit.NestedArgs("ip-10-20-30-40.ec2.internal"): true,
		"192.0.2.1 ip-192-0-2-1.ec2.internal":             true, // D-03: documentation ranges too (legacy: false)
		"ordinary text":                                   false,
		"999.20.30.40 ip-999-20-30-40.ec2.internal":       false,
	} {
		got, _ := legacyRedact(t, fresh(), in)
		if strings.Contains(got, ipM) != want && !(want && !strings.Contains(got, "10-20-30-40") && !strings.Contains(got, "10.20.30.40")) {
			t.Errorf("%q: masked=%v, want %v (%q)", in, strings.Contains(got, ipM), want, got)
		}
	}
}

func TestLegacyURLProseBoundaries(t *testing.T) {
	fresh := engines(t)
	for _, in := range []string{
		"http://localhost:8080 (contact dev@example.com)",
		"http://example.com:3000 — contact dev@example.com",
		"[http://localhost:8080](http://example.com)",
		"http://localhost:8080—then continue",
		"http://host ; Next action: contact me@example.com",
		"http://alice:8080 (contact dev@example.com)",
		"http://localhost:8080 Next action: contact me@example.com",
		"http://alice:8080 more@host/api",
	} {
		if got, _ := legacyRedact(t, fresh(), in); got != in {
			t.Errorf("valid URL ends before surrounding prose: %q → %q", in, got)
		}
	}
	for _, pw := range []string{"secret", "secret%20words", "8080", "8080%20words", "8080—secret", "8080–secret"} {
		if got, _ := legacyRedact(t, fresh(), "http://alice:"+pw+"@host"); got != "http://alice:REDACTED_PASSWORD@host" {
			t.Errorf("URL boundary preserves credential masking: %q → %q", pw, got)
		}
	}
	for _, in := range []string{"http://alice:8080 @host", "http://alice:8080\t @host"} {
		if got, _ := legacyRedact(t, fresh(), in); got != strings.Replace(in, "8080", pwM, 1) {
			t.Errorf("whitespace before an immediate @ still masks the password: %q → %q", in, got)
		}
	}
}

var legacySchemes = []string{
	"http", "https", "ws", "wss", "mongodb", "mongodb+srv", "postgres", "postgresql",
	"mysql", "mariadb", "redis", "rediss", "amqp", "amqps", "ssh", "sftp", "ftp", "ftps",
	"sqlserver", "jdbc:sqlserver", "jdbc:postgresql", "custom+db.v2",
}

func TestLegacyURLSchemesPreserved(t *testing.T) {
	template := `{{ define "monitoring.link" }}{{ reReplaceAll "^https?://(localhost|127[.]0[.]0[.]1):3000(/|$)" "http://grafana.example.com:80${2}" . }}{{ end }}`
	samples := []string{
		"CONTAINER=ruler IMAGE=quay.io/thanos/thanos:v0.42.4\nRESOURCES={}",
		"CONTAINER=prometheus-rule-importer IMAGE=alpine/kubectl:latest\nRESOURCES={}\nPROBES: startup= liveness= readiness=",
		`PROBES: startup={"failureThreshold":60,"httpGet":{"path":"/-/ready","port":"http","scheme":"HTTP"},"periodSeconds":5,"successThreshold":1,"timeoutSeconds":5}`,
		`kubectl --kubeconfig kubeconfigs/apex-readonly.yaml -n thanos get pod thanos-ruler-0 -o jsonpath='{range .spec.containers[*]}CONTAINER={.name}{" IMAGE="}{.image}{"\nRESOURCES="}{.resources}{"\nPROBES: startup="}{.startupProbe}{" liveness="}{.livenessProbe}{" readiness="}{.readinessProbe}{"\n\n"}{end}'`,
		"http://:http/-/healthy", "http://:http/-/ready", "http://grafana.example:80${2}",
		"HTTPS://grafana.example:443${path}", "ws://localhost:8080$2", "wss://localhost:443${2}${3}/socket",
		"[Grafana](http://grafana.example:80${2})", "mongodb://db1:${PORT1},db2:${PORT2}/app",
		"mongodb+srv://cluster.example/app", "postgresql://db1:$PORT,db2:$OTHER/app", "postgres://db1:5432,db2:${PORT}/app",
		"jdbc:postgresql://db1:${PORT},db2:5432/app", "jdbc:sqlserver://db.example:${PORT};databaseName=app;encrypt=true",
		"sqlserver://db.example:$PORT;databaseName=app;", template,
	}
	fresh := engines(t)
	for _, s := range samples {
		for _, in := range []string{s, testkit.NestedArgs(s)} {
			if got, n := legacyRedact(t, fresh(), in); got != in || n != 0 {
				t.Errorf("changed:\n  %q\n→ %q", in, got)
			}
		}
	}
	// D-03: the IPv6 host of this legacy sample is masked; loopback is not.
	in := "mongodb://[::1]:${PORT},[::2]:27017/app"
	if got, _ := legacyRedact(t, fresh(), in); got != "mongodb://[::1]:${PORT},["+ipM+"]:27017/app" {
		t.Errorf("%q → %q", in, got)
	}
}

func TestLegacyCredentialsBeatPortNotation(t *testing.T) {
	fresh := engines(t)
	for _, scheme := range legacySchemes {
		for _, pw := range []string{"secret", "80secret", "80${2}", "80$2", "443${path}", "${PORT},db2:27017", "$PORT;encrypt=true"} {
			for _, space := range []string{"", " ", "\t"} {
				in := scheme + "://alice:" + pw + space + "@host.example/path"
				want := scheme + "://alice:REDACTED_PASSWORD" + space + "@host.example/path"
				if got, n := legacyRedact(t, fresh(), in); got != want || n != 1 {
					t.Errorf("%q → %q (%d)", in, got, n)
				}
			}
		}
	}
	for _, scheme := range []string{"redis", "rediss", "amqp", "amqps"} {
		if got, _ := legacyRedact(t, fresh(), scheme+"://:secret@host.example/0"); got != scheme+"://:REDACTED_PASSWORD@host.example/0" {
			t.Errorf("%s → %q", scheme, got)
		}
	}
}

func TestLegacySchemeSpellingMistakes(t *testing.T) {
	spellings := map[string]bool{"mongdb": true, "htps": true, "redsi": true, "postgress": true}
	for _, s := range legacySchemes {
		if strings.Contains(s, ":") {
			continue
		}
		for i := 0; i < len(s); i++ {
			spellings[s[:i]+s[i+1:]] = true
			spellings[s[:i]+"x"+s[i:]] = true
			spellings[s[:i]+"x"+s[i+1:]] = true
			if i+1 < len(s) {
				spellings[s[:i]+string(s[i+1])+string(s[i])+s[i+2:]] = true
			}
		}
	}
	fresh := engines(t)
	for scheme := range spellings {
		in := strings.ToUpper(scheme) + " : / / alice : 80secret @ host.example/path"
		if got, _ := legacyRedact(t, fresh(), in); got != strings.Replace(in, "80secret", pwM, 1) {
			t.Errorf("%q → %q", in, got)
		}
	}
}

func TestLegacyUnparseableURLLikeTextPreserved(t *testing.T) {
	unsafe := []string{
		"http://alice:80${2}secret", "http://alice:80${2} word@host", "http://alice:80${2}/secret@host",
		"http://alice:80${2}?secret@host", "http://alice:80${2}#secret@host", "http://alice:80${2}%40host",
		"http://alice:80${2}@host@other", "mongodb://alice:${PORT},db2:${PORT2} word@host",
		"mongodb://alice:${PORT},db2:${PORT2}/secret@host", "sqlserver://alice:${PORT};encrypt=true word@host",
		"sqlserver://alice:${PORT};encrypt=true/secret@host", "htps://host:80${2}",
	}
	for _, scheme := range []string{"http", "https", "mongodb", "mongdb", "redis", "custom+db.v2"} {
		for _, sep := range []string{":/", ":///", ":://", "//"} {
			unsafe = append(unsafe, scheme+sep+"alice:80secret@host")
		}
	}
	fresh := engines(t)
	for _, s := range unsafe {
		for _, in := range []string{s, testkit.NestedArgs(s)} {
			if got, n := legacyRedact(t, fresh(), in); got != in || n != 0 {
				t.Errorf("%q → %q", in, got)
			}
		}
	}
}

func TestLegacySkippedURLStillRedactsLaterValues(t *testing.T) {
	token := "ghp_" + strings.Repeat("Ab12", 8)
	in := "http://:http/-/healthy https://alice:secret word@host https://bob:protected@host " + token
	want := strings.Replace(strings.Replace(in, ":protected@", ":REDACTED_PASSWORD@", 1), token, apiM, 1)
	fresh := engines(t)
	if got, n := legacyRedact(t, fresh(), in); got != want || n != 2 {
		t.Errorf("plain: %q (%d)", got, n)
	}
	if got, n := legacyRedact(t, fresh(), testkit.NestedArgs(in)); got != testkit.NestedArgs(want) || n != 2 {
		t.Errorf("nested: %q (%d)", got, n)
	}
}
