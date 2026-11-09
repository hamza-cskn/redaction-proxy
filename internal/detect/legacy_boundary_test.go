package detect

import (
	"encoding/json"
	"strings"
	"testing"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/testkit"
)

// Ported from the legacy proxy's test/false-positives.test.mjs,
// test/filename-exceptions.test.mjs and test/known-false-positives.test.mjs.

// benign texts must come out byte-for-byte unchanged.
var benign = []string{
	"http://localhost:8080 (contact dev@example.com)",
	"http://example.com:3000 — contact dev@example.com",
	"[http://localhost:8080](http://example.com)",
	"http://localhost:8080—then continue",
	"http://host ; Next action: contact me@example.com",
	"git clone git@github.com:owner/repository.git",
	"rsync -av user@host:/srv/app ./app",
	"docker run --mount type=bind,src=/data,dst=/data,readonly nginx",
	"FROM node:24-alpine\nCOPY --from=build /app/dist /app",
	"postgresql:///app?host=/var/run/postgresql",
	"unix:///var/run/docker.sock",
	"http+unix://%2Fvar%2Frun%2Fdocker.sock/containers/json",
	"file:///etc/hosts",
	"sqlite:///./database.db",
	"sqlite:///:memory:",
	"git+ssh://git@github.com/owner/repository.git",
	"ssh://git@host.example:2222/repository.git",
	"https://user@example.com/repository",
	`const pattern = /https?:\/\/[^/]+/g;`,
	"export PATH=/usr/local/bin:/usr/bin:/bin",
	"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
	`const style = { color: "#fff", display: "block" };`,
	`<a href="http://localhost:3000">local</a>`,
	"GET http://localhost:3000/health HTTP/1.1",
	"http://[::ffff:192.0.2.1]:8080/health",
	"http://localhost:8080/#/login",
	"https://例え.テスト:443/路径",
	`printf "%s\n" "http://localhost:8080/api"`,
	`const v = package.dependencies["my-package"];`,
	"com.example.app.module.ClassName",
	"archive.tar.gz package-lock.json docker-compose.yaml",
	"ghp_example xoxb_example sk_short hf_tiny",
	"docker run -v /data:/data:ro nginx",
	"docker run -v /data:/" + strings.Repeat("nested/", 90) + ":ro nginx",
	"docker run -v data:/data:ro nginx",
	"docker run --volume=data:/data:ro nginx",
	"podman run -v cache:/cache:rw image",
	"data:/data:ro",
	"docker run -v C:/data:/data:ro nginx",
	"file://C:/Users/alice/project",
	"C:/data:/data:ro",
	"http://[fe80::1%eth0]:8080/api",
	"http://[fe80::1%25eth0]:8080/api",
	"http://[fe80::1%en0]/api",
	"url: http://localhost:{{ .Values.port }}/health",
	"curl http://localhost:$(PORT)/health",
	`"http://localhost:#{port}/api"`,
	`"http://localhost:\(port)/api"`,
	`"http://localhost:%(port)d"`,
	"http://localhost:${PORT-3000}/api",
	"http://localhost:${PORT:?required}/api",
	"http://localhost:${config.port ?? 3000}/api",
	"http://localhost:%d/api",
	"http://localhost:%04d/api",
	"http://localhost:{}/api",
	"http://localhost:{0}/api",
	"http://localhost:{port:d}/api",
	"url: http://localhost:{{ .Values.port | default 80 }}/health",
	"http://host:${portFor({tls:true})}/api",
	"http://host:$(call port, $(SERVICE))/api",
	`http://host:\(port(for: env))/api`,
	`http://host:{{ ports["http"] }}/api`,
	`http://host:${portFor("}")}/api`,
	"mongodb://db1:27017,db2/app",
	"mongodb://db1:27017,db2,db3:27019/app",
	"http://localhost:8080…",
	"mongodb://db1.example:27017,db2.example:27017/app",
	"mongodb://[::1]:27017,[::2]:27018/app",
	"jdbc:sqlserver://db.example:1433;databaseName=app;encrypt=true",
	"http://example.com:",
	"http://host.example:/path",
	"http://[::1]:/path",
	"https%3A%2F%2Fexample.com%2F?q=100%",
	"https%3A%2F%2Fexample.com%2F?q=100%GG",
	"http://${HOST}:${PORT}/api",
	`f"http://{host}:{port}"`,
	"http://localhost:$PORT",
	"task-queue-worker-production-deployment.yaml",
	"Edit ./deploy/task-queue-worker-production-deployment.yaml",
	"const endpoints = [http://localhost:3000];",
	"http://example.com\nNext step: run tests.",
	`const url = "http://localhost:3000";`,
	"https://example.com:8080 https://alice:REDACTED_PASSWORD@other.example/path",
	`const url = "https://example.com/?token=count"; render(url);`,
	"Please use host=example.com and token=the next lexical token, then continue parsing.",
	"GET /search?token=hello world and explain how the parser works",
	"[local](http://localhost:3000)",
	"Visit http://localhost:3000.",
	"Visit http://localhost:3000!",
	"[local](http://localhost:3000!)",
	"https://example.com:8080, then run tests.",
	"const url = `http://${host}:${port}`;",
	"http://localhost:${PORT:-3000}/api",
	"http://localhost:%s/api",
	"http://host:port/path",
	"http://localhost:PORT",
	"http://[::1]:$PORT/api",
	"http://example.com is the endpoint: use GET.",
	"http://example.com https://other.example:8080",
	"let token;token=lexer.next();return token;",
	"const host = config.host; const token = lexer.next(); return token;",
	"Edit pypi-package-release-automation.yaml",
	"Edit npm_package_configuration_defaults.json",
	"auto &token=lexer.current();",
	"ready?token=next():token=null;",
	"host=config.host; token=lexer.next();",
	"Read https://host/?token=secret and then explain the output.",
	`host=db.example password="secret words`,
	"Server=db;Pwd='secret",
}

// newDesign holds the benign texts the new design redacts on purpose.
var newDesign = map[string]struct{ want, why string }{
	"http://[::ffff:192.0.2.1]:8080/health":      {"http://[[REDACTED_IP]]:8080/health", "D-03: all IPs, IPv4-mapped IPv6 and documentation ranges included"},
	"http://[fe80::1%eth0]:8080/api":             {"http://[[REDACTED_IP]]:8080/api", "D-03: IPv6 addresses are secrets"},
	"http://[fe80::1%25eth0]:8080/api":           {"http://[[REDACTED_IP]]:8080/api", "D-03: IPv6 addresses are secrets"},
	"http://[fe80::1%en0]/api":                   {"http://[[REDACTED_IP]]/api", "D-03: IPv6 addresses are secrets"},
	"mongodb://[::1]:27017,[::2]:27018/app":      {"mongodb://[[REDACTED_IP]]:27017,[[REDACTED_IP]]:27018/app", "D-03: loopback included"},
	"http://[::1]:/path":                         {"http://[[REDACTED_IP]]:/path", "D-03: loopback included"},
	"http://[::1]:$PORT/api":                     {"http://[[REDACTED_IP]]:$PORT/api", "D-03: loopback included"},
	`{"password":"opaqueValue123"}`:              {`{"password":"REDACTED_PASSWORD"}`, "D-59: a password-named key marks its value"},
	`{"token":"opaqueValue123"}`:                 {`{"token":"[REDACTED_API_KEY]"}`, "D-59: a token-named key marks a random-looking value"},
	`{"secret":"opaqueValue123"}`:                {`{"secret":"[REDACTED_API_KEY]"}`, "D-59"},
	`{"api_key":"opaqueValue123"}`:               {`{"api_key":"[REDACTED_API_KEY]"}`, "D-59"},
	`{"access_token":"opaqueValue123"}`:          {`{"access_token":"[REDACTED_API_KEY]"}`, "D-59"},
	`{"aws_secret_access_key":"opaqueValue123"}`: {`{"aws_secret_access_key":"[REDACTED_API_KEY]"}`, "D-59"},
	`{"aws_session_token":"opaqueValue123"}`:     {`{"aws_session_token":"[REDACTED_API_KEY]"}`, "D-59"},
}

func protectedTexts() [][2]string {
	npmToken := "npm_" + strings.Repeat("aB12", 9)
	pypiToken := "pypi-" + strings.Repeat("aB12_-", 15)
	out := [][2]string{
		{"http://alice:$(fn({port])@host/api", "http://alice:REDACTED_PASSWORD@host/api"},
		{"http://alice:secret@[fe80::1%25eth0]:8080/api", "http://alice:REDACTED_PASSWORD@[[REDACTED_IP]]:8080/api"}, // D-03 for the host
		{"http://[example:secret]@host/api", "http://[example:REDACTED_PASSWORD@host/api"},
		{"http://alice:{{ .Values.port }}@host/api", "http://alice:REDACTED_PASSWORD@host/api"},
		{"http://alice:$(PORT)@host/api", "http://alice:REDACTED_PASSWORD@host/api"},
		{"http://alice:#{port}@host/api", "http://alice:REDACTED_PASSWORD@host/api"},
		{`http://alice:\(port)@host/api`, "http://alice:REDACTED_PASSWORD@host/api"},
		{"http://alice:%(port)d@host/api", "http://alice:REDACTED_PASSWORD@host/api"},
		{"http://alice:${portFor({tls:true})}@host/api", "http://alice:REDACTED_PASSWORD@host/api"},
		{`http://alice:${portFor("}")}@host/api`, "http://alice:REDACTED_PASSWORD@host/api"},
		{"http://alice:$(call port, $(SERVICE))@host/api", "http://alice:REDACTED_PASSWORD@host/api"},
		{"/prefix/http://alice:secret@host/api", "/prefix/http://alice:REDACTED_PASSWORD@host/api"},
		{"https://example.com https://alice:secret@other.example/path", "https://example.com https://alice:REDACTED_PASSWORD@other.example/path"},
		{"https://example.com\thttps : / / alice:secret@other.example/path", "https://example.com\thttps : / / alice:REDACTED_PASSWORD@other.example/path"},
		{"mongodb://alice:27017,db2.example:27017@host/app", "mongodb://alice:REDACTED_PASSWORD@host/app"},
		{"jdbc:sqlserver://alice:1433;databaseName=secret@host/app", "jdbc:sqlserver://alice:REDACTED_PASSWORD@host/app"},
		{"http://alice:port@host/path", "http://alice:REDACTED_PASSWORD@host/path"},
		{"http://alice:PORT@host/path", "http://alice:REDACTED_PASSWORD@host/path"},
		{"http://alice:${PORT:-3000}@host/path", "http://alice:REDACTED_PASSWORD@host/path"},
		{"[link](http://alice:3000.)@host/path)", "[link](http://alice:REDACTED_PASSWORD@host/path)"},
		{"http://alice:3000`@host/path", "http://alice:REDACTED_PASSWORD@host/path"},
		{"http://alice:3000!@host/path", "http://alice:REDACTED_PASSWORD@host/path"},
		{"http://alice:3000! @host/path", "http://alice:REDACTED_PASSWORD @host/path"},
		{"http://alice:3000!)@host/path", "http://alice:REDACTED_PASSWORD@host/path"},
		{"host=db.example password=secret", "host=db.example password=secret"},
		{`host=db.example password="two secret words"`, `host=db.example password="two secret words"`},
		{"host=db.example password=two secret words", "host=db.example password=two secret words"},
		{"password=secret host=db.example", "password=secret host=db.example"},
		{`const dsn = "host=db.example password=secret";`, `const dsn = "host=db.example password=secret";`},
		{"Server=db.example;Pwd=secret;", "Server=db.example;Pwd=secret;"},
		{"jdbc:sqlserver://db.example;password=secret;", "jdbc:sqlserver://db.example;password=secret;"},
		{"jdbc:sqlserver : / / db.example;password=secret;", "jdbc:sqlserver : / / db.example;password=secret;"},
		{"https://host/?token=secret&mode=read", "https://host/?token=secret&mode=read"},
		{"aws_secret_access_key=secret", "aws_secret_access_key=secret"},
		{"./" + npmToken + ".txt", "./[REDACTED_API_KEY].txt"},
		{"./" + pypiToken + ".txt", "./[REDACTED_API_KEY].txt"},
		{npmToken + "_old", "[REDACTED_API_KEY]"},
		{"MY_" + npmToken, "MY_[REDACTED_API_KEY]"},
		{"pypi-" + strings.Repeat("a", 85), "[REDACTED_API_KEY]"},
	}
	// Field names never hide a recognizable value. (They do mark an opaque
	// one in the new design: see newDesign.)
	token := "ghp_" + strings.Repeat("Ab12", 9)
	for _, name := range []string{"password", "token", "secret", "api_key", "access_token", "aws_secret_access_key", "aws_session_token", "ordinary"} {
		for _, wrap := range []func(string) string{
			func(v string) string { return "https://host/?" + name + "=" + v + "&mode=read" },
			func(v string) string { return "host=db.example;" + name + "=" + v + ";" },
			func(v string) string { return name + "=" + v },
			func(v string) string { return name + ": " + v },
			func(v string) string { return testkit.Stringify(jsontree.Obj(name, v)) },
		} {
			out = append(out, [2]string{wrap(token), wrap("[REDACTED_API_KEY]")})
			in := wrap("opaqueValue123")
			if d, ok := newDesign[in]; ok {
				out = append(out, [2]string{in, d.want})
			} else {
				out = append(out, [2]string{in, in})
			}
		}
	}
	for _, in := range benign {
		if d, ok := newDesign[in]; ok {
			out = append(out, [2]string{in, d.want})
		} else {
			out = append(out, [2]string{in, in})
		}
	}
	return out
}

func TestLegacyLiteralFalsePositiveBoundary(t *testing.T) {
	fresh := engines(t)
	for _, c := range protectedTexts() {
		t.Run("literal false-positive boundary: "+c[0], func(t *testing.T) {
			if got, _ := legacyRedact(t, fresh(), c[0]); got != c[1] {
				t.Fatalf("plain:\n got %q\nwant %q", got, c[1])
			}
			got, _ := legacyRedact(t, fresh(), testkit.NestedArgs(c[0]))
			var outer struct{ Arguments string }
			var inner struct{ Content string }
			if json.Unmarshal([]byte(got), &outer) != nil || json.Unmarshal([]byte(outer.Arguments), &inner) != nil || inner.Content != c[1] {
				t.Fatalf("nested in tool arguments:\n got %q\nwant content %q", got, c[1])
			}
		})
	}
}

func TestLegacyURIStabilityMatrix(t *testing.T) {
	schemes := []string{"http", "https", "ws", "mongodb", "custom+db.v2", "jdbc:postgresql"}
	hosts := map[string]string{ // host → how the new design shows it (D-03 masks IPs)
		"localhost": "localhost", "example.com": "example.com", "service_name": "service_name",
		"10.20.30.40": ipM, "[::1]": "[" + ipM + "]", "[fe80::1%25eth0]": "[" + ipM + "]",
	}
	ports := []string{"8080", "0", "65535", "$PORT", "${PORT}", "{{ .Values.port }}", "$(PORT)", "#{port}", `\(port)`, "%(port)d", "{port:d}"}
	paths := []string{"", "/api", "/users/@alice", "?q=word", "#fragment"}
	wrappers := []func(string) string{
		func(s string) string { return s },
		func(s string) string { return "See " + s + "." },
		func(s string) string { return "[local](" + s + ")" },
		func(s string) string { return "`" + s + "`" },
	}
	fresh := engines(t)
	checked := 0
	for _, scheme := range schemes {
		for host, shown := range hosts {
			for _, port := range ports {
				for _, suffix := range paths {
					for _, wrap := range wrappers {
						in := wrap(scheme + "://" + host + ":" + port + suffix)
						want := wrap(scheme + "://" + shown + ":" + port + suffix)
						if got, _ := legacyRedact(t, fresh(), in); got != want {
							t.Errorf("got %q want %q", got, want)
						}
						checked++
					}
				}
			}
		}
	}
	if checked != 7920 {
		t.Fatalf("checked %d combinations, want 7920", checked)
	}
}

func TestLegacyPortNotationIsNeverAPasswordExemption(t *testing.T) {
	passwords := []string{"8080", "$PORT", "${PORT}", "${PORT:?required}", "{{ .Values.port }}", "{{ .Values.port | default 80 }}",
		"$(PORT)", "#{port}", `\(port)`, "%(port)d", "{port:d}", "{}"}
	fresh := engines(t)
	for _, scheme := range []string{"http", "mongodb", "custom+db.v2"} {
		for _, pw := range passwords {
			in := scheme + "://alice:" + pw + "@host/api"
			if got, _ := legacyRedact(t, fresh(), in); got != scheme+"://alice:REDACTED_PASSWORD@host/api" {
				t.Errorf("%q → %q", in, got)
			}
			malformed := []string{scheme + ":/alice:" + pw + "@host/api"}
			if pw != "8080" {
				malformed = append(malformed, scheme+"://alice:"+pw+" more@host/api")
			}
			for _, m := range malformed {
				if got, _ := legacyRedact(t, fresh(), m); got != m {
					t.Errorf("malformed %q → %q", m, got)
				}
			}
		}
	}
}

// The legacy proxy rejected these requests ("Unsafe encoded URL"). Rejected
// text stays in the history and fails every later turn, so the new engine
// decodes leniently and redacts instead: nothing leaks, nothing is rejected.
func TestLegacyEncodedPercentInputIsRedactedNotRejected(t *testing.T) {
	fresh := engines(t)
	for _, c := range []struct{ in, secret string }{
		{"https%3A%2F%2Falice%3Asecret%40host%2F?q=100%", "secret"},
		{"https%3A%2F%2Falice%3Asecret%%40host%2F", "secret"},
		{"https%3A%2F%2Fhost%2F?key=ghp%5F" + key + "%", key},
		{"https%3A%2F%2Fhost%2F?q=%E0", ""},
	} {
		for _, in := range []string{c.in, testkit.NestedArgs(c.in)} {
			got, _ := legacyRedact(t, fresh(), in)
			if c.secret != "" && strings.Contains(got, c.secret) {
				t.Errorf("%q kept the secret: %q", in, got)
			}
		}
	}
}

func TestLegacyUnparseableCredentialLikeTextIsSkipped(t *testing.T) {
	var cases []legacyCase
	for _, in := range []string{
		"http://alice:3000.) word@host/path", "http://alice:3000! word@host/path", "http://alice:PORT word@host/path",
		"http://alice:secret/word@host/path", "http://alice smith:secret@host/path", "http://alice smith:secret/word@host/path",
		"http://alice smith:secret?word@host/path", "http://alice:secret", "mongo:/alice:secret@host/api",
		"data:/alice:secret word@host/api", "docker run -v data:/alice:secret@host nginx",
		"docker run -v data:/alice:" + strings.Repeat("secret", 90) + "@host nginx",
		"/prefix/mongo:/alice:secret@host/api", "/prefix/mongo:/alice:secret word@host/api",
		"/prefix/mongo:/alice:secret/word@host/api", "C:/alice:secret@host/api", "file://C:/alice:secret@host/api",
		"http://alice:{{ .Values.port }} word@host/api", "http://alice:#{port} word@host/api",
		`http://alice:${fn("me@domain")}/api`, "http://host:${unclosed/api",
		"http://host:" + strings.Repeat("{", 65) + "port" + strings.Repeat("}", 65) + "/api",
		"http://alice:@host", "http://alice:/secret@host", "http://alice:secret https://other.example/path",
		"mongodb://alice:27017,db2.example:27017 word@host/app",
	} {
		cases = append(cases, legacyCase{name: in, input: in, want: in})
	}
	runLegacy(t, "unparseable credential-like text is skipped: ", cases)
}

// Filename exceptions: the legacy proxy kept sk-/hf_ file names in its
// default mode and redacted them in paranoic mode. The new engine follows
// paranoic mode (fail closed), so every shape here is redacted.
func TestLegacyTokenShapedFilenamesAreRedacted(t *testing.T) {
	fresh := engines(t)
	for _, name := range []string{"hf_model_configuration_defaults", "sk-test-production-deployment"} {
		for _, ext := range []string{"txt", "yaml", "jpeg", "json", "toml", "py", "TS", "abc"} {
			file := name + "." + ext
			for _, in := range []string{file, "Edit ./deploy/" + file, testkit.Stringify(jsontree.Obj("arguments", testkit.Stringify(jsontree.Obj("path", file))))} {
				if got, _ := legacyRedact(t, fresh(), in); strings.Contains(got, name) {
					t.Errorf("%q kept %q", in, name)
				}
			}
		}
		for _, suffix := range []string{"", ".unknown", ".jsonx", ".yaml.fake", ".yaml@host", ".yaml/path"} {
			if got, _ := legacyRedact(t, fresh(), name+suffix); strings.Contains(got, name) {
				t.Errorf("%q kept %q", name+suffix, name)
			}
		}
	}
	github := "ghp_" + strings.Repeat("Ab12", 9)
	for in, want := range map[string]string{
		github + ".yaml": apiM + ".yaml",
		"sk-ant-api03-" + strings.Repeat("Ab12", 9) + ".bak":     apiM + ".bak",
		"sk-proj-" + strings.Repeat("Ab12", 9) + ".bak":          apiM + ".bak",
		"sk-svcacct-" + strings.Repeat("Ab12", 9) + ".bak":       apiM + ".bak",
		"http://alice:hf_model_configuration_defaults.yaml@host": "http://alice:REDACTED_PASSWORD@host",
	} {
		if got, _ := legacyRedact(t, fresh(), in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

// Deliberate conservative policies the legacy proxy documented as known
// limitations; the new engine keeps them.
func TestLegacyKnownLimitations(t *testing.T) {
	cases := []legacyCase{
		{name: "PEM marker documentation", input: "Use the marker " + testkit.PEM("BEGIN PRIVATE KEY") + " to recognize PEM files.", want: "Use the marker " + pemM, count: 1},
		{name: "PuTTY marker in code", input: `const signature = "PuTTY-User-Key-File-3:";`, want: `const signature = "` + pemM, count: 1},
	}
	var all []legacyCase
	for _, c := range cases {
		all = append(all, legacyCase{name: "(plain) " + c.name, input: c.input, want: c.want, count: c.count},
			legacyCase{name: "(nested JSON) " + c.name, input: testkit.NestedArgs(c.input), want: testkit.NestedArgs(c.want), count: c.count})
	}
	runLegacy(t, "KNOWN LIMITATION ", all)
}
