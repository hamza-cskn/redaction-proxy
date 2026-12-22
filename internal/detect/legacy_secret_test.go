package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Ported from the legacy proxy's test/secret-redaction.test.mjs. Expected
// outputs are the legacy ones, compared through testkit.LegacyView. Where
// the new design deliberately differs, the case carries the new expectation
// and `why` names the decision.

const (
	key  = testkit.Key
	apiM = "[REDACTED_API_KEY]"
	pemM = "[REDACTED_PRIVATE_KEY]"
	jwtM = "[REDACTED_JWT]"
	pwM  = "REDACTED_PASSWORD"
	ipM  = "[REDACTED_IP]"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// engines returns a constructor for engines with empty stores, like the
// stateless legacy redactSecrets: every case starts from nothing.
func engines(t *testing.T) func() *Engine {
	dir := t.TempDir()
	n := 0
	return func() *Engine {
		n++
		st, err := store.Open(filepath.Join(dir, fmt.Sprint(n)), bytes.Repeat([]byte{9}, 32), "legacy")
		if err != nil {
			t.Fatal(err)
		}
		return New(st, Config{})
	}
}

// legacyRedact redacts input and returns it in legacy marker names, with the
// number of markers. Redacting the output again must not change it.
func legacyRedact(t *testing.T, e *Engine, input string) (string, int) {
	t.Helper()
	res, err := e.Redact(input, ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.Redact(res.Text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil || again.Text != res.Text {
		t.Fatalf("redacting twice changed the output:\n%q\n%q", res.Text, again.Text)
	}
	text := standin.Markers(e.store, res.Text)
	return testkit.LegacyView(text), testkit.Markers(text)
}

type legacyCase struct {
	name, input, want string
	count             int
	why               string // set when the new design deliberately differs
}

func runLegacy(t *testing.T, prefix string, cases []legacyCase) {
	t.Helper()
	fresh := engines(t)
	for _, c := range cases {
		t.Run(prefix+c.name, func(t *testing.T) {
			got, n := legacyRedact(t, fresh(), c.input)
			if got != c.want || n != c.count {
				t.Fatalf("input %q\n got %q (%d markers)\nwant %q (%d markers)\n%s", c.input, got, n, c.want, c.count, c.why)
			}
		})
	}
}

var (
	github     = "ghp_" + key
	jwtHeader  = testkit.B64URL(`{"alg":"HS256","typ":"JWT"}`)
	jwtPayload = testkit.B64URL(`{"sub":"synthetic-user"}`)
	jwt        = jwtHeader + "." + jwtPayload + "." + key
	privateKey = testkit.PrivateKey("", "QUJDREVGRw==")
)

func TestLegacyAllCategories(t *testing.T) {
	token := "sk-" + strings.Repeat("a", 24)
	gh := "ghp_" + strings.Repeat("b", 24)
	jwt1 := testkit.JWT(`{"alg":"HS256"}`, `{"sub":"example"}`, strings.Repeat("c", 24))
	pem := testkit.PrivateKey("", "QUJDREVGRw==")
	got, n := legacyRedact(t, engines(t)(), strings.Join([]string{token, gh, jwt1, pem, "postgres://alice:secret@db.example/app"}, " "))
	for _, s := range []string{token, gh, jwt1, pem, ":secret@"} {
		if strings.Contains(got, s) {
			t.Fatalf("%q survived in %q", s, got)
		}
	}
	if n != 5 || !strings.Contains(got, apiM) || !strings.Contains(got, pemM) || !strings.Contains(got, jwtM) ||
		!strings.Contains(got, "postgres://alice:REDACTED_PASSWORD@db.example/app") {
		t.Fatalf("got %q (%d markers)", got, n)
	}
}

func TestLegacyNestedJSONKeepsIdentifiers(t *testing.T) {
	token := "sk-ant-" + strings.Repeat("d", 24)
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	input := testkit.Stringify(jsontree.Obj(
		"arguments", testkit.Stringify(jsontree.Obj("token", token, "id", uuid)),
		"timestamp", "2026-09-27T14:41:51Z", "database", "postgres://db.example/app", "longValue", strings.Repeat("x", 48)))
	got, n := legacyRedact(t, engines(t)(), input)
	var outer map[string]string
	var inner map[string]string
	if err := json.Unmarshal([]byte(got), &outer); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal([]byte(outer["arguments"]), &inner)
	if n != 1 || inner["token"] != apiM || inner["id"] != uuid || outer["database"] != "postgres://db.example/app" ||
		outer["longValue"] != strings.Repeat("x", 48) || outer["timestamp"] != "2026-09-27T14:41:51Z" {
		t.Fatalf("got %s (%d markers)", got, n)
	}
}

func TestLegacyURLPasswordsAcrossSchemes(t *testing.T) {
	input := strings.Join([]string{
		"rediss://:hunter2@cache.example/0",
		"jdbc:postgresql://db.example/app?user=alice&password=hunter2",
		"mongdb : / / app_user : hunter2 @ 10.20.30.40:27017/analytics_db?replicaSet=rs0",
		"postgres://db.example/app",
	}, " ")
	// Legacy: two passwords, the query password and the IP untouched. New
	// design: hunter2 is a known value once found (D-79), so every copy is
	// redacted, and the same engine masks the IP (D-03).
	want := "rediss://:REDACTED_PASSWORD@cache.example/0 jdbc:postgresql://db.example/app?user=alice&password=REDACTED_PASSWORD " +
		"mongdb : / / app_user : REDACTED_PASSWORD @ [REDACTED_IP]:27017/analytics_db?replicaSet=rs0 postgres://db.example/app"
	if got, n := legacyRedact(t, engines(t)(), input); got != want || n != 4 {
		t.Fatalf("\n got %q (%d)\nwant %q", got, n, want)
	}
}

func TestLegacySkipsAmbiguousURLs(t *testing.T) {
	fresh := engines(t)
	for _, in := range []string{
		"mongdb://user:pass word@host",
		"mongdb://user:" + strings.Repeat("x", 600) + "@host",
		"https://example.com:8443/path",
		"See https://example.com " + strings.Repeat("word ", 200),
	} {
		if got, n := legacyRedact(t, fresh(), in); got != in || n != 0 {
			t.Errorf("%q changed to %q", in, got)
		}
	}
}

func TestLegacyProviderTokens(t *testing.T) {
	tokens := [][2]string{
		{"OpenAI legacy", "sk-" + key},
		{"OpenAI project", "sk-proj-" + key + "_synthetic-tail"},
		{"OpenAI service account", "sk-svcacct-" + key + "_synthetic-tail"},
		{"Anthropic", "sk-ant-api03-" + key + "_synthetic-tail"},
		{"GitHub classic", github},
		{"GitHub fine-grained", "github_pat_" + key + "_synthetic_tail"},
		{"GitHub OAuth", "gho_" + key}, {"GitHub user", "ghu_" + key},
		{"GitHub server", "ghs_" + key}, {"GitHub refresh", "ghr_" + key},
		{"GitLab personal", "glpat-" + key + "_synthetic-tail"},
		{"GitLab OAuth", "gloas-" + key}, {"GitLab deploy", "gldt-" + key},
		{"GitLab runner", "glrt-" + key}, {"GitLab runner registration", "glrtr-" + key},
		{"GitLab CI", "glcbt-" + key}, {"GitLab pipeline trigger", "glptt-" + key},
		{"GitLab feed", "glft-" + key}, {"GitLab incoming mail", "glimt-" + key},
		{"GitLab agent", "glagent-" + key}, {"GitLab workspace", "glwt-" + key},
		{"GitLab SCIM", "glsoat-" + key}, {"GitLab feature flag", "glffct-" + key},
		{"Slack bot", "xoxb-" + "1234567890-9876543210-" + key},
		{"Slack user", "xoxp-" + "1234567890-9876543210-" + key},
		{"Slack app", "xapp-1-" + key + "-1234567890"},
		{"Stripe live", "sk_live_" + key}, {"Stripe test", "sk_test_" + key},
		{"Stripe restricted live", "rk_live_" + key}, {"Stripe restricted test", "rk_test_" + key},
		{"Stripe webhook", "whsec_" + key},
		{"Google", "AIza" + key + "_synthetic-tail"},
		{"npm", "npm_" + key},
		{"PyPI", "pypi-" + strings.Repeat(key, 3) + "_synthetic-tail"},
		{"SendGrid", "SG." + key + "." + key + "_synthetic-tail"},
	}
	var cases []legacyCase
	for _, tk := range tokens {
		cases = append(cases,
			legacyCase{name: "redacts the entire " + tk[0] + " token", input: tk[1], want: apiM, count: 1},
			legacyCase{name: "redacts " + tk[0] + " tokens in pasted configuration",
				input: `API_TOKEN="` + tk[1] + `" # synthetic fixture`, want: `API_TOKEN="` + apiM + `" # synthetic fixture`, count: 1})
	}
	runLegacy(t, "secret text: ", cases)
}

func TestLegacyRedactedTexts(t *testing.T) {
	fence := "```"
	cases := []legacyCase{
		{name: "token in prose", input: "Use " + github + " for this test.", want: "Use " + apiM + " for this test.", count: 1},
		{name: "pasted bearer header text", input: "Authorization: Bearer " + github, want: "Authorization: Bearer " + apiM, count: 1},
		{name: "Markdown fence", input: fence + "env\nTOKEN=" + github + "\n" + fence, want: fence + "env\nTOKEN=" + apiM + "\n" + fence, count: 1},
		{name: "punctuation", input: "(" + github + "),[" + github + "];" + github + "!", want: "(" + apiM + "),[" + apiM + "];" + apiM + "!", count: 3},
		{name: "Unicode context", input: "anahtar「" + github + "」gizli", want: "anahtar「" + apiM + "」gizli", count: 1},
		{name: "repeated token across CRLF", input: github + "\r\n" + github, want: apiM, count: 1,
			why: "lines of base64 alphabet in a row are one folded block: one value"},
		{name: "JWT", input: jwt, want: jwtM, count: 1},
		{name: "JWT with short claims", input: jwtHeader + ".e30." + key, want: jwtM, count: 1},
		{name: "JWT with padded claims", input: jwtHeader + ".e30=." + key, want: jwtM, count: 1},
		{name: "unsigned JWT", input: testkit.B64URL(`{"alg":"none"}`) + "." + jwtPayload + ".", want: jwtM, count: 1},
		{name: "JWT with whitespace in its decoded header", input: testkit.B64URL("{\n \"alg\": \"HS256\"\n}") + "." + jwtPayload + "." + key, want: jwtM, count: 1},
		{name: "two JWTs", input: jwt + "," + jwt, want: jwtM + "," + jwtM, count: 2},
		{name: "PEM", input: privateKey, want: pemM, count: 1},
		{name: "PEM with CRLF", input: strings.ReplaceAll(privateKey, "\n", "\r\n"), want: pemM, count: 1},
		{name: "PEM in prose", input: "before\n" + privateKey + "\nafter", want: "before\n" + pemM + "\nafter", count: 1},
		{name: "adjacent PEM blocks", input: privateKey + privateKey, want: pemM + pemM, count: 2},
		{name: "token inside PEM is covered by the block", input: strings.Replace(privateKey, "QUJDREVGRw==", github, 1), want: pemM, count: 1},
		{name: "MongoDB multi-host URL",
			input: "mongodb://app_user:S3cr3t_99@10.20.30.40:27017,10.20.30.41:27017/analytics_db?replicaSet=rs0&authSource=admin&ssl=true",
			want:  "mongodb://app_user:REDACTED_PASSWORD@[REDACTED_IP]:27017,[REDACTED_IP]:27017/analytics_db?replicaSet=rs0&authSource=admin&ssl=true", count: 3,
			why: "D-03: the same engine masks IPs; the legacy proxy did this in a separate pass"},
		{name: "MongoDB SRV", input: "mongodb+srv://alice:secret@cluster.example/app", want: "mongodb+srv://alice:REDACTED_PASSWORD@cluster.example/app", count: 1},
		{name: "misspelled scheme", input: "mongdb://alice:secret@db.example/app", want: "mongdb://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "unknown scheme", input: "custom+db.v2://alice:secret@db.example/app", want: "custom+db.v2://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "uppercase scheme", input: "POSTGRES://alice:secret@db.example/app", want: "POSTGRES://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "HTTP userinfo", input: "https://alice:secret@service.example/path", want: "https://alice:REDACTED_PASSWORD@service.example/path", count: 1},
		{name: "Redis without username", input: "rediss://:secret@cache.example/0", want: "rediss://:REDACTED_PASSWORD@cache.example/0", count: 1},
		{name: "encoded URL password", input: "postgres://alice:p%40ss%3Aword%20two@db.example/app", want: "postgres://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "colon in URL password", input: "postgres://alice:one:two:three@db.example/app", want: "postgres://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "Unicode password", input: "mysql://alice:şifre密碼@db.example/app", want: "mysql://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "shell punctuation in password", input: "mysql://alice:p$!&=word@db.example/app", want: "mysql://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "spaces around delimiters", input: "mongdb : / / alice : secret @ db.example/app", want: "mongdb : / / alice : REDACTED_PASSWORD @ db.example/app", count: 1},
		{name: "tabs around delimiters", input: "mongo\t:\t/\t/\talice\t:\tsecret\t@\tdb.example/app", want: "mongo\t:\t/\t/\talice\t:\tREDACTED_PASSWORD\t@\tdb.example/app", count: 1},
		{name: "JDBC userinfo", input: "jdbc:postgresql://alice:secret@db.example/app", want: "jdbc:postgresql://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "field names do not classify: JDBC query password", input: "jdbc:postgresql://db.example/app?user=alice&password=secret", want: "jdbc:postgresql://db.example/app?user=alice&password=secret"},
		{name: "field names do not classify: JDBC semicolon password", input: "jdbc:sqlserver://db.example;user=alice;password=secret;encrypt=true", want: "jdbc:sqlserver://db.example;user=alice;password=secret;encrypt=true"},
		{name: "field names do not classify: mixed-case query name and surrounding spaces", input: "https://db.example/?PaSsWoRd = secret &mode=read", want: "https://db.example/?PaSsWoRd = secret &mode=read"},
		{name: "field names do not classify: query password containing spaces", input: "https://db.example/?password=two secret words&mode=read", want: "https://db.example/?password=two secret words&mode=read"},
		{name: "field names do not classify: double-quoted query password", input: `https://db.example/?password="two secret words"&mode=read`, want: `https://db.example/?password="two secret words"&mode=read`},
		{name: "field names do not classify: single-quoted query password", input: "https://db.example/?password='two secret words'&mode=read", want: "https://db.example/?password='two secret words'&mode=read"},
		{name: "field names do not classify: encoded query parameter name", input: "https://db.example/?pass%77ord=secret&mode=read", want: "https://db.example/?pass%77ord=secret&mode=read"},
		{name: "field names do not classify: repeated password query parameters", input: "https://db.example/?password=first&password=second",
			want: "https://db.example/?password=REDACTED_PASSWORD&password=REDACTED_PASSWORD", count: 2,
			why: "D-59: a password-named key marks its value as a password"},
		{name: "userinfo and query password", input: "postgres://alice:first@db.example/app?password=second",
			want: "postgres://alice:REDACTED_PASSWORD@db.example/app?password=REDACTED_PASSWORD", count: 2,
			why: "D-59: a password-named key marks its value as a password"},
		{name: "API token as userinfo password", input: "postgres://alice:" + github + "@db.example/app", want: "postgres://alice:REDACTED_PASSWORD@db.example/app", count: 1},
		{name: "API token as query password", input: "https://db.example/?token=" + github, want: "https://db.example/?token=" + apiM, count: 1},
		{name: "different URLs on separate lines", input: "postgres://alice:first@one.example/app\nredis://:second@two.example/0",
			want: "postgres://alice:REDACTED_PASSWORD@one.example/app\nredis://:REDACTED_PASSWORD@two.example/0", count: 2},
		{name: "all categories together", input: github + "\n" + jwt + "\n" + privateKey + "\npostgres://alice:secret@db.example/app",
			want: apiM + "\n" + jwtM + "\n" + pemM + "\npostgres://alice:REDACTED_PASSWORD@db.example/app", count: 4},
		{name: "malformed JSON still contains a literal token", input: `{"token":"` + github + `",`, want: `{"token":"` + apiM + `",`, count: 1},
	}
	for _, kind := range []string{"RSA", "EC", "DSA", "OPENSSH", "ENCRYPTED"} {
		cases = append(cases, legacyCase{name: kind + " PEM block", input: testkit.PrivateKey(kind, "QUJDREVGRw=="), want: pemM, count: 1})
	}
	for _, name := range []string{"passwd", "pwd", "secret", "token", "api_key", "api-key", "apikey"} {
		in := "https://db.example/?" + name + "=secret&mode=read"
		cases = append(cases, legacyCase{name: name + " query parameter", input: in, want: in})
	}
	runLegacy(t, "secret text: ", cases)
}

func TestLegacyUnchangedTexts(t *testing.T) {
	same := func(name, in string) legacyCase { return legacyCase{name: name, input: in, want: in} }
	cases := []legacyCase{
		same("unterminated query value is not classified by name", `https://db.example/?password="secret words&mode=read`),
		same("empty text", ""),
		same("ordinary prose", "Explain how to configure the database."),
		same("obvious short placeholders", "sk-example ghp_example glpat-example npm_example"),
		same("UUID", "123e4567-e89b-12d3-a456-426614174000"),
		same("timestamp", "2026-09-27T14:41:51.055Z"),
		same("hex digest", strings.Repeat("ab12cd34", 8)),
		same("random identifier", strings.Repeat(key, 3)),
		same("generic dotted identifier", "abcdefghijk.lmnopqrstuv.wxyz0123456"),
		same("version", "v1.2.3"),
		{name: "public key", input: testkit.PEM("BEGIN PUBLIC KEY") + "\nQUJDREVGRw==\n" + testkit.PEM("END PUBLIC KEY"),
			want: "[publickey]", count: 1, why: "D-02: public keys are secrets"},
		{name: "certificate", input: testkit.PEM("BEGIN CERTIFICATE") + "\nQUJDREVGRw==\n" + testkit.PEM("END CERTIFICATE"),
			want: "[certificate]", count: 1, why: "D-02: certificates are secrets"},
		{name: "passwordless database URL", input: "mongodb://10.20.30.40:27017/app?replicaSet=rs0&authSource=admin&ssl=true",
			want: "mongodb://[REDACTED_IP]:27017/app?replicaSet=rs0&authSource=admin&ssl=true", count: 1,
			why: "D-03: the same engine masks IPs"},
		same("username without password", "ssh://alice@host.example"),
		same("HTTPS host and port", "https://example.com:8443/path"),
		same("email in a URL path", "https://example.com/contact/alice@example.com"),
		same("URL followed by long prose", "See https://example.com "+strings.Repeat("word ", 200)),
		{name: "IPv6 is outside the IPv4 contract", input: "http://[2a01:4f8::1]:8080/path",
			want: "http://[[REDACTED_IP]]:8080/path", count: 1, why: "D-03: IPv6 addresses are secrets too"},
		same("non-secret query values", "https://db.example/?authSource=admin&replicaSet=rs0&ssl=true"),
		same("similar but different query keys", "https://db.example/?passwordPolicy=strict&tokenCount=42&apikeyName=primary"),
		same("query names without assignment", "https://db.example/?password&token"),
		same("already redacted markers", apiM+" "+pemM+" "+jwtM+" "+pwM),
		{name: "arbitrary passwords are not a supported pattern", input: "PASSWORD=ordinary-example",
			want: "PASSWORD=REDACTED_PASSWORD", count: 1, why: "D-59: a password-named key marks its value as a password"},
		{name: "email and phone are outside the contract", input: "alice@example.com +1-202-555-0100",
			want: "alice@example.com [phone]", count: 1, why: "D-05: phone numbers are personal data (example.com addresses are reserved)"},
		{name: "base64 content is explicitly outside the contract", input: b64(github),
			want: apiM, count: 1, why: "D-79: encoded values are decoded before detection"},
	}
	runLegacy(t, "non-secret or out-of-scope text: ", cases)
}

func TestLegacyUnparseableURLs(t *testing.T) {
	var cases []legacyCase
	for _, c := range [][2]string{
		{"space inside password", "mongo://alice:secret word@host.example"},
		{"several words inside password", "mongo://alice:several secret words here@host.example"},
		{"space inside username", "mongo://alice smith:secret@host.example"},
		{"raw slash inside password", "mongo://alice:secret/word@host.example"},
		{"raw question mark inside password", "mongo://alice:secret?word@host.example"},
		{"raw hash inside password", "mongo://alice:secret#word@host.example"},
		{"raw at-sign inside password", "mongo://alice:secret@word@host.example"},
		{"empty password", "mongo://alice:@host.example"},
		{"overlong password", "mongo://alice:" + strings.Repeat("x", 600) + "@host.example"},
		{"missing at-sign", "mongo://alice:secret"},
		{"missing scheme slash", "mongdb:/alice:secret@host.example"},
	} {
		cases = append(cases, legacyCase{name: c[0], input: c[1], want: c[1]})
	}
	runLegacy(t, "unparseable URL is unchanged: ", cases)
}

func TestLegacyPartialPrivateKeys(t *testing.T) {
	p := testkit.PEM
	runLegacy(t, "partial private key text is redacted, not rejected: ", []legacyCase{
		{name: "unterminated PEM", input: "before\n" + p("BEGIN PRIVATE KEY") + "\nQUJDREVGRw==", want: "before\n" + pemM, count: 1},
		{name: "mismatched PEM footer", input: p("BEGIN RSA PRIVATE KEY") + "\nQUJDREVGRw==\n" + p("END EC PRIVATE KEY"), want: pemM, count: 1},
		{name: "orphan PEM footer", input: "QUJDREVGRw==\n" + p("END PRIVATE KEY") + "\nafter", want: pemM + "\nafter", count: 1},
		{name: "PuTTY header", input: "before PuTTY-User-Key-File-3: ssh-ed25519\nQUJDREVGRw==", want: "before " + pemM, count: 1},
	})
}

func TestLegacyNestedJSONText(t *testing.T) {
	var cases []legacyCase
	for _, c := range [][3]string{
		{"API key", github, apiM},
		{"PEM", privateKey, pemM},
		{"JWT", jwt, jwtM},
		{"URL password", "mongo://alice:secret@host.example", "mongo://alice:REDACTED_PASSWORD@host.example"},
	} {
		for _, depth := range []int{1, 2, 4} {
			body, want := c[1], c[2]
			for i := 0; i < depth; i++ {
				body = testkit.Stringify(jsontree.Obj("content", body, "unchanged", "ordinary text", "count", 7))
				want = testkit.Stringify(jsontree.Obj("content", want, "unchanged", "ordinary text", "count", 7))
			}
			cases = append(cases, legacyCase{name: fmt.Sprintf("%s nested %d levels", c[0], depth), input: body, want: want, count: 1})
		}
	}
	cases = append(cases,
		legacyCase{name: "Unicode-escaped token prefix without changing unrelated bytes",
			input: ` { "token": "\u0067hp_` + key + `", "n": 9007199254740993, "escape": "\u0041" } `,
			want:  ` { "token": "` + apiM + `", "n": 9007199254740993, "escape": "\u0041" } `, count: 1},
		legacyCase{name: "property names, arrays, nulls and booleans",
			input: `{"` + github + `":["` + github + `",null,true,42,"ordinary text"]}`,
			want:  `{"` + apiM + `":["` + apiM + `",null,true,42,"ordinary text"]}`, count: 2},
		legacyCase{name: "escaped URL delimiters",
			input: `{"input":"mongo:\/\/alice\u003asecret\u0040host.example"}`,
			want:  `{"input":"mongo://alice:REDACTED_PASSWORD@host.example"}`, count: 1},
		legacyCase{name: "nested unparseable URLs remain unchanged",
			input: testkit.Stringify(jsontree.Obj("arguments", testkit.Stringify(jsontree.Obj("url", "mongo://alice:secret word@host.example")))),
			want:  testkit.Stringify(jsontree.Obj("arguments", testkit.Stringify(jsontree.Obj("url", "mongo://alice:secret word@host.example"))))},
	)
	runLegacy(t, "JSON text: ", cases)
}

func TestLegacySkippedURLDoesNotAffectLaterCalls(t *testing.T) {
	e := engines(t)()
	for i := 0; i < 3; i++ {
		if got, _ := legacyRedact(t, e, "mongo://alice:secret word@host.example"); got != "mongo://alice:secret word@host.example" {
			t.Fatalf("attempt %d: %q", i, got)
		}
		if got, _ := legacyRedact(t, e, github); got != apiM {
			t.Fatalf("attempt %d: %q", i, got)
		}
		if got, _ := legacyRedact(t, e, "ordinary text"); got != "ordinary text" {
			t.Fatalf("attempt %d: %q", i, got)
		}
	}
}

func TestLegacyLongNonSecretText(t *testing.T) {
	fresh := engines(t)
	for _, in := range []string{strings.Repeat("A", 32768), "A." + strings.Repeat("b", 32768)} {
		if got, n := legacyRedact(t, fresh(), in); got != in || n != 0 {
			t.Errorf("long text of %d bytes changed", len(in))
		}
	}
}

func TestLegacyCodeAndFilenameBoundaries(t *testing.T) {
	fresh := engines(t)
	for _, c := range [][2]string{
		{"http://${HOST}:${PORT}/api", "http://${HOST}:${PORT}/api"},
		{`f"http://{host}:{port}"`, `f"http://{host}:{port}"`},
		{"http://localhost:$PORT", "http://localhost:$PORT"},
		{"task-queue-worker-production-deployment.yaml", "task-queue-worker-production-deployment.yaml"},
		{"http://alice:secret@${HOST}:${PORT}/api", "http://alice:REDACTED_PASSWORD@${HOST}:${PORT}/api"},
		{"http://alice:$PORT@host.example/api", "http://alice:REDACTED_PASSWORD@host.example/api"},
		{"MY_sk-" + key, "MY_" + apiM},
		{"./sk-" + key + ".txt", "./" + apiM + ".txt"},
	} {
		t.Run("code and filename boundary: "+c[0], func(t *testing.T) {
			if got, _ := legacyRedact(t, fresh(), c[0]); got != c[1] {
				t.Fatalf("got %q want %q", got, c[1])
			}
			history := testkit.Stringify(jsontree.Obj("messages", jsontree.Array{
				jsontree.Obj("role", "user", "content", c[0]),
				jsontree.Obj("role", "assistant", "content", "Acknowledged."),
				jsontree.Obj("role", "user", "content", "Continue."),
			}))
			got, _ := legacyRedact(t, fresh(), history)
			var h struct {
				Messages []struct{ Content string } `json:"messages"`
			}
			if err := json.Unmarshal([]byte(got), &h); err != nil || h.Messages[0].Content != c[1] {
				t.Fatalf("in a history: got %q want %q", got, c[1])
			}
		})
	}
}
