package detect

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// Behaviour of connection strings, URLs and the "@" sign. A case states the
// wanted behaviour; a gap mark records that the code doesn't meet it today.

// Values are built at runtime: no literal secret is in this file.
var (
	urlPw   = testkit.Entropy(16, 4101) // a random password
	urlPwA  = testkit.Entropy(10, 4102) // two halves, for passwords with a
	urlPwB  = testkit.Entropy(10, 4103) // special character in the middle
	urlTok  = testkit.Entropy(40, 4104)
	urlHost = "db.example.com" // a public name: not a secret by itself
)

// urlDSN is the plain well-formed case every variation starts from.
func urlDSN(pw string) string { return "postgres://app:" + pw + "@" + urlHost + ":5432/app" }

type urlSpan struct {
	value string
	typ   marker.Type
}

// urlCase is one wanted behaviour: secrets that must be gone, exact findings
// that must exist, pieces that must stay readable.
type urlCase struct {
	name, text string
	profile    Profile
	cfg        Config
	redact     []string
	spans      []urlSpan
	keep       []string
	same       bool // the whole text must come out unchanged
	gap        testkit.Gap
}

// urlRedact wants no 8-character piece of any secret left in the output.
func urlRedact(name, text string, secrets ...string) urlCase {
	return urlCase{name: name, text: text, redact: secrets}
}

// urlKeep wants every piece still readable; with no pieces, the whole text
// must come out unchanged.
func urlKeep(name, text string, pieces ...string) urlCase {
	return urlCase{name: name, text: text, keep: pieces, same: len(pieces) == 0}
}

// span also wants a finding with exactly this value and type.
func (c urlCase) span(value string, t marker.Type) urlCase {
	c.spans = append(c.spans[:len(c.spans):len(c.spans)], urlSpan{value, t})
	return c
}

func (c urlCase) keeps(pieces ...string) urlCase {
	c.keep = append(c.keep[:len(c.keep):len(c.keep)], pieces...)
	return c
}

func (c urlCase) prof(p Profile) urlCase { c.profile = p; return c }

func (c urlCase) declared(domains ...string) urlCase {
	c.cfg = Config{DeclaredDomains: domains}
	return c
}

func (c urlCase) leak() urlCase  { c.gap = testkit.Leak; return c }
func (c urlCase) fp() urlCase    { c.gap = testkit.FalsePositive; return c }
func (c urlCase) wrong() urlCase { c.gap = testkit.Wrong; return c }

// urlObserve returns what differs from the wanted behaviour and of which
// kind: a leak outranks a false positive, which outranks a wrong type or span.
func urlObserve(t *testing.T, c urlCase) (testkit.Gap, string, Result) {
	t.Helper()
	res, _ := redactFresh(t, c.cfg, c.text, c.profile)
	var leaks, lost, wrong []string
	for _, s := range c.redact {
		if w, ok := testkit.FindLeak(res.Text, s); ok {
			leaks = append(leaks, fmt.Sprintf("%q is left", w))
		}
	}
	for _, k := range c.keep {
		if !strings.Contains(res.Text, k) {
			lost = append(lost, fmt.Sprintf("%q was redacted", k))
		}
	}
	if c.same && res.Text != c.text {
		lost = append(lost, "the text changed")
	}
	if len(c.spans) > 0 {
		e, _ := newEngine(t, c.cfg)
		fs := e.Scan(c.text, c.profile)
		for _, sp := range c.spans {
			exact, covered := false, false
			for _, f := range fs {
				exact = exact || (f.Value == sp.value && f.Type == sp.typ && c.text[f.Start:f.End] == sp.value)
				covered = covered || strings.Contains(f.Value, sp.value)
			}
			switch {
			case exact:
			case covered:
				wrong = append(wrong, fmt.Sprintf("%q is covered, but not as exactly one %s finding", sp.value, sp.typ))
			default:
				leaks = append(leaks, fmt.Sprintf("no finding covers %q", sp.value))
			}
		}
	}
	kind := testkit.Works
	switch {
	case len(leaks) > 0:
		kind = testkit.Leak
	case len(lost) > 0:
		kind = testkit.FalsePositive
	case len(wrong) > 0:
		kind = testkit.Wrong
	}
	return kind, strings.Join(append(append(leaks, lost...), wrong...), "; "), res
}

func urlRun(t *testing.T, cases []urlCase) {
	t.Helper()
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.name] {
			t.Fatalf("duplicate case name %q", c.name)
		}
		seen[c.name] = true
		t.Run(c.name, func(t *testing.T) {
			kind, what, res := urlObserve(t, c)
			if c.gap != testkit.Works && kind != testkit.Works && kind != c.gap {
				t.Errorf("case %q is marked %q but behaves as %q: %s", c.name, c.gap, kind, what)
				return
			}
			testkit.Check(t, c.gap, kind == testkit.Works, "[%s] case %q: %s; output %q; findings %s",
				kind, c.name, what, res.Text, describe(res.Findings))
		})
	}
}

// Every scheme, known or not: the password position of
// scheme://user:password@host is a password. User and host stay readable.
func TestBehaviorURLSchemes(t *testing.T) {
	var cases []urlCase
	for _, s := range []string{
		"postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "rediss", "amqp", "amqps",
		"kafka", "sftp", "smb", "ldap", "ldaps", "http", "https", "ftp", "ssh", "nats", "clickhouse",
		"xyzdb", "my-proto.v2",
	} {
		text := s + "://svc_user:" + urlPw + "@" + urlHost + ":5432/app"
		cases = append(cases, urlRedact("scheme "+s, text, urlPw).span(urlPw, marker.Password).
			keeps(s+"://svc_user:", "@"+urlHost+":5432/app"))
	}
	for _, s := range []string{"redis", "rediss", "amqp"} {
		text := s + "://:" + urlPw + "@cache.example.com:6379/0"
		cases = append(cases, urlRedact("empty user "+s, text, urlPw).span(urlPw, marker.Password).
			keeps(s+"://:", "@cache.example.com:6379/0"))
	}
	cases = append(cases,
		urlRedact("uppercase scheme", "POSTGRES://app:"+urlPw+"@"+urlHost+"/app", urlPw).span(urlPw, marker.Password),
		urlRedact("mixed case scheme", "Https://app:"+urlPw+"@"+urlHost+"/", urlPw).span(urlPw, marker.Password),
		urlRedact("jdbc prefix before the scheme", "jdbc:mysql://app:"+urlPw+"@"+urlHost+":3306/app", urlPw).span(urlPw, marker.Password),
		urlRedact("go mysql dsn behind a scheme", "mysql://app:"+urlPw+"@tcp("+urlHost+":3306)/app", urlPw).span(urlPw, marker.Password),
	)
	urlRun(t, cases)
}

// The whole password is one finding, whatever characters it holds. The last
// "@" before the host ends the userinfo, as URL parsers read it.
func TestBehaviorURLPasswordCharacters(t *testing.T) {
	type sep struct {
		label, s string
		gap      testkit.Gap
	}
	var cases []urlCase
	for _, s := range []sep{
		{"colon", ":", testkit.Works}, {"exclamation mark", "!", testkit.Works}, {"dollar", "$", testkit.Works},
		{"ampersand", "&", testkit.Works}, {"asterisk", "*", testkit.Works}, {"plus", "+", testkit.Works},
		{"comma", ",", testkit.Works}, {"semicolon", ";", testkit.Works}, {"equals", "=", testkit.Works},
		{"tilde", "~", testkit.Works}, {"caret", "^", testkit.Works}, {"pipe", "|", testkit.Works},
		{"backslash", `\`, testkit.Works}, {"backtick", "`", testkit.Works}, {"brackets", "[]", testkit.FalsePositive},
		{"percent sign", "%", testkit.Works},
		// After a bracket the rest reads as an email, password@host, and the
		// host is swallowed into the password's marker.
		{"braces", "{}", testkit.FalsePositive}, {"parentheses", "()", testkit.FalsePositive},
		{"percent-escaped at", "%40", testkit.Works}, {"percent-escaped slash", "%2F", testkit.Works},
		{"two percent escapes", "%3A%23", testkit.Works},
		{"unicode letters", "üñé", testkit.Works}, {"emoji", "🔑", testkit.Works},
		// Not valid URL syntax, but people paste such passwords unescaped and
		// drivers accept many of them.
		{"raw at sign", "@", testkit.Leak}, {"raw slash", "/", testkit.Leak}, {"raw hash", "#", testkit.Leak},
		{"raw question mark", "?", testkit.Leak}, {"double quote", `"`, testkit.Leak},
		{"single quote", "'", testkit.Leak}, {"angle brackets", "<>", testkit.Leak},
		// Debatable: with a space the text may as well be prose. The legacy
		// suite wants it skipped; a random password around it says otherwise.
		{"space", " ", testkit.Leak},
	} {
		pw := urlPwA + s.s + urlPwB
		c := urlRedact("password with "+s.label, urlDSN(pw), urlPwA, urlPwB).span(pw, marker.Password).
			keeps("postgres://app:", "@"+urlHost+":5432/app")
		c.gap = s.gap
		cases = append(cases, c)
	}
	long := func(n int) string { return testkit.Entropy(n, 4110) }
	cases = append(cases,
		urlRedact("numeric password that looks like a port", urlDSN("54321987"), "54321987").span("54321987", marker.Password),
		urlRedact("three character password", urlDSN("x7Q")).span("x7Q", marker.Password),
		urlRedact("password that is a provider token", "https://alice:"+testkit.GitHub(4111)+"@github.com/org/repo.git", testkit.GitHub(4111)).keeps("https://alice:", "@github.com/org/repo.git"),
		urlRedact("password of 300 characters", urlDSN(long(300)), long(300)).span(long(300), marker.Password),
		urlRedact("password of 500 characters", urlDSN(long(500)), long(500)).span(long(500), marker.Password),
		// With more than 512 bytes before the "@" the URL scanner gave up.
		urlRedact("password of 600 characters", urlDSN(long(600)), long(600)).span(long(600), marker.Password),
		urlRedact("password of 5000 characters", urlDSN(long(5000)), long(5000)).span(long(5000), marker.Password),
		urlRedact("user name of 600 characters", "postgres://"+strings.Repeat("u", 600)+":"+urlPw+"@"+urlHost+"/app", urlPw).span(urlPw, marker.Password),
		// Once found, the same value is redacted wherever else it stands.
		urlRedact("the same password again outside the URL", urlDSN(urlPw)+"\nretry with "+urlPw+" failed", urlPw),
	)
	urlRun(t, cases)
}

// Broken, partial and unusual syntax. The wanted line: text is a connection
// string when a scheme is followed by user:password@, even if the rest is
// damaged; the password is then redacted and nothing else.
func TestBehaviorURLBrokenSyntax(t *testing.T) {
	pw := urlPw
	urlRun(t, []urlCase{
		urlRedact("spaces around every delimiter", "postgres : // app : "+pw+" @ "+urlHost+" /app", pw).span(pw, marker.Password),
		urlRedact("space before the at sign", "postgres://app:"+pw+" @"+urlHost+"/app", pw).span(pw, marker.Password),
		urlRedact("tab after the colon", "postgres://app:\t"+pw+"@"+urlHost+"/app", pw).span(pw, marker.Password).keeps("@" + urlHost + "/app").fp(),
		urlRedact("misspelled scheme", "postgress://app:"+pw+"@"+urlHost+"/app", pw).span(pw, marker.Password),
		urlRedact("single slash after the scheme", "postgres:/app:"+pw+"@"+urlHost+"/app", pw).span(pw, marker.Password).wrong(),
		urlRedact("no slashes after the scheme", "postgres:app:"+pw+"@"+urlHost+"/app", pw).span(pw, marker.Password).wrong(),
		// Debatable: without a scheme this is only a shape, but
		// user:random@host:port/db has no other reading. Today the email
		// rule catches some of these by accident, as password@host.
		urlRedact("missing scheme", "app:"+pw+"@"+urlHost+":5432/app", pw).span(pw, marker.Password).wrong(),
		urlRedact("missing scheme after a key", "dsn: app:"+pw+"@"+urlHost+":5432/app", pw).span(pw, marker.Password).wrong(),
		urlRedact("missing scheme, address as the host", "app:"+pw+"@10.20.30.40:5432/app", pw).leak(),
		urlRedact("scheme-relative", "//app:"+pw+"@"+urlHost+"/app", pw).span(pw, marker.Password).wrong(),
		// libpq reads an empty host as the local socket.
		urlRedact("missing host before the path", "postgres://app:"+pw+"@/app", pw).leak(),
		urlRedact("missing host at the end of the text", "postgres://app:"+pw+"@", pw).leak(),
		urlRedact("doubled at sign", "postgres://app:"+pw+"@@"+urlHost+"/app", pw).leak(),
		// Azure Database user names are user@server.
		urlRedact("at sign in the user name", "postgres://app@pgsrv1:"+pw+"@pgsrv1.postgres.database.azure.com/app", pw).leak(),
		// SMTP and IMAP logins are whole addresses.
		urlRedact("email address as the user name", "smtp://alice.smith@acme-tools.io:"+pw+"@smtp.example.org:587", pw).keeps("@smtp.example.org:587").leak(),
		urlRedact("percent-escaped at sign in the user name", "postgres://app%40pgsrv1:"+pw+"@pgsrv1.postgres.database.azure.com/app", pw).span(pw, marker.Password),
		// A terminal or a mail client wrapped the line.
		urlRedact("line break inside the password", "postgres://app:"+urlPwA+"\n"+urlPwB+"@"+urlHost+"/app", urlPwA, urlPwB).leak(),
		urlRedact("line break after the at sign", "postgres://app:"+pw+"@\n"+urlHost+"/app", pw).leak(),
		urlRedact("line break before the password", "postgres://app:\n"+pw+"@"+urlHost+"/app", pw).span(pw, marker.Password).wrong(),
		urlRedact("backslash line continuation in the password", "postgres://app:"+urlPwA+"\\\n"+urlPwB+"@"+urlHost+"/app", urlPwA, urlPwB).leak(),
		// Debatable: cut before the "@" nothing proves a password, but a
		// random value after user: is not a port.
		urlRedact("truncated before the at sign", "postgres://app:"+pw, pw).leak(),
		urlRedact("truncated with an ellipsis", "postgres://app:"+pw+"... (truncated)", pw).leak(),
		urlRedact("truncated after the at sign", "error: postgres://app:"+pw+"@db.exa", pw).span(pw, marker.Password),
		urlRedact("several hosts", "mongodb://app:"+pw+"@h1.example.com:27017,h2.example.com:27017,h3.example.com/db?replicaSet=rs0", pw).span(pw, marker.Password).
			keeps("h1.example.com:27017,h2.example.com:27017,h3.example.com/db?replicaSet=rs0"),
		urlRedact("two URLs on one line", urlDSN(pw)+" redis://:"+urlTok+"@cache.example.com/0", pw, urlTok).span(pw, marker.Password).span(urlTok, marker.Password),
		urlRedact("sentence period after the URL", "It was "+urlDSN(pw)+".", pw).span(pw, marker.Password),
		urlRedact("user only, token as the user name", "https://"+testkit.GitHub(4112)+"@github.com/org/repo.git", testkit.GitHub(4112)).span(testkit.GitHub(4112), marker.Token),
		// Debatable: a lone user name is not a secret, but 40 random
		// characters before "@" are a token (git remotes, package indexes).
		urlRedact("user only, opaque random user name", "https://"+urlTok+"@git.example.com/org/repo.git", urlTok).leak(),

		// Not connection strings, or nothing secret in them.
		urlKeep("user only, no password", "ssh://deploy@build.example.org:22/srv/app"),
		urlKeep("user only, postgres", "postgres://app@"+urlHost+"/app"),
		urlKeep("empty password", "postgres://app:@"+urlHost+"/app"),
		urlKeep("host and port, no userinfo", "https://"+urlHost+":8443/path?next=/a@b"),
		urlKeep("at sign in the path", "https://example.org/@alice/posts/123"),
		urlKeep("at sign in the query", "https://maps.example.org/place?q=cafe@52.5/13.4z"),
		urlKeep("ssh URL with a port", "ssh://git@github.com:22/org/repo.git"),
		urlKeep("scp target with a path", "scp -P 2222 build.tar deploy@host:/srv/app/"),
		urlKeep("image with registry port and digest", "registry.example.com:5000/team/app@sha256:"+urlHexDigest()),
		urlKeep("resolution and refresh rate", "mode 1920x1080@60Hz, ratio 16:9, see a/b"),
		urlKeep("prose with colon, slash and at", "Error: cannot reach host: retry @ 5s (see http://docs.example.com/faq)"),
		urlKeep("clone and install a pinned package", "git clone https://github.com/org/repo.git && cd repo && npm i left-pad@1.3.0"),
		urlKeep("proxy with port, then an ssh target", "via http://proxy.example.com:3128 to deploy@host"),
	})
}

func urlHexDigest() string {
	sum := sha256.Sum256([]byte("behaviour test image"))
	return hex.EncodeToString(sum[:])
}

// A template or placeholder in the password position is not a password: the
// agent needs to read and edit it. Redacting one also registers it as a
// known value, which then matches elsewhere.
func TestBehaviorURLPasswordTemplates(t *testing.T) {
	dsn := func(pw string) string { return "postgres://app:" + pw + "@" + urlHost + ":5432/app" }
	urlRun(t, []urlCase{
		urlKeep("shell variable in braces", dsn("${DB_PASS}")),
		urlKeep("bare shell variable", dsn("$DB_PASS")).fp(),
		urlKeep("shell variable with a default", dsn("${DB_PASS:-}")),
		urlKeep("every part a shell variable", "postgres://${DB_USER}:${DB_PASS}@${DB_HOST}:${DB_PORT}/${DB_NAME}"),
		urlKeep("command substitution", dsn("$(cat /run/secrets/db_pass)")).fp(),
		urlKeep("helm value with spaces", dsn("{{ .Values.pw }}")).fp(),
		urlKeep("helm value without spaces", dsn("{{.Values.pw}}")).fp(),
		urlKeep("github actions secret", dsn("${{ secrets.DB_PASS }}")),
		urlKeep("printf verb", dsn("%s")),
		urlKeep("printf verbs everywhere", `fmt.Sprintf("postgres://%s:%s@%s:%d/%s", user, pass, host, port, name)`),
		urlKeep("python named format", dsn("%(password)s")),
		urlKeep("python f-string field", `f"postgres://{user}:{password}@{host}/{db}"`),
		urlKeep("ruby interpolation", dsn("#{ENV['DB_PASS']}")).fp(),
		urlKeep("javascript template call", "`postgres://app:${encodeURIComponent(pw)}@"+urlHost+"/app`"),
		urlKeep("string concatenation", `"postgres://" + user + ":" + pass + "@" + host + "/app"`),
		urlKeep("placeholder in angle brackets", dsn("<password>")),
		urlKeep("uppercase placeholder in angle brackets", dsn("<PASSWORD>")),
		urlKeep("atlas placeholder", "mongodb+srv://<db_username>:<db_password>@cluster0.example.mongodb.net/"),
		urlKeep("bracket placeholder", "postgresql://postgres:[YOUR-PASSWORD]@db.example.supabase.co:5432/postgres").fp(),
		urlKeep("uppercase words as placeholders", "postgresql://USER:PASSWORD@HOST:PORT/DATABASE").fp(),
		urlKeep("the words user and pass", "Use the form scheme://user:pass@host:port/db for the DSN.").fp(),
		urlKeep("the words username and password", "DATABASE_URL=postgres://username:password@localhost:5432/mydb").fp(),
		urlKeep("masked with asterisks", dsn("********")).fp(),
		urlKeep("masked with x", dsn("xxxxxxxx")).fp(),
		urlKeep("the word redacted", dsn("REDACTED")).fp(),
		urlKeep("placeholder your_password", dsn("YOUR_PASSWORD")).fp(),
		// The placeholder password is an ordinary word: it must not become a
		// known value that is then redacted in the prose around it.
		urlKeep("placeholder password does not taint the word", "postgres://user:password@localhost:5432/mydb\nThen set the password in config.yaml.").fp(),
		// Debatable: postgres:postgres is a real, if public, default. Either
		// way the scheme, the user and the database name must stay readable.
		urlKeep("default credentials do not taint the scheme", "postgres://postgres:postgres@localhost:5432/postgres", "postgres://postgres:", "@localhost:5432/postgres"),
		// A literal next to a template is still a secret.
		urlRedact("template user, literal password", "postgres://${DB_USER}:"+urlPw+"@${DB_HOST}/app", urlPw).span(urlPw, marker.Password).keeps("${DB_USER}", "${DB_HOST}"),
		urlRedact("literal password with a template suffix", dsn(urlPw+"${SUFFIX}"), urlPw),
		urlRedact("template with a literal after it", dsn("${PREFIX}"+urlPw), urlPw),
		urlRedact("template with a literal default", dsn("${DB_PASS:-"+urlPw+"}"), urlPw),
		// One API token as both user and password is no default credential.
		urlRedact("token as user and password", "smtp://6f1c2a4e-9b3d-4f7a-8e2c-1d5b7a9c3e0f:6f1c2a4e-9b3d-4f7a-8e2c-1d5b7a9c3e0f@smtp.example.com:587", "6f1c2a4e-9b3d-4f7a-8e2c-1d5b7a9c3e0f"),
	})
}

// Credentials in the query string and the fragment.
func TestBehaviorURLQueryCredentials(t *testing.T) {
	base := "https://api.example.com/v1/items"
	q := func(key string) urlCase {
		return urlRedact("query "+key, base+"?page=2&"+key+"="+urlTok+"&sort=asc", urlTok).keeps(base+"?page=2&"+key+"=", "&sort=asc")
	}
	urlRun(t, []urlCase{
		urlRedact("query password", "postgres://"+urlHost+"/app?user=app&password="+urlPw+"&sslmode=require", urlPw).span(urlPw, marker.Password).keeps("?user=app&password=", "&sslmode=require"),
		urlRedact("query sslpassword", "postgres://"+urlHost+"/app?sslmode=verify-full&sslpassword="+urlPw, urlPw).span(urlPw, marker.Password),
		urlRedact("query password, percent-escaped", "postgres://"+urlHost+"/app?password="+urlPwA+"%40"+urlPwB+"&x=1", urlPwA, urlPwB).span(urlPwA+"%40"+urlPwB, marker.Password).leak(),
		urlRedact("query pwd", "sqlserver://"+urlHost+"?database=app&pwd="+urlPw, urlPw).span(urlPw, marker.Password),
		q("access_token").span(urlTok, marker.Token),
		q("token").span(urlTok, marker.Token),
		q("api_key").span(urlTok, marker.APIKey),
		q("apikey").span(urlTok, marker.APIKey),
		q("client_secret").span(urlTok, marker.APIKey),
		q("auth"),
		q("key").leak(),             // Google style ?key=
		q("sig").leak(),             // Azure SAS
		q("signature").leak(),       // signed URLs
		q("X-Amz-Signature").leak(), // S3 presigned URLs
		q("X-Amz-Credential"),
		q("code").leak(), // OAuth authorization code; debatable, it is short-lived
		q("jwt").leak(),
		q("sessionid"),
		urlRedact("fragment access_token", "https://app.example.com/callback#access_token="+urlTok+"&token_type=bearer", urlTok).span(urlTok, marker.Token).keeps("&token_type=bearer"),
		urlRedact("userinfo and query password together", "postgres://app:"+urlPw+"@"+urlHost+"/app?sslpassword="+urlTok, urlPw, urlTok),
		urlKeep("query password template", "postgres://"+urlHost+"/app?user=app&password=${DB_PASS}"),
		urlKeep("query with harmless keys", base+"?keyword=redis&author=alice&passenger=2&tokenizer=bpe"),
	})
}

// The same URL in the places an agent meets it: only the password goes, the
// syntax around it stays intact.
func TestBehaviorURLEmbedded(t *testing.T) {
	pw, dsn := urlPw, urlDSN(urlPw)
	in := func(name, text string, keep ...string) urlCase {
		return urlRedact(name, text, pw).keeps(keep...).keeps("postgres://app:", "@"+urlHost+":5432/app")
	}
	urlRun(t, []urlCase{
		in("json value", `{"database_url": "`+dsn+`", "pool": 5}`, `{"database_url": "`, `", "pool": 5}`),
		in("json value under a neutral key", `{"items": ["`+dsn+`"]}`),
		in("nested json tool arguments", testkit.NestedArgs("run psql "+dsn)),
		in("yaml value", "db:\n  url: "+dsn+"\n  pool: 5\n", "db:\n  url: ", "\n  pool: 5\n"),
		in("yaml quoted value", "url: \""+dsn+"\"\n"),
		in("env line", "DATABASE_URL="+dsn+"\nPORT=8080\n", "DATABASE_URL=", "\nPORT=8080"),
		in("env line with export and quotes", "export DATABASE_URL='"+dsn+"'", "export DATABASE_URL='"),
		in("docker compose environment list", "    environment:\n      - DATABASE_URL="+dsn+"\n"),
		in("shell command", `psql "`+dsn+`" -c 'select 1'`, `-c 'select 1'`),
		in("docker run flag", "docker run -e DATABASE_URL="+dsn+" app:latest", "app:latest"),
		in("markdown link", "see [the database]("+dsn+") for details", "see [the database](", ") for details"),
		in("markdown inline code", "run `psql "+dsn+"` first"),
		in("html attribute", `<a href="`+dsn+`" class="db">db</a>`, `<a href="`, `" class="db">db</a>`),
		in("xml property", `<property name="url" value="`+dsn+`"/>`, `<property name="url" value="`),
		in("log line", "2026-01-02T03:04:05Z ERROR dial "+dsn+": connection refused", "2026-01-02T03:04:05Z ERROR dial ", ": connection refused"),
		in("python stack trace", "Traceback (most recent call last):\n  File \"/app/db.py\", line 12, in connect\n    engine = create_engine(\""+dsn+"\")\nsqlalchemy.exc.OperationalError: could not connect", `File "/app/db.py", line 12`),
		in("java stack trace", "Caused by: org.postgresql.util.PSQLException: Connection to "+dsn+" refused\n\tat org.postgresql.Driver.connect(Driver.java:297)", "at org.postgresql.Driver.connect(Driver.java:297)"),
		in("go source string", `db, err := sql.Open("postgres", "`+dsn+`")`, `db, err := sql.Open("postgres", "`),
		in("code comment", "# old: "+dsn+"\n"),
		in("in parentheses", "(connect via "+dsn+")"),
		in("git diff line", "-DATABASE_URL="+dsn+"\n+DATABASE_URL=${DATABASE_URL}\n", "+DATABASE_URL=${DATABASE_URL}"),
		urlRedact("pip index URL", "pip install --index-url https://ci:"+pw+"@pypi.example.com/simple pkg", pw).span(pw, marker.Password).keeps("@pypi.example.com/simple pkg"),
		// The user name ends in "token": the key=value rule must not take
		// the rest of the URL for its value.
		urlRedact("git remote with a token", "origin\thttps://x-access-token:"+urlTok+"@github.com/org/repo.git (fetch)", urlTok).span(urlTok, marker.Password).keeps("@github.com/org/repo.git (fetch)"),
		urlRedact("npmrc auth token", "//registry.npmjs.org/:_authToken="+urlTok, urlTok).span(urlTok, marker.Token).keeps("//registry.npmjs.org/:_authToken="),
		// The whole encoded run goes: the URL can't be cut out of it.
		urlRedact("whole URL percent-encoded in a query", "https://app.example.com/login?next="+url.QueryEscape(dsn), pw).leak(),
		urlRedact("whole URL in base64", "DATABASE_URL_B64="+base64.StdEncoding.EncodeToString([]byte(dsn)), base64.StdEncoding.EncodeToString([]byte(dsn))),
		// Debatable: under the secret-heavy profile (printenv, .env) the whole
		// value goes today. The password must go; the host is what the agent
		// needs to debug the connection.
		urlRedact("env line under the secret-heavy profile", "DATABASE_URL="+dsn, pw).prof(ProfileSecretHeavy).keeps("@" + urlHost),
		// A URL with no password in it is still taken whole when it looks
		// random: a token as the user, or in the path.
		urlRedact("env line with a token as the URL's user", "SENTRY_DSN=https://"+urlTok+"@o1.ingest.example/42", urlTok).prof(ProfileSecretHeavy),
		urlRedact("env line with a token in the URL's path", "WEBHOOK=https://hooks.example/services/"+urlTok, urlTok).prof(ProfileSecretHeavy),
		urlRedact("env line under the authorship profile", "+DATABASE_URL="+dsn, pw).prof(ProfileAuthorship).span(pw, marker.Password),
	})
}

// The host part: addresses, internal names and declared domains are
// redacted with their own type; public names, localhost and the user name
// stay. Debatable: the user name is kept on purpose, it is rarely a secret
// and the agent needs it to read errors.
// A user name that reads as a secret's key (x-access-token, oauth2-token)
// is still a URL's user: the password after it ends at the "@" before the
// host. The host and path are no part of the value, so the token alone is
// what gets known.
func TestBehaviorURLUserNamedLikeAKey(t *testing.T) {
	remote := "https://x-access-token:" + urlTok + "@github.com/org/repo.git"
	tokRun(t, []tokCase{
		tokRedact("git remote", remote, urlTok, marker.Password).keeping("https://x-access-token:", "@github.com/org/repo.git"),
		tokRedact("git remote in an env file", "GIT_URL="+remote, urlTok, marker.Password).keeping("@github.com/org/repo.git").heavy(),
		tokRedact("user ending in token", "https://oauth2-token:"+urlTok+"@gitlab.com/org/repo.git", urlTok, marker.Password).keeping("@gitlab.com/org/repo.git"),
		tokRedact("the token alone, later", "retry with "+urlTok+" by hand", urlTok, marker.Password).after(remote).keeping("retry with ", " by hand"),
		tokKeep("the host and path, later", "see github.com/org/repo.git").after(remote),

		// The nearest secrets stay hidden.
		tokRedact("header line", "x-access-token: "+urlTok, urlTok, marker.APIKey),
		tokRedact("header in a curl command", `curl -H "x-access-token: `+urlTok+`" https://api.example.com/user`, urlTok, marker.APIKey).keeping("https://api.example.com/user"),
		tokRedact("no host after the token", "https://x-access-token:"+urlTok, urlTok, ""),
		tokRedact("no host after the token, then a path", "https://x-access-token:"+urlTok+"/org/repo.git", urlTok, ""),
		tokRedact("two at signs", "https://x-access-token:"+urlTok[:20]+"@"+urlTok[20:]+"@github.com/org/repo.git", urlTok[20:], "").keeping("@github.com/org/repo.git"),
		tokRedact("at sign in the path only", "https://x-access-token:"+urlTok+"/users/@alice", urlTok, ""),
	})
}

func TestBehaviorURLHostPart(t *testing.T) {
	pw := urlPw
	u := func(host string) string { return "postgres://app:" + pw + "@" + host + ":5432/app" }
	urlRun(t, []urlCase{
		urlRedact("public host name is kept", u("db.example.com"), pw).keeps("postgres://app:", "@db.example.com:5432/app"),
		urlRedact("localhost is kept", u("localhost"), pw).keeps("@localhost:5432/app"),
		urlRedact("single-label host is kept", u("db"), pw).keeps("@db:5432/app"),
		urlRedact("ipv4 host", u("10.20.30.40"), pw, "10.20.30.40").span(pw, marker.Password).span("10.20.30.40", marker.IP).keeps("postgres://app:", ":5432/app"),
		urlRedact("public ipv4 host", u("52.14.23.77"), pw, "52.14.23.77").span("52.14.23.77", marker.IP),
		urlRedact("ipv6 host", u("[2a01:4f8:85a3::8a2e:370:7334]"), pw, "2a01:4f8:85a3::8a2e:370:7334").span(pw, marker.Password).span("2a01:4f8:85a3::8a2e:370:7334", marker.IP).keeps("@[", "]:5432/app"),
		urlRedact("ipv6 loopback host with empty user", "redis://:"+pw+"@[::1]:6379/0", pw).span(pw, marker.Password).keeps("@[::1]:6379/0"),
		urlRedact("internal host", u("db.internal"), pw, "db.internal").span(pw, marker.Password).span("db.internal", marker.Hostname),
		urlRedact("cluster service host", u("pg.data.svc.cluster.local"), pw, "pg.data.svc.cluster.local").span("pg.data.svc.cluster.local", marker.Hostname),
		urlRedact("corp host", u("pg01.eu.corp"), pw, "pg01.eu.corp").span("pg01.eu.corp", marker.Hostname),
		urlRedact("declared domain host", u("pg.acme-payments.io"), pw, "pg.acme-payments.io").declared("acme-payments.io").span("pg.acme-payments.io", marker.Hostname),
		urlRedact("several hosts, each an address", "mongodb://app:"+pw+"@10.1.1.1:27017,10.1.1.2:27017/db", pw).span("10.1.1.1", marker.IP).span("10.1.1.2", marker.IP),
		urlRedact("go mysql dsn host behind a scheme", "mysql://app:"+pw+"@tcp(10.20.30.40:3306)/app", pw).span("10.20.30.40", marker.IP),
		urlRedact("aws rds host name", u("prod-db.c9akciq32.eu-west-1.rds.amazonaws.com"), pw).keeps("@prod-db.c9akciq32.eu-west-1.rds.amazonaws.com"),
		// A fixed name every Docker setup has, not a private one.
		urlRedact("host.docker.internal is kept", u("host.docker.internal"), pw).keeps("@host.docker.internal:5432").fp(),
		urlKeep("host without credentials, public", "postgres://db.example.com:5432/app"),
		urlRedact("host without credentials, internal", "postgres://db.internal:5432/app", "db.internal").span("db.internal", marker.Hostname).keeps("postgres://", ":5432/app"),
		urlRedact("ado.net server is an address", "Server=10.20.30.40,1433;Database=app;User Id=app;Password="+pw+";", pw, "10.20.30.40").span("10.20.30.40", marker.IP).span(pw, marker.Password),
		urlRedact("libpq host is internal", "host=db.internal port=5432 user=app password="+pw, pw, "db.internal").span("db.internal", marker.Hostname),
	})
}

// Connection strings that are not URLs.
func TestBehaviorURLOtherConnectionStrings(t *testing.T) {
	pw := urlPw
	b64key := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(64, 4120)))
	urlRun(t, []urlCase{
		// ADO.NET and ODBC.
		urlRedact("ado.net", "Server="+urlHost+";Database=app;User Id=app;Password="+pw+";Encrypt=true;", pw).span(pw, marker.Password).keeps("Server="+urlHost+";Database=app;User Id=app;Password=", ";Encrypt=true;"),
		urlRedact("ado.net pwd", "Data Source="+urlHost+";Initial Catalog=app;UID=app;PWD="+pw+";", pw).span(pw, marker.Password),
		urlRedact("ado.net with spaces around equals", "Server = "+urlHost+"; User Id = app; Password = "+pw+";", pw).span(pw, marker.Password),
		urlRedact("ado.net quoted password with a semicolon", "Server="+urlHost+";User Id=app;Password='"+urlPwA+";"+urlPwB+"';", urlPwA, urlPwB).span(urlPwA+";"+urlPwB, marker.Password),
		urlRedact("ado.net in appsettings.json", `{"ConnectionStrings": {"Default": "Server=`+urlHost+`;Database=app;User Id=app;Password=`+pw+`;"}}`, pw).keeps(`"Default": "Server=` + urlHost + `;Database=app;User Id=app;Password=`),
		urlRedact("odbc", "Driver={ODBC Driver 18 for SQL Server};Server=tcp:"+urlHost+",1433;Uid=app;Pwd="+pw+";Encrypt=yes;", pw).span(pw, marker.Password).keeps("Driver={ODBC Driver 18 for SQL Server};Server=tcp:" + urlHost + ",1433;Uid=app;Pwd="),
		urlRedact("odbc password in braces", "Driver={PostgreSQL};Server="+urlHost+";Uid=app;Pwd={"+pw+"};", pw).span(pw, marker.Password).leak(),
		urlRedact("unquoted password with a hash", "Server="+urlHost+";User Id=app;Password="+urlPwA+"#"+urlPwB+";", urlPwA, urlPwB).leak(),
		urlRedact("unquoted password with an ampersand", "Server="+urlHost+";User Id=app;Password="+urlPwA+"&"+urlPwB+";", urlPwA, urlPwB).leak(),
		urlRedact("unquoted password with a comma", "Server="+urlHost+";User Id=app;Password="+urlPwA+","+urlPwB+";", urlPwA, urlPwB).leak(),
		urlRedact("unquoted password with a dollar", "Server="+urlHost+";User Id=app;Password="+urlPwA+"$"+urlPwB+";", urlPwA, urlPwB).leak(),
		urlRedact("unquoted password with a percent", "Server="+urlHost+";User Id=app;Password="+urlPwA+"%"+urlPwB+";", urlPwA, urlPwB).leak(),
		urlRedact("unquoted password with parentheses", "Server="+urlHost+";User Id=app;Password="+urlPwA+"("+urlPwB+");", urlPwA, urlPwB).leak(),
		urlKeep("ado.net without a password", "Server="+urlHost+";Database=app;Integrated Security=true;TrustServerCertificate=true;"),
		urlKeep("ado.net password template", "Server="+urlHost+";Database=app;User Id=app;Password=${DB_PASS};"),

		// JDBC.
		urlRedact("jdbc postgresql query", "jdbc:postgresql://"+urlHost+"/app?user=app&password="+pw+"&ssl=true", pw).span(pw, marker.Password).keeps("jdbc:postgresql://"+urlHost+"/app?user=app&password=", "&ssl=true"),
		urlRedact("jdbc mysql query", "jdbc:mysql://"+urlHost+":3306/app?user=app&password="+pw, pw).span(pw, marker.Password),
		urlRedact("jdbc sqlserver properties", "jdbc:sqlserver://"+urlHost+":1433;databaseName=app;user=app;password="+pw+";encrypt=true;", pw).span(pw, marker.Password).keeps(";encrypt=true;"),
		urlRedact("jdbc oracle thin", "jdbc:oracle:thin:app/"+pw+"@"+urlHost+":1521:ORCL", pw).span(pw, marker.Password).wrong(),
		urlRedact("jdbc oracle thin with service", "jdbc:oracle:thin:app/"+pw+"@//"+urlHost+":1521/ORCLPDB1", pw).leak(),
		urlKeep("jdbc oracle thin without credentials", "jdbc:oracle:thin:@//"+urlHost+":1521/ORCLPDB1"),

		// libpq keyword form.
		urlRedact("libpq keywords", "host="+urlHost+" port=5432 dbname=app user=app password="+pw+" sslmode=require", pw).span(pw, marker.Password).keeps("host="+urlHost+" port=5432 dbname=app user=app password=", " sslmode=require"),
		urlRedact("libpq keywords in a quoted psql argument", `psql "host=`+urlHost+` user=app password=`+pw+`" -c 'select 1'`, pw).span(pw, marker.Password).keeps(`" -c 'select 1'`),
		urlRedact("libpq quoted password with a space", "host="+urlHost+" user=app password='"+urlPwA+" "+urlPwB+"'", urlPwA, urlPwB).span(urlPwA+" "+urlPwB, marker.Password),

		// Command lines.
		urlRedact("sqlplus", "sqlplus app/"+pw+"@"+urlHost+":1521/ORCL", pw).span(pw, marker.Password).wrong(),
		urlRedact("sqlplus with a net service name", "sqlplus -s app/"+pw+"@ORCL @report.sql", pw).leak(),
		urlRedact("go mysql dsn without a scheme", "app:"+pw+"@tcp("+urlHost+":3306)/app?parseTime=true", pw).span(pw, marker.Password).keeps("app:", "@tcp("+urlHost+":3306)/app?parseTime=true"),
		urlRedact("go mysql dsn in sql.Open", `sql.Open("mysql", "app:`+pw+`@tcp(127.0.0.1:3306)/app")`, pw).span(pw, marker.Password),
		urlRedact("curl -u", "curl -u app:"+pw+" https://api.example.com/v1", pw),
		urlRedact("curl --user", "curl --user app:"+pw+" https://api.example.com/v1", pw),
		urlRedact("long option with a space", "mongosh --host "+urlHost+" --username app --password "+pw, pw).leak(),
		urlRedact("long option with equals", "wget --user=app --password="+pw+" https://files.example.com/a.zip", pw).span(pw, marker.Password),
		urlRedact("mongo -p with a space", "mongo -u app -p "+pw+" --authenticationDatabase admin", pw).leak(),
		urlRedact("redis-cli -a", "redis-cli -h cache.example.com -a "+pw+" ping", pw).leak(),
		urlRedact("redis AUTH command", "AUTH "+pw, pw).leak(),
		urlRedact("redis AUTH with a user", "redis-cli> AUTH default "+pw, pw).leak(),
		urlRedact("redis requirepass", "requirepass "+pw, pw).span(pw, marker.Password),
		urlRedact("REDISCLI_AUTH variable", "REDISCLI_AUTH="+pw+" redis-cli ping", pw),
		urlRedact("ldapsearch -w", `ldapsearch -H ldap://ldap.example.com -D "cn=admin,dc=example,dc=com" -w `+pw+` -b dc=example,dc=com`, pw).leak(),
		urlRedact("smbclient user%password", "smbclient //files.example.com/share -U app%"+pw, pw).leak(),
		urlRedact("PGPASSWORD prefix", "PGPASSWORD="+pw+" psql -h "+urlHost+" -U app app", pw).span(pw, marker.Password).keeps(" psql -h " + urlHost + " -U app app"),
		urlRedact("kafka jaas config", `sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required username="app" password="`+pw+`";`, pw).span(pw, marker.Password).keeps(`required username="app" password="`),

		// Azure.
		urlRedact("azure storage AccountKey", "DefaultEndpointsProtocol=https;AccountName=acct1;AccountKey="+b64key+";EndpointSuffix=core.windows.net", b64key).keeps("DefaultEndpointsProtocol=https;AccountName=acct1;AccountKey=", ";EndpointSuffix=core.windows.net").leak(),
		urlRedact("azure service bus SharedAccessKey", "Endpoint=sb://ns1.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey="+b64key, b64key).keeps("Endpoint=sb://ns1.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey="),
		urlRedact("azure SAS signature", "BlobEndpoint=https://acct1.blob.core.windows.net/;SharedAccessSignature=sv=2022-11-02&ss=b&sig="+url.QueryEscape(b64key), b64key[:40]).leak(),

		// .pgpass.
		urlRedact("pgpass line", urlHost+":5432:app:app:"+pw, pw).span(pw, marker.Password).keeps(urlHost + ":5432:app:app:"),
		urlRedact("pgpass line with wildcards", "*:*:*:app:"+pw, pw).span(pw, marker.Password),
		urlRedact("pgpass line inside an echo command", `echo "`+urlHost+`:5432:app:app:`+pw+`" >> ~/.pgpass`, pw).leak(),
		urlRedact("pgpass line with an escaped colon in the password", urlHost+":5432:app:app:"+urlPwA+`\:`+urlPwB, urlPwA, urlPwB).span(urlPwA+`\:`+urlPwB, marker.Password),
		urlKeep("colon-separated text that is no pgpass line", "db.example.com:5432:app:app:*"),
	})
}

// "@" that is neither an email nor a credential: the text must come out
// unchanged.
func TestBehaviorURLAtSignConstants(t *testing.T) {
	urlRun(t, []urlCase{
		urlKeep("java annotation", "@Override\npublic String toString() { return name; }"),
		urlKeep("java annotation with arguments", `@RequestMapping(value = "/users/{id}", method = RequestMethod.GET)`),
		urlKeep("python decorator", "@pytest.fixture(scope=\"session\")\ndef client(): ..."),
		urlKeep("flask route decorator", `@app.route("/users/<int:id>")`),
		urlKeep("typescript decorator", "@Component({ selector: 'app-root' })"),
		urlKeep("npm scope", `import type { Foo } from "@types/node";`),
		urlKeep("npm scope with version", "npm install @babel/core@7.24.0 @types/node@^20"),
		urlKeep("package at version", "npm install react@18.2.0 lodash@^4.17.21"),
		urlKeep("package tarball at version", "wrote react@18.2.0.tgz").fp(),
		urlKeep("go module at version", "go install golang.org/x/tools/gopls@v0.15.3"),
		urlKeep("go module at latest", "go get example.com/mod@latest"),
		urlKeep("go pseudo version", "require github.com/org/repo v0.0.0-20240101120000-abcdef123456 // was repo@v1"),
		urlKeep("pip direct reference", "pip install pkg@git+https://github.com/org/repo.git@main"),
		urlKeep("github action at tag", "uses: actions/checkout@v4"),
		urlKeep("github action at commit", "uses: docker/login-action@"+urlHexDigest()[:40]),
		urlKeep("git ref at version", "git checkout git@v2 && git log main@{1}"),
		urlKeep("git upstream shorthand", "git rev-parse @{u} HEAD@{2.days.ago}"),
		urlKeep("retina image", "background: url(img/user@2x.png);"),
		urlKeep("retina image, other formats", "icon@3x.webp sprite@2x.avif logo@2x.jpeg").fp(),
		urlKeep("python matrix operator", "C = A @ B\nD = A@B\nx @= y"),
		urlKeep("python matrix operator with a method", "y = W@x.flatten() + b").fp(),
		urlKeep("mention", "cc @alice and @bob-dev, thanks @org/platform-team"),
		urlKeep("css at rules", "@media (max-width: 600px) { a { color: red } }\n@import url(\"base.css\");\n@font-face { font-family: X }"),
		urlKeep("sass at rules", "@use \"sass:math\";\n@include mq($from: mobile) { @extend %btn; }"),
		urlKeep("shell variables around at", "ssh ${DEPLOY_USER}@${DEPLOY_HOST} uptime; scp f $USER@$HOST:/tmp/"),
		urlKeep("placeholders around at", "ssh <user>@<host> or {{ user }}@{{ host }} or user@host"),
		urlKeep("shell all arguments", `exec "$@"; for a in "${arr[@]}"; do echo $a; done`),
		urlKeep("shell prompt", "alice@laptop:~/src/app$ make test"),
		urlKeep("shell prompt with a numbered host", "alice@web-03:~$ sudo systemctl status nginx"),
		urlKeep("root shell prompt", "root@web-03:/var/log# tail -n 5 syslog"),
		// Debatable, like the ssh targets below: user@full.host.name in a
		// prompt is a login, not a mailbox.
		urlKeep("shell prompt with a full host name", "[alice@web-03.acme-tools.io ~]$ ls -la").fp(),
		urlKeep("kubectl context", "kubectl config use-context admin@prod-cluster"),
		urlKeep("kotlin label", "items.forEach lit@{ if (it == 0) return@lit }"),
		urlKeep("kotlin qualified this", "val a = this@MainActivity.applicationContext").fp(),
		urlKeep("ruby instance variables", "@name = name; @@count += 1"),
		urlKeep("objective-c literals", `@interface Foo : NSObject @end NSString *s = @"hi"; NSNumber *n = @42;`),
		urlKeep("sql parameters", "SELECT * FROM users WHERE id = @id AND tenant = @tenant; SELECT @@VERSION;"),
		urlKeep("powershell", "$h = @{ Name = 'x' }; & cmd @args; $a = @(1,2)"),
		urlKeep("jsdoc tags", "/**\n * @param {string} name\n * @returns {Promise<void>}\n */"),
		urlKeep("xpath attribute", `//a[@href="/login"]/@title`),
		urlKeep("diff hunk header", "@@ -1,5 +1,7 @@ func main() {"),
		urlKeep("docker image digest", "FROM nginx@sha256:"+urlHexDigest()),
		urlKeep("price and time", "3 widgets @ $4.50 each, standup @ 10:30, 50%@max"),
		urlKeep("systemd template unit", "systemctl restart getty@tty1.service postgresql@14-main.service wg-quick@wg0.service").fp(),
		urlKeep("systemd timer unit", "systemctl enable backup@daily.timer").fp(),
		urlKeep("ssh algorithm names", "KexAlgorithms curve25519-sha256@libssh.org\nCiphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nMACs hmac-sha2-256-etm@openssh.com").fp(),
		urlKeep("ssh key type name", "debug1: Offering public key: sk-ssh-ed25519@openssh.com").fp(),
		urlKeep("already masked address", "sent to a***@e******.com and ****@****"),
		urlKeep("matrix room and user", "join #dev:matrix.org, ask @alice:matrix.org"),
		urlKeep("email-like java package annotation", "@javax.annotation.Nullable String s;"),
	})
}

// "@" as an ssh, scp, rsync or git target: not an email. The host is
// redacted only when it is an address or an internal or declared name.
func TestBehaviorURLAtSignRemoteTargets(t *testing.T) {
	urlRun(t, []urlCase{
		urlKeep("git ssh remote", "git clone git@github.com:owner/repo.git"),
		urlKeep("git ssh remote, other host", "git remote add up git@gitlab.example.org:team/repo.git"),
		urlKeep("git ssh URL", "git clone ssh://git@github.com/owner/repo.git"),
		urlKeep("git over https with a user", "git clone https://alice@bitbucket.org/team/repo.git"),
		urlKeep("ssh to a host without dots", "ssh deploy@buildbox uptime"),
		urlKeep("scp to a host without dots", "scp out.tar alice@laptop:~/Downloads/"),
		// Debatable: user@public.host reads exactly like an email. In an
		// ssh, scp or rsync command it is a login, and the wanted behaviour
		// here is to leave it; redacting it as an email is the safer mistake.
		urlKeep("ssh to a public host", "ssh deploy@build.acme-tools.io uptime").fp(),
		urlKeep("scp to a public host with a path", "scp out.tar deploy@build.acme-tools.io:/srv/app/").fp(),
		urlKeep("rsync to a public host", "rsync -avz ./dist/ deploy@build.acme-tools.io:/var/www/").fp(),
		urlKeep("ssh config user and host", "ssh -o User=deploy -p 2222 -J jump@bastion.acme-tools.io app01").fp(),
		urlRedact("ssh to an address", "ssh root@10.20.30.40 -p 2222", "10.20.30.40").span("10.20.30.40", marker.IP).keeps("ssh root@", " -p 2222"),
		urlRedact("rsync to an address", "rsync -av ./dist/ deploy@10.0.0.5:/var/www/", "10.0.0.5").span("10.0.0.5", marker.IP).keeps("deploy@", ":/var/www/"),
		urlRedact("scp to an ipv6 address", "scp f.txt root@[2a01:4f8::17]:/tmp/", "2a01:4f8::17").span("2a01:4f8::17", marker.IP).keeps("root@[", "]:/tmp/"),
		urlRedact("ssh to an internal host", "ssh root@db01.internal", "db01.internal").span("db01.internal", marker.Hostname).keeps("ssh root@"),
		urlRedact("git remote on an internal host", "git clone git@git.corp:team/repo.git", "git.corp").span("git.corp", marker.Hostname).keeps("git@", ":team/repo.git"),
		urlRedact("git remote on a declared domain", "git clone git@git.acme-payments.io:team/repo.git", "git.acme-payments.io").declared("acme-payments.io").span("git.acme-payments.io", marker.Hostname).keeps("git clone git@", ":team/repo.git"),
		// The address is part of the name: it must not survive.
		urlRedact("ssh to an ec2 name holding an address", "ssh -i k.pem ec2-user@ec2-203-0-113-25.compute-1.amazonaws.com", "203-0-113-25"),
		urlRedact("sshpass before an ssh target", "sshpass -p "+urlPw+" ssh deploy@buildbox", urlPw).span(urlPw, marker.Password).keeps("ssh deploy@buildbox"),
	})
}
