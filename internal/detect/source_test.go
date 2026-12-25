package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// contents returns what the literals of the file hold, "|" between them, or
// "?" for a file that isn't read.
func contents(name, text string) string {
	src := readSource(name, text)
	if src == nil {
		return "?"
	}
	var in []string
	for _, l := range src.lits {
		in = append(in, text[l.in.s:l.in.e])
	}
	return strings.Join(in, "|")
}

func TestReadSource(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"a.go", "x := \"a\\\"b\" + `c\\` + string('\"') // d\n/* e */ y := 1", "a\\\"b|c\\|\"|// d| e "},
		{"A.java", "char q = '\"'; String s = \"\"\"\n  a \"b\" c\"\"\"; // d", "\"|\n  a \"b\" c|// d"},
		{"a.c", "#error don't\n#ifdef A\nif (x) {\n#else\nif (y) {\n#endif\nputs(\"a\"); }", "#error don't|a"},
		{"a.cs", `var a = @"c:\" + $"b{x:N2}c" + $@"d{{e}}" + """f"g""";`, `c:\|b|:N2}c|d{{e}}|f"g`},
		{"a.kt", "/* a /* b */ c */ val s = \"d${e[\"f\"]}g$h\" + \"\"\"i\\\"\"\"", " a /* b */ c |d|f|g$h|i\\"},
		{"a.rs", `fn f<'a>(x: &'a str) { g('"', r#"b"c"#, "d\"e") } // f`, `"|b"c|d\"e|// f`},
		{"a.swift", `let s = "a\(b("c"))d" + #"e\(f)"g"#`, `a|c|d|e\(f)"g`},
		{"a.scala", "val c = 'a'; val s = 'sym; val t = s\"b${c}d\"", "a|b|d"},
		{"a.dart", `var s = r'a\' + 'b${c}d';`, `a\|b|d`},
		{"a.groovy", `def s = "a${b}c" + 'd${e}' + (f =~ /g"h/)`, `a|c|d${e}|g"h`},
		{"a.graphql", "\"\"\"a \"b\" c\"\"\"\ntype T { x(y: String = \"d\"): String! } # e", "a \"b\" c|d|# e"},
		// Python: long strings, formats (which are text), prefixes.
		{"a.py", "\"\"\"a\n\"b\" c\"\"\"\nx = f\"a{b['c']!r:>{w}}d{{e}}\" # f\n", "a\n\"b\" c|a|c|:>|}d{{e}}|# f"},
		{"a.py", `x = r'a\'b' + b"c"`, `a\'b|c`},
		// Ruby: heredocs (all of one is text), percent literals, a regular
		// expression, a character.
		{"a.rb", "x = f(<<~A, 'b') # c\n  d #{e} \"f\n  A\ny = %w[g h] + [?\"] + s.split(/i'/)\n", "<<~A|b|# c|  d #{e} \"f\n  |g h|\"|i'"},
		{"a.rb", "=begin\ndon't\n=end\nx = a / b / c\n__END__\ndon't", "=begin\ndon't\n=end|__END__\ndon't"},
		{"a.ex", "x = ~s(a \"b) <> \"c#{d}e\" <> <<?\">>\n@doc \"\"\"\nf\n\"\"\"", "a \"b|c|e|\"|\nf\n"},
		// PHP: what stands outside of its tags is text.
		{"a.php", "don't <?php $a = \"b{$c['d']}e\"; # f\n$g = <<<'H'\ni\nH;\n?> j", "don't <?|b|d|e|# f|i\n|?> j"},
		// JavaScript: "/" divides or opens a regular expression, "<" compares
		// or opens a tag.
		{"a.js", "x = a / b / c; y = /[\"'/]/g; z = `a${b + `c${d}`}e` // f", "[\"'/]|a|c||e|// f"},
		{"a.js", "if (a < b) return /\"/; x = {a: '}'}", "\"|}"},
		{"a.jsx", "f(<p title=\"a\">don't {b ? 'c' : <br/>} d</p>)", "a|don't |c| d"},
		{"a.ts", "const f = <T,>(x: Map<string, T>): T => g<T>(x, 'a')", "a"},
		{"a.tsx", "const f = <T,>(x: T) => <b>don't</b>", "don't"},
		{"a.tsx", "type A = { f: <T>(x: T, y: Array<T>) => 'a'; <T>(x: T): 'b' }; const c = <b>(don't)</b>", "a|b|(don't)"},
		{"a.vue", "<template><p>don't</p></template>\n<script>\nx = 'a'\n</script>\n", "<template><p>don't</p></template>\n<script>|a|</script>\n"},
		// In doubt nothing is read: what doesn't end, or doesn't pair.
		{"a.go", "x := \"a\ny := \"b\"", "?"},
		{"a.go", "x := `a", "?"},
		{"a.go", "f(\"a\"", "?"},
		{"a.go", "f(\"a\"]", "?"},
		{"a.py", "x = '''a", "?"},
		{"a.js", "x = `a${b`", "?"},
		{"a.js", "/* a", "?"},
		{"a.rb", "x = <<~A\n  b\n", "?"},
		// Nor is a language in which a bare word can be a string.
		{"a.sh", "x='a'", "?"},
		{"a.yml", "x: 'a'", "?"},
		{"a.toml", "x = 'a'", "?"},
		{"a.sql", "select 'a'", "?"},
		{"a.properties", "x='a'", "?"},
		{".env", "X='a'", "?"},
		{"Dockerfile", "ENV X 'a'", "?"},
		{"Makefile", "X='a'", "?"},
		{"a.blade.php", "<?php $a = 'b';", "<?php $a = 'b';"},
		{"a.txt", "'a'", "?"},
		{"go", "'a'", "?"},
		{"database.yml.ex", "x: 'a'", "?"},
		{"query.sql.go", "x := \"a\"", "a"},
		{"phx.gen.auth.ex", "x = \"a\"", "a"},
	} {
		if got := contents(c.name, c.text); got != c.want {
			t.Errorf("%s: %q\n got %q\nwant %q", c.name, c.text, got, c.want)
		}
	}
}

var fromFile = store.Origin{Source: store.SourceFile}

// Code that was taken for a secret or for a host's name, and stopped real
// projects by it (docs/live-projects.md). The lines are theirs, closed where
// one opens a block. In a text that is no source file they are findings:
// there password: String? can be a password.
func TestCodeIsNoSecret(t *testing.T) {
	for _, c := range []struct{ repo, name, text string }{
		// By the name before it. Where the project gives the value its key's own name,
		// there is another one here: a value like its name is no finding in any text.
		{"gothinkster/spring-boot-realworld-example-app", "schema.graphqls", "type Mutation { login(password: String!, email: String!): UserPayload }"},
		{"nomisRev/ktor-arrow-example", "UserPersistence.kt", "fun verify(email: String?, password: String?, id: Long?) = 1"},
		{"lavalink-devs/Lavalink", "build.gradle.kts", "val mavenPassword: String? = findProperty(\"MAVEN_PASSWORD\") as String?"},
		{"LukeMathWalker/zero-to-production", "password.rs", "pub fn validate(credentials: LoginRequest, pool: &PgPool) {}"},
		{"LukeMathWalker/zero-to-production", "subscriptions_confirm.rs", "match self { Self::UnknownToken => StatusCode::UNAUTHORIZED, }"},
		{"atuinsh/atuin", "store.rs", "pub struct S { pub encryption_key: paseto_v4::Key, }"},
		{"Kareadita/Kavita", "TokenService.cs", "var d = new SecurityTokenDescriptor { SigningCredentials = credentials };"},
		{"fullstackhero/dotnet-starter-kit", "Handler.cs", "var cancellationToken = httpContext?.RequestAborted ?? CancellationToken.None;"},
		{"jellyfin/jellyfin", "20230526173516_RemoveEasyPassword.cs", "public partial class RemoveEasyPassword : Migration { }"},
		{"authelia/authelia", "util.go", "for _, password := range passwords {\n}"},
		{"fastify/demo", "auth.ts", "const s = { password: StringSchema }"},
		{"mikro-orm/nestjs-realworld-example-app", "user.decorator.ts", "const token = req.headers?.authorization ? 1 : 2"},
		{"brocoders/nestjs-boilerplate", "config.type.ts", "type T = { auth: AuthConfig; }"},
		{"mariadb-corporation/mariadb-connector-nodejs", "errors.js", "module.exports = { ER_SELF_SIGNED_NO_PWD: 45057, }"},
		{"AutomationPanda/bulldoggy-reminders-app", "htmx.min.js", "f({verb:e,withCredentials:i.credentials||P.credentials||z.config.withCredentials,timeout:i.timeout||P.timeout})"},
		{"TheOdinProject/theodinproject", "yarn-4.4.0.cjs", "t==null&&(t=\"Input new password: \"),E=n.limitMessage;f({x:\"\"})"},
		{"toss/es-toolkit", "yarn-4.12.0.cjs", "var zBe=(a=>(a[a.CONFIGURATION=2]=\"CONFIGURATION\",a[a.ALWAYS_AUTH=3]=\"ALWAYS_AUTH\",a))(zBe||{});"},
		{"WiseLibs/better-sqlite3", "sqlite3.c", "if( eOnePass!=ONEPASS_OFF ){\n  if( auth==SQLITE_DENY ){ }\n}"},
		{"pgbouncer/pgbouncer", "client.c", "auth = cf_auth_type;"},
		{"n8n-io/n8n", "CredentialConfig.test.ts", "const dropboxApiType: ICredentialType = {}"},
		{"elunez/eladmin", "AuthorizationServiceImpl.java", "class A { void f() { target.setCanDelete(!isSelf); password = encoder; } }"},
		{"firefly-iii/firefly-iii", "app.php", "<?php return ['Auth' => Auth::class, 'Password' => Password::class];"},
		{"hexpm/hexpm", "key_grantor.ex", "%{credential: user_or_organization, key: 1}"},
		{"rubygems/gemstash", "authorization.rb", "record = self[auth_key: normalized_name]"},
		{"netbox-community/netbox", "filters.py", "secret: StrFilterLookup | None = f()"},
		{"duo-labs/py_webauthn", "generate_registration_options.py", "f(exclude_credentials=existing_registrations, public_key=PublicKeyTypes)"},
		{"Stirling-Tools/Stirling-PDF", "ToolWorkflowContext.tsx", "interface A { set: <T>(id: string, data: T) => void; auth: AuthConfig; }"},
		{"sadmann7/tablecn", "data-table-columns.tsx", "type A = { header: <TValue>(\n  column: Column<TData, TValue>,\n) => string; auth: AuthConfig }"},
		// By the name of a header.
		{"charmbracelet/crush", "http_test.go", "h := http.Header{\"X-Api-Key\": []string{\"a\"}}"},
		{"Stirling-Tools/Stirling-PDF", "cookieconsent.umd.js", "function f(a){let {cookie:i}=a,l=m.ce,d=e.cookie,g=e.categories,_=S(g)||[],u}"},
		// By the shape of a host's name.
		{"miniflux/v2", "timezone.go", "loc = time.Local"},
		{"mikefarah/yq", "decoder_xml.go", "var label = se.Name.Local"},
		{"techschool/simplebank", "rpc_create_user.go", "return nil, status.Errorf(codes.Internal, \"failed to hash password: %s\", err)"},
		{"lobsters/lobsters", "build.rake", "return unless Rails.env.local?"},
		{"mastodon/mastodon", "application.rb", "x = 1 if Rails.env.local? || ENV['RAILS_SERVE_STATIC_FILES'] == 'true'"},
		{"Kareadita/Kavita", "TaskScheduler.cs", "class A { TimeZoneInfo z = TimeZoneInfo.Local; }"},
		{"neozhu/CleanArchitectureWithBlazorServer", "IValidationService.cs", "using FluentValidation.Internal;"},
		{"Stirling-Tools/Stirling-PDF", "FailureKind.java", "class A { FailureStage a = FailureStage.INTERNAL; }"},
		{"igorbenav/FastAPI-boilerplate", "base.py", "X = (EnvironmentOption.LOCAL, EnvironmentOption.DEVELOPMENT)"},
		{"paperless-ngx/paperless-ngx", "views.py", "from allauth.mfa.totp.internal import auth as totp_auth"},
		{"atuinsh/atuin", "mod.rs", "match (diff.local, diff.remote) { _ => {} }"},
		{"thechangelog/changelog.com", "config.exs", "config :changelog, Changelog.Mailer, adapter: Swoosh.Adapters.Local"},
		{"socketio/socket.io-redis-adapter", "index.ts", "const onlyLocal = opts && opts.flags && opts.flags.local;"},
		// By the digits of a card.
		{"valkey-io/valkey", "ffc.h", "uint64_t FFC_MIN_SAFE_OF_BASE_U64[] = {\n      7450580596923828125,     4738381338321616896,     3909821048582988049,\n      255};"},
	} {
		e, _ := newEngine(t, Config{})
		if res, err := e.Redact(c.text, ProfileDefault, fromFile); err != nil || res.Text == c.text {
			t.Errorf("%s, %s: is no finding in any text, so it shows nothing: %q %v", c.repo, c.name, c.text, err)
		}
		for _, cfg := range []Config{{}, paranoid} {
			e, _ := newEngine(t, cfg)
			res, err := e.RedactFile(c.name, c.text, ProfileDefault, fromFile)
			// A number is no name of the code's, and in paranoid mode it is hidden
			// (the user's decision of 2026-12-25).
			if n := numbersInCode[c.name]; n != "" && cfg.Paranoid && !strings.Contains(res.Text, n) {
				continue
			}
			if err != nil || res.Text != c.text {
				t.Errorf("%s, %s (%+v): %q %v\nwant %q", c.repo, c.name, cfg, res.Text, err, c.text)
			}
		}
	}
	// This was a finding too, by the name of a header, before a value ended at
	// the bracket behind it (bareValue). It is none in any text now.
	const header = `headers={"x-api-key": self.api_key}` // alltheplaces/alltheplaces, century_21_us.py
	for _, name := range []string{"century_21_us.py", "notes.txt"} {
		e, _ := newEngine(t, Config{})
		if res, err := e.RedactFile(name, header, ProfileDefault, fromFile); err != nil || res.Text != header {
			t.Errorf("%s: %q %v\nwant %q", name, res.Text, err, header)
		}
	}
}

// numbersInCode are the numbers in the lines of TestCodeIsNoSecret that a rule finds.
var numbersInCode = map[string]string{"errors.js": "45057", "ffc.h": "3909821048582988049"}

// inSource puts the secrets into a case's text.
var inSource = strings.NewReplacer("VALUE", "hunter2"+"xyz", "SESSION", testkit.Entropy(16, 9331), "NUMBER", "4815"+"1623",
	"TOKEN", testkit.GitHub(9332)).Replace

// A number in the code is what a word near it says. In a string, a comment or a text
// it is a card's by its digits.
func TestNumberInSource(t *testing.T) {
	visa, master, account := card("411111111111112"), card("552879000000000"), iban("GB", "WEST12345698765432")
	r := strings.NewReplacer("VISA", visa, "MASTER", master, "IBAN", account, "SSN", "536-22-"+"8145")
	for _, c := range []struct{ name, text, hidden string }{
		{"a.js", "const cardNumber = VISA;", visa},
		{"a.js", "f({\n  number: VISA,\n  cvc: 123,\n})", visa},
		{"a.rb", "f(:card => VISA)", visa},
		{"a.php", "<?php $a = ['cc_number' => VISA];", visa},
		{"a.go", "ok := validCard(VISA)", visa},
		{"a.py", "TEST_CARDS = [\n    VISA,\n    MASTER,\n]", visa},
		{"a.py", "TEST_CARDS = [\n    VISA,\n    MASTER,\n]", master},
		{"a.c", "long pan = VISA;", visa},
		{"a.js", "f('VISA')", visa},
		{"a.js", "f(x) // VISA", visa},
		{"a.jsx", "f(<p>VISA</p>)", visa},
		{"a.js", "f('IBAN')", account},
		{"a.go", "f(\"SSN\")", "536-22-" + "8145"},
		{"a.js", "const IBAN = 1 // an iban", account},
		{"a.txt", "VISA", visa},

		// In paranoid mode these are hidden as well (the user's decision of 2026-12-25).
		{"a.js", "const discarded = VISA;", ""},
		{"a.js", "const wildcard = VISA, cardinality = MASTER;", ""},
		{"a.py", "x = f(VISA)", ""},
		{"a.go", "x := 536-22-8145", ""},
	} {
		for _, cfg := range []Config{{}, paranoid} {
			e, _ := newEngine(t, cfg)
			text := r.Replace(c.text)
			res, err := e.RedactFile(c.name, text, ProfileDefault, fromFile)
			if c.hidden == "" && cfg.Paranoid {
				if err != nil || strings.Contains(res.Text, visa) || strings.Contains(res.Text, master) || strings.Contains(res.Text, "536-22-") {
					t.Errorf("%s (%+v): %q became %q %v", c.name, cfg, text, res.Text, err)
				}
				continue
			}
			if err != nil || c.hidden == "" && res.Text != text || c.hidden != "" && strings.Contains(res.Text, c.hidden) {
				t.Errorf("%s (%+v): %q became %q %v", c.name, cfg, text, res.Text, err)
			}
		}
	}
}

// A secret in a source file is hidden wherever one can stand: in a string,
// a comment, the text between tags; and in the code as well where its own
// form says what it is.
func TestSecretInSourceIsHidden(t *testing.T) {
	for _, c := range []struct{ name, text, secret string }{
		{"a.go", "password := \"VALUE\"", "VALUE"},
		{"a.go", "password := `VALUE`", "VALUE"},
		{"a.ts", "f({password: `VALUE`})", "VALUE"},
		{"a.go", "x := 1 // password: VALUE", "VALUE"},
		{"a.go", "/*\n password = VALUE\n*/", "VALUE"},
		{"a.go", "h := map[string]string{\"X-Api-Key\": \"VALUE\"}", "VALUE"},
		{"a.go", "url := \"https://db.corp.internal/x\" // or db2.corp.internal", "db.corp.internal"},
		{"a.go", "url := \"https://db.corp.internal/x\" // or db2.corp.internal", "db2.corp.internal"},
		{"a.go", "dsn := \"postgres://app:VALUE@h/d\"", "VALUE"},
		{"a.go", "db, err := sql.Open(\"mysql\", \"app:VALUE@tcp(db:3306)/shop\")", "VALUE"},
		{"a.ts", "const dsn = `app:VALUE@tcp(${host})/shop`", "VALUE"},
		{"a.kt", "val password = \"VALUE\"", "VALUE"},
		{"a.kt", "f(\"\"\"\npassword: VALUE\n\"\"\")", "VALUE"},
		{"a.rs", "f(r#\"\npassword = VALUE\n\"#);", "VALUE"},
		{"a.cs", "var dsn = @\"Server=h;Password=VALUE;\"; // db.corp.internal", "VALUE"},
		{"a.cs", "var dsn = @\"Server=h;Password=VALUE;\"; // db.corp.internal", "db.corp.internal"},
		{"a.swift", "let password = \"VALUE\"", "VALUE"},
		{"a.scala", "val password = \"VALUE\"", "VALUE"},
		{"a.ex", "config :app, password: \"VALUE\"", "VALUE"},
		{"a.php", "<?php return ['password' => 'VALUE'];", "VALUE"},
		{"a.php", "<p>\npassword: VALUE\n</p><?php f();", "VALUE"},
		{"a.php", "<?php $a = <<<A\npassword: VALUE\nA;\n", "VALUE"},
		{"a.rb", "x = <<~A\n  password: VALUE\nA\n", "VALUE"},
		{"a.rb", "x = %q(\npassword: VALUE\n)", "VALUE"},
		{"a.py", "\"\"\"\npassword: VALUE\n\"\"\"", "VALUE"},
		{"a.py", "db = dict(user='app', password='VALUE')", "VALUE"},
		{"a.py", "x = f'password: VALUE {n}'", "VALUE"},
		{"a.js", "f({password: 'VALUE'})", "VALUE"},
		{"a.js", "f(`password: VALUE\nport: ${port}`)", "VALUE"},
		{"a.jsx", "f(<p>\npassword: VALUE\n</p>)", "VALUE"},
		{"a.vue", "<template><p>\npassword: VALUE\n</p></template>", "VALUE"},
		{"a.vue", "<script>\nf({password: 'VALUE'})\n</script>", "VALUE"},
		// The quote after the key ends a string here, and what stands
		// between it and the next one is code with a password in it.
		{"a.js", "a=\"Enter password: \",f({password:'VALUE',b:\"x\"})", "VALUE"},
		{"a.js", "a=\"New password: \",b=\"Old password: \",f({password:'VALUE',b:\"x\"})", "VALUE"},
		// What starts in a string ends with it, and what follows an
		// expression in it is still its.
		{"a.js", "h = `Authorization: Bearer VALUE`; g()", "VALUE"},
		{"a.js", "f({Cookie: `theme=${t}; session=SESSION`})", "SESSION"},
		{"a.js", "f({Cookie: `session=SESSION; theme=${t}`})", "SESSION"},
		{"a.go", "f(\"Cookie: session=SESSION; theme=\" + t)", "SESSION"},
		// So is what stands before one.
		{"a.ex", "[credential: \"SESSION#{id}\"]", "SESSION"},
		{"a.ex", "[credential: \"SESSION:#{id}\"]", "SESSION"},
		{"a.rb", "f(password: \"VALUE#{n}\")", "VALUE"},
		{"a.rb", "f(password: \"VALUE#{n}!\")", "VALUE"},
		{"a.rb", "f(password: \"a#{n}VALUE#{m}\")", "VALUE"},
		{"a.js", "f({'x-api-key': `SESSION${x}`})", "SESSION"},
		{"a.js", "h = `Authorization: Bearer SESSION${x}`", "SESSION"},
		// So is a string behind the start of an expression, up to where that ends.
		{"a.js", "f({password:x+\"SESSION\",b:\"x\"})", "SESSION"},
		{"a.js", "password = String.raw`SESSION`", "SESSION"},
		{"a.jsx", "f(<password>{\"VALUE\"}</password>)", "VALUE"},
		{"a.c", "char *password = u8\"SESSION\";", "SESSION"},
		{"a.js", "e[e.PASSWORD=\"SESSION\"]=\"x\"", "SESSION"},
		// A number needs no quotes.
		{"a.py", "password = NUMBER", "NUMBER"},
		{"a.js", "f({password:NUMBER,b:\"x\"})", "NUMBER"},
		{"a.java", "class A { int password = NUMBER; }", "NUMBER"},
		// These say what they are, in the code too.
		{"a.go", "f(TOKEN)", "TOKEN"},
		{"a.js", "f(postgres://app:VALUE@db/x)", "VALUE"},
		// What isn't understood is no source file.
		{"a.go", "password := VALUE\nx := \"a", "VALUE"},
		{"a.go", "f(password = VALUE", "VALUE"},
		{"a.sh", "PASSWORD=VALUE", "VALUE"},
		{"go", "PASSWORD=VALUE", "VALUE"},
		{"a.sql", "sqlcmd -U sa -P x; SET PASSWORD = VALUE", "VALUE"},
		{"Dockerfile", "ENV PASSWORD VALUE\nENV PASSWORD=VALUE", "PASSWORD=VALUE"},
		{"a.yml", "password: VALUE", "VALUE"},
		{"a.toml", "password = VALUE", "VALUE"},
		{"database.yml.ex", "password: VALUE", "VALUE"},
	} {
		for _, cfg := range []Config{{}, paranoid} {
			e, _ := newEngine(t, cfg)
			if res, err := e.RedactFile(c.name, inSource(c.text), ProfileDefault, fromFile); err != nil || strings.Contains(res.Text, inSource(c.secret)) {
				t.Errorf("%s (%+v): %q %v\nshows %s", c.name, cfg, res.Text, err, c.secret)
			}
		}
	}
	// One kind of quotes is as good as another.
	for _, text := range []string{"f({password: 'VALUE'})", "f({password: `VALUE`})", "const password = `VALUE`;"} {
		e, _ := newEngine(t, Config{})
		if _, err := e.RedactFile("a.ts", inSource(text), ProfileDefault, fromFile); err != nil {
			t.Fatal(err)
		}
		if !everyPath(t, e, inSource("log in as app with VALUE")) {
			t.Errorf("%q: no known value", text)
		}
	}
	// In a secret file nothing is code.
	e, _ := newEngine(t, Config{})
	if res, err := e.RedactFile("a.py", inSource("password = VALUE"), ProfileSecretHeavy, fromFile); err != nil || strings.Contains(res.Text, inSource("VALUE")) {
		t.Errorf("secret file: %q %v", res.Text, err)
	}
}

// What a string says right before an expression is the name of what that
// gives. Taken for a value, it was a marker wherever the code has it.
func TestNameBeforeAnExpression(t *testing.T) {
	for _, c := range []struct{ repo, name, text, elsewhere string }{
		{"hexpm/hexpm", "request_log.ex", "[credential: \"key:#{id}\"]", "%{key: key}"},
		{"hexpm/hexpm", "request_log.ex", "[credential: \"session:#{id}\"]", "assign(conn, session: nil)"},
		{"outline/outline", "gitea.test.ts", "f({ headers: { Cookie: `giteaOAuthNonce=${nonce}` } })", "f({ headers: { Cookie: \"giteaOAuthNonce=nonce\" } })"},
		{"outline/outline", "oidc.test.ts", "f({ headers: { Cookie: `oidcSession=${sessionId}` } })", "\"oidcSession=; path=/auth/oidc.logout;\""},
		{"outline/outline", "index.test.ts", "f({ headers: { Cookie: `accessToken=${user.getSessionToken()}` } })", "cookie!.match(/accessToken=([^;]+)/)"},
		{"danny-avila/LibreChat", "OpenIDSessionRefresh.spec.js", "f({ cookie: `refreshToken=${refreshToken}; openid_user_id=${marker}` })", "'refreshToken=; openid_user_id='"},
		{"danny-avila/LibreChat", "fake-model.js", "f({ custom_fields: `{\"secret\":\"value-${label}\"}` })", "x = `value-${n}`"},
		{"n8n-io/n8n", "agent.ts", "f({ headers: { Cookie: `${cookie.name}=${cookie.value}` } })", "a=b"},
		{"n8n-io/n8n", "endpoint.test.ts", "f({ 'x-api-key': `${SECRET}\\n` })", "'a\\n'"},
		{"miniflux/v2", "auth_test.go", "t.Errorf(`Unexpected cookie: %s=%s`, cookie.Name, cookie.Value)", "fmt.Sprintf(\"%s=%s\", k, v)"},
		{"made up", "a.go", "f(\"Cookie: my_session=\" + token)", "strings.HasPrefix(c, \"my_session=\")"},
	} {
		e, st := newEngine(t, Config{})
		if res, err := e.RedactFile(c.name, c.text, ProfileDefault, fromFile); err != nil || res.Text != c.text {
			t.Errorf("%s, %s: %q %v\nwant %q", c.repo, c.name, res.Text, err, c.text)
		}
		if everyPath(t, e, c.elsewhere) {
			t.Errorf("%s: %q\nmakes known: %v\nin %q", c.repo, c.text, st.Entries(), c.elsewhere)
		}
	}
	// Words before or after one can be a part of a password. They are hidden,
	// and matched nowhere else.
	for _, c := range []struct{ text, elsewhere string }{
		{"validates(password: \"must be at least #{min}\")", "must be at least 3"},
		{"validates(password: \"a #{first} instead of #{second}\")", "one instead of two"},
		{"build(:user, password: \"abc-#{n}\")", "abc-def"},
	} {
		e, st := newEngine(t, Config{})
		if res, err := e.RedactFile("a.rb", c.text, ProfileDefault, fromFile); err != nil || testkit.Markers(res.Text) != 1 {
			t.Errorf("%q: %q %v", c.text, res.Text, err)
		}
		if everyPath(t, e, c.elsewhere) {
			t.Errorf("%q\nmakes known: %v\nin %q", c.text, st.Entries(), c.elsewhere)
		}
	}
}

// gitleaks knows the token of many a service by the name before it and by its
// length. What is a type in the code (TestCodeIsNoSecret) is the token in a
// string, and a number in both.
func TestTokenByTheServiceInSource(t *testing.T) {
	token, id := strings.ToLower(testkit.Entropy(15, 9335)), strings.Repeat("482"+"135", 3)
	for _, c := range []struct{ text, secret string }{
		{"const dropboxToken = 'VALUE'", token},
		{"const c: Config = { dropboxKey: \"VALUE\" }", token},
		{"f() // dropbox: VALUE\n", token},
		{"const discordClientId = VALUE;", id},
	} {
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile("a.ts", strings.ReplaceAll(c.text, "VALUE", c.secret), ProfileDefault, fromFile)
		if err != nil || strings.Contains(res.Text, c.secret) || !everyPath(t, e, "x = '"+c.secret+"'") {
			t.Errorf("%q: %q %v", c.text, res.Text, err)
		}
	}
}

// The first "password:" runs over the second one, which is searched again.
// A character of its value takes up to four bytes.
func TestLongSecretAfterAPrompt(t *testing.T) {
	end := testkit.Entropy(32, 9337)
	e, _ := newEngine(t, Config{})
	res, err := e.RedactFile("a.js", "a=\"Enter password: \",password=\""+strings.Repeat("密", 400)+end+"\";", ProfileDefault, fromFile)
	if err != nil || strings.Contains(res.Text, end) || testkit.Markers(res.Text) != 1 {
		t.Errorf("%q %v", res.Text, err)
	}
}

// A secret of any length is one in a source file too: as a marker, or cut when
// it is too large for the store. Code of that length behind a prompt, up to
// the next quote, is none.
func TestLongSecretInSource(t *testing.T) {
	for _, n := range []int{700, 9000, 70000} {
		v := testkit.Entropy(n, uint64(9400+n))
		code := strings.Repeat("a.token||b.credentials,{withCredentials:!0,auth:n(7)},", n/50)
		for _, c := range []struct{ name, text string }{
			{"a.go", "var apiToken = \"VALUE\"\nvar x = 1\n"},
			{"a.go", "// token: VALUE\nvar x = 1\n"},
			{"a.py", "API_TOKEN = 'VALUE'\nx = 1\n"},
			{"a.ts", "const apiToken = `VALUE`;\n"},
			{"a.js", "f(\"Enter password: \",{password:\"VALUE\"})\n"},
			{"a.js", "f(\"Enter password: \",g(\"x\"),{password:\"VALUE\"})\n"},
			{"a.js", "f(\"Enter password: \"," + code + "{password:\"VALUE\"})\n"},
		} {
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile(c.name, strings.Replace(c.text, "VALUE", v, 1), ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			before, after, _ := strings.Cut(c.text, "VALUE")
			if _, left := testkit.FindLeak(res.Text, v); left || !strings.HasPrefix(res.Text, before) || !strings.HasSuffix(res.Text, after) {
				t.Errorf("%s, %d characters: %.80q … (%d bytes)", c.name, n, res.Text, len(res.Text))
			}
		}
		e, _ := newEngine(t, Config{})
		text := "f(\"Enter password: \"," + code + "g(\"x\"))\n"
		if res, err := e.RedactFile("a.js", text, ProfileDefault, fromFile); err != nil || res.Text != text {
			t.Errorf("%d characters of code: %.120q %v", n, res.Text, err)
		}
	}
}

// What is replaced in a string leaves the code around it as it was.
func TestSecretInSourceKeepsTheCode(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"a.js", "h = `Authorization: Bearer VALUE`; g()", "h = `Authorization: Bearer [REDACTED_API_KEY]`; g()"},
		{"a.js", "f({Cookie: `session=SESSION`}, g)", "f({Cookie: `[REDACTED_API_KEY]`}, g)"},
		{"a.js", "f({Cookie: `theme=${t}; session=SESSION`}, g)", "f({Cookie: `theme=${t}; [REDACTED_API_KEY]`}, g)"},
		{"a.js", "a=\"Enter password: \",f({password:'VALUE',b:\"x\"})", "a=\"Enter password: \",f({password:'REDACTED_PASSWORD',b:\"x\"})"},
		{"a.go", "/* password: VALUE*/ x()", "/* password: REDACTED_PASSWORD*/ x()"},
		{"a.js", "f({password:x+\"SESSION\",b:\"x\"})", "f({password:x+\"REDACTED_PASSWORD\",b:\"x\"})"},
		{"a.js", "password = String.raw`SESSION`", "password = String.raw`REDACTED_PASSWORD`"},
		{"a.c", "char *password = u8\"SESSION\";", "char *password = u8\"REDACTED_PASSWORD\";"},
	} {
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile(c.name, inSource(c.text), ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		if got := testkit.LegacyView(res.Text); got != c.want {
			t.Errorf("%s: %q\n got %q\nwant %q", c.name, c.text, got, c.want)
		}
	}
}
