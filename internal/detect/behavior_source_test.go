package detect

import (
	"path"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Source files: the forms in which their languages give a secret its name,
// and what of a secret the rule "code is no secret" (source) shows. VALUE
// stands for the secret, one a person chose and one that is random.

type sourceCase struct {
	name, file, text string
	gap              testkit.Gap
}

func sourceRun(t *testing.T, cases []sourceCase, values ...string) {
	t.Helper()
	for _, c := range cases[:len(cases):len(cases)] {
		for language, names := range otherLanguages {
			if text := names.Replace(c.text); text != c.text {
				cases = append(cases, sourceCase{c.name + ", in " + language, c.file, text, c.gap})
			}
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var shown []string
			for _, v := range values {
				text := strings.ReplaceAll(c.text, "VALUE", v)
				files := map[string]string{c.file: text}
				if path.Ext(c.file) == ".py" {
					files["a.ipynb"] = notebook(t, text, "done")
				}
				for file, text := range files {
					for _, cfg := range []Config{{}, paranoid} {
						e, _ := newEngine(t, cfg)
						res, err := e.RedactFile(file, text, ProfileDefault, fromFile)
						if err != nil {
							t.Fatal(err)
						}
						if strings.Contains(res.Text, v) {
							shown = append(shown, res.Text)
						}
					}
				}
			}
			testkit.Check(t, c.gap, shown == nil, "%s shows it: %q", c.file, shown)
		})
	}
}

// A secret is given its name in more ways than by "=" or ":" alone, and every
// language has its own.
func TestBehaviorSourceForms(t *testing.T) {
	sourceRun(t, []sourceCase{
		{name: "assigned", file: "a.ts", text: `const password = "VALUE"`},
		{name: "a member", file: "a.ts", text: `f({password: 'VALUE'})`},
		{name: "C, a pointer", file: "a.c", text: `const char *password = "VALUE";`},
		{name: "C, an array", file: "a.c", text: `const char password[] = "VALUE";`},
		{name: "C, an array with a length", file: "a.c", text: `static char wifi_password[64] = "VALUE";`},
		{name: "C, a macro", file: "a.h", text: `#define WIFI_PASSWORD "VALUE"`},
		{name: "C, an indented macro", file: "a.h", text: "#ifndef WIFI_PASSWORD\n#  define WIFI_PASSWORD   \"VALUE\"\n#endif\n"},
		{name: "C, a macro without quotes", file: "a.h", text: "#define WIFI_PASSWORD VALUE", gap: testkit.Leak},

		// A type between the name and the value.
		{name: "typed, TypeScript", file: "a.ts", text: `const password: string = "VALUE"`},
		{name: "typed, TypeScript, optional", file: "a.ts", text: `class A { private password?: string | undefined = 'VALUE'; }`},
		{name: "typed, Kotlin", file: "a.kt", text: `val apiToken: String = "VALUE"`},
		{name: "typed, Swift", file: "a.swift", text: `let password: String? = "VALUE"`},
		{name: "typed, Rust", file: "a.rs", text: `const PASSWORD: &str = "VALUE";`},
		{name: "typed, Rust, a lifetime", file: "a.rs", text: `static PASSWORD: &'static str = "VALUE";`},
		{name: "typed, Python", file: "a.py", text: `password: str = "VALUE"`},
		{name: "typed, Python, more types", file: "a.py", text: `password: Optional[str] = "VALUE"`},
		{name: "typed, Python, a union", file: "a.py", text: `password: str | None = "VALUE"`},
		{name: "typed, Python, a parameter", file: "a.py", text: `def f(self, user: str = "x", password: str = "VALUE", n: int = 3): pass`},
		{name: "typed, Go", file: "a.go", text: `var password string = "VALUE"`},
		{name: "typed, Go, in a block", file: "a.go", text: "const (\n\tuser     string = \"x\"\n\tpassword string = \"VALUE\"\n)"},
		{name: "typed, Java", file: "A.java", text: `class A { String password = "VALUE"; }`},
		{name: "typed, the value on the next line", file: "a.ts", text: "const password: string =\n  'VALUE';"},
		{name: "continued on the next line, Python", file: "a.py", text: "password = \\\n    \"VALUE\"\nconnect(password)\n"},
		{name: "in brackets on the next line, Python", file: "a.py", text: "password = (\n    \"VALUE\"\n)\n"},
		{name: "a macro continued on the next line", file: "a.h", text: "#define WIFI_PASSWORD \\\n    \"VALUE\"\n"},
		// Without the file's name nothing says that this is code.
		{name: "typed, in a text", file: "a.txt", text: `const password: string = "VALUE"`, gap: testkit.Leak},

		// Other quotes.
		{name: "a template literal", file: "a.ts", text: "const password = `VALUE`"},
		{name: "a template literal, a member", file: "a.ts", text: "f({password: `VALUE`})"},
		{name: "a template literal after an expression", file: "a.ts", text: "const password = `${prefix}VALUE`", gap: testkit.Leak},
		{name: "three quotes, Python", file: "a.py", text: `password = """VALUE"""`},
		{name: "three quotes, Kotlin", file: "a.kt", text: `val password = """VALUE"""`},
		{name: "bytes, Python", file: "a.pyi", text: `password = b"VALUE"`},
		{name: "bytes, in a notebook too", file: "a.py", text: `password = b"VALUE"`, gap: testkit.Leak}, // which isn't read as code
		{name: "raw, Rust", file: "a.rs", text: `let password = r#"VALUE"#;`},
		{name: "verbatim, C#", file: "a.cs", text: `var password = @"VALUE";`},
		{name: "raw, Go", file: "a.go", text: "password := `VALUE`"},

		// A call.
		{name: "a setter", file: "a.js", text: `db.setPassword("VALUE")`},
		{name: "a setter, PHP", file: "a.php", text: `<?php $user->setTotpSecret('VALUE');`}, // composer/packagist
		{name: "a setter, Python", file: "a.py", text: `user.set_password("VALUE")`},
		{name: "a setter among other arguments", file: "a.js", text: `db.setPassword("root", "VALUE")`, gap: testkit.Leak},
		{name: "a builder", file: "A.java", text: `class A { Db d = Db.builder().password("VALUE").build(); }`},
		{name: "a builder, C#", file: "a.cs", text: `var c = new Builder().WithPassword("VALUE").Build();`}, // fullstackhero/dotnet-starter-kit
		{name: "a name and a value", file: "A.java", text: `class A { void f() { props.put("password", "VALUE"); } }`},
		{name: "a header", file: "a.go", text: `req.Header.Set("X-Api-Key", "VALUE")`},
		{name: "a header with its scheme", file: "a.go", text: `req.Header.Set("Authorization", "Bearer VALUE")`},
		{name: "a header, Java", file: "A.java", text: `class A { void f() { request.addHeader("Authorization", "Basic VALUE"); } }`},
		{name: "a header, Rust", file: "a.rs", text: `let r = req.insert_header(("authorization", "Basic VALUE"));`}, // sqlpage/SQLPage
		{name: "a header, a member", file: "a.py", text: `headers["Authorization"] = "Bearer VALUE"`},
		{name: "a header as a member", file: "a.js", text: `f({headers: {"Authorization": "Bearer VALUE"}})`},
		{name: "converted, Rust", file: "a.rs", text: `let password = String::from("VALUE");`},
		{name: "converted, Rust, a type of its own", file: "a.rs", text: `let u = U { password: HashedPassword::new("VALUE".into()) };`}, // atuinsh/atuin
		{name: "converted, Rust, typed", file: "a.rs", text: `let c = C { password: Some("VALUE".to_string()) };`},                       // taskforcesh/bullmq
		{name: "converted, Go", file: "a.go", text: `password := []byte("VALUE")`},
		{name: "converted, Go, a member", file: "a.go", text: `x := &T{Password: aws.String("VALUE")}`}, // hashicorp/terraform-provider-aws
		{name: "converted, PHP", file: "a.php", text: `<?php f(['password' => Hash::make('VALUE')]);`},  // filamentphp/demo, monicahq/monica
		{name: "converted, Python", file: "a.py", text: `password: SecretStr = SecretStr("VALUE")`},
		{name: "converted by a function of its own", file: "a.py", text: `password = load("VALUE")`, gap: testkit.Leak},
		// 11 values in the 226 projects, half of them the user's name.
		{name: "checked", file: "a.py", text: `svc.check_password("VALUE")`, gap: testkit.Leak}, // pypi/warehouse
		{name: "compared", file: "a.js", text: `if (password === "VALUE") { f() }`, gap: testkit.Leak},

		// The value for when there is none.
		{name: "a default, ||", file: "a.js", text: `const password = process.env.DB_PASSWORD || "VALUE"`},
		{name: "a default, ??", file: "a.ts", text: `const password = process.env.DB_PASSWORD ?? "VALUE"`},
		{name: "a default of a member", file: "a.ts", text: `f({password: options.password ?? 'VALUE', user})`},
		{name: "a default, ||=", file: "a.rb", text: `config.password ||= "VALUE"`},
		{name: "a default, Kotlin", file: "a.kt", text: `val password = config.password ?: "VALUE"`},
		{name: "a default, Python, or", file: "a.py", text: `password = settings.password or "VALUE"`},
		{name: "a default, Python", file: "a.py", text: `password = os.getenv("DB_PASSWORD", "VALUE")`},
		{name: "a default, Ruby", file: "a.rb", text: `password = ENV.fetch("DB_PASSWORD", "VALUE")`},
		{name: "a default, Ruby, two calls", file: "a.rb", text: `Lockbox.master_key = ENV["MASTER_KEY"] || "VALUE"`}, // pglombardo/PasswordPusher
		{name: "a default, PHP", file: "a.php", text: `<?php return ['password' => env('DB_PASSWORD', 'VALUE')];`},
		{name: "a default behind a choice", file: "a.js", text: `const password = dev ? "VALUE" : process.env.DB_PASSWORD`, gap: testkit.Leak},
	}, "hunter2"+"xyz", testkit.Entropy(24, 9301))
}

// What has the form of a secret's setting in code and is none. Each line is
// one of the project named with it.
func TestBehaviorSourceFormsWithoutASecret(t *testing.T) {
	for _, c := range []struct{ repo, file, text string }{
		{"koldakov/futuramaapi", "a.py", `cookie_auth_key: ClassVar[str] = "Authorization"`},
		{"atuinsh/atuin", "a.rs", `const SUB_SESSION_ID: &str = "subSessionId";`},
		{"valkey-io/valkey", "a.c", `#define CLUSTER_NODE_WITH_PASSWORD "127.0.0.1:7100"`},
		{"Stirling-Tools/Stirling-PDF", "A.java", `class A { boolean f() { return "BOTH".equals(duplexPass) || "FIRST".equals(duplexPass); } }`},
		{"Stirling-Tools/Stirling-PDF", "A.java", `class A { boolean f() { return a == duplexPass || "FIRST".equals(b); } }`},
		{"Stirling-Tools/Stirling-PDF", "a.ts", `type A = { duplexPass?: "BOTH" | "FIRST" | "SECOND" };`},
		{"Stirling-Tools/Stirling-PDF", "a.ts", `const key = licenseKey ?? "YOUR-LICENCE-KEY";`},
		{"danny-avila/LibreChat", "a.ts", `f({ OPENAI_API_KEY: process.env.OPENAI_API_KEY ?? 'user_provided' });`},
		{"danny-avila/LibreChat", "a.ts", `async function f(url: string, secret: string, name = 'Billing alerts') {}`},
		{"danny-avila/LibreChat", "a.ts", `const ok = 'access_token' in obj || 'id_token' in obj || 'expires_at' in obj;`},
		{"litestar-org/litestar-fullstack", "a.ts", `async function f(password: string, email = "member@example.com") {}`},
		{"insistence/RuoYi-Vue3-FastAPI", "a.py", `ok = claims.refresh_token or "offline_access" in scope.split()`},
		{"zxcvbn in healthchecks/healthchecks", "a.js", `x=a.password||"male_names"===b||"female_names"===b;`},
		{"swagger-ui in techschool/simplebank", "a.js", `this.credentials=t.credentials||"same-origin",t.headers;`},
		{"swagger-ui in techschool/simplebank", "a.js", `x={password:a.username,origin:b};y="file:"!==a.protocol;`},
		{"n8n-io/n8n", "a.ts", `const w = weight.token ?? 'var(--font-weight--regular)';`},
		{"Kareadita/Kavita", "a.cs", `Skip.If(fixture.LicenseKey ?? "No license key available.");`},
		{"go-gitea/gitea", "a.go", "const OldAccessTokenScopeReadPublicKey OldAccessTokenScope = \"read:public_key\""},
		{"authelia/authelia", "a.go", "const valueRefreshToken GrantType = \"authorization_code\""},
		{"Stirling-Tools/Stirling-PDF", "A.java", `class A { void f() { request.setDuplexPass("FIRST"); } }`},
		{"Stirling-Tools/Stirling-PDF", "A.java", `class A { Object x = List.of("Authorization", "Content-Type", "X-API-KEY", "X-CSRF-TOKEN", "X-Browser-Id"); }`},
		{"danny-avila/LibreChat", "a.ts", `f({ publicKey: Buffer.from('e2e-passkey-public-key') });`},
		{"n8n-io/n8n", "a.ts", `setupParentTriggerWithAuth('n8nUserAuth');`},
		{"n8n-io/n8n", "a.ts", `state.setCredential('httpHeaderAuth', 'cred-1', 'My auth');`},
		{"n8n-io/n8n", "a.ts", `const credential = await this.getCredentials('googleApi');`},
		{"sqlpage/SQLPage", "a.rs", `config.smtp_password = Some("[REDACTED]".to_string());`},
		{"go-gitea/gitea", "a.go", `var twoFactorAuth = sec.Key("TWO_FACTOR_AUTH").String()`},
		{"insistence/RuoYi-Vue3-FastAPI", "a.py", `password = value.encode("utf-8")`},
		{"made up", "a.go", `req.Header.Set("Authorization", "Bearer "+token)`},
		{"made up", "a.ts", `const password: string = "";`},
		{"made up", "a.ts", `const tokenType: TokenType = "Bearer-Access-9";`},
		{"made up", "a.py", "password = (\n    getpass(\"Password of the shop: \")\n)"},
		{"made up", "a.py", "token = \\\n    \"no token\""},
		{"made up", "a.ts", "const renderToken = (\n  \"No token is needed here\"\n)"},
	} {
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile(c.file, c.text+"\n", ProfileDefault, fromFile)
		if err != nil || res.Text != c.text+"\n" {
			t.Errorf("%s: %s: %q became %q %v", c.repo, c.file, c.text, res.Text, err)
		}
	}
}

// What stands bare in the code is code. That shows a secret where a language
// needs no quotes for it, or where a word says what it is not here.
func TestBehaviorSourceShows(t *testing.T) {
	// LibreChat's packages/api/src/auth/passkey/handlers.spec.ts has a
	// password: 12345.
	sourceRun(t, []sourceCase{
		{name: "a number of five digits", file: "a.ts", text: "x = {password: VALUE}", gap: testkit.Leak},
		{name: "in quotes", file: "a.ts", text: "f({password: 'VALUE'})"},
		{name: "in a comment", file: "a.ts", text: "// password: VALUE\n"},
	}, "48"+"213")
	sourceRun(t, []sourceCase{
		{name: "a number of six digits", file: "a.ts", text: "x = {password: VALUE}"},
		{name: "a number of six digits, with a separator", file: "a.py", text: "password = VALUE"},
		// No rule finds a bare value before a ")", in other text either.
		{name: "a number of six digits, in a call", file: "a.py", text: "f(password=VALUE)", gap: testkit.Leak},
	}, "482"+"135", "48_21"+"35")
	// What stands before an expression is judged alone, and is too short.
	sourceRun(t, []sourceCase{
		{name: "the start of a token", file: "a.js", text: "f({ headers: { 'x-api-key': `VALUE${rest}` } })", gap: testkit.Leak},
	}, "k7f"+"2Q9")
	sourceRun(t, []sourceCase{
		{name: "the start of a password", file: "a.rb", text: "f(password: \"VALUE#{rest}\")", gap: testkit.Leak},
	}, "k7"+"Q")
	// Laravel's app/Models/User.php says how it stores the column.
	sourceRun(t, []sourceCase{
		{name: "a password that is a cast of Laravel's", file: "a.py", text: "password = 'VALUE'", gap: testkit.Leak},
	}, "hash"+"ed", "encrypt"+"ed")
}

// Only a file has a name. What git shows of one, what a program prints and
// what the user types is read as before: code there is a secret for a rule
// that goes by a name or a shape.
func TestBehaviorCodeWithoutFile(t *testing.T) {
	for _, c := range []struct{ name, text string }{
		{"a type", "+    password: String?,\n"},          // nomisRev/ktor-arrow-example
		{"a constant", "+    auth = cf_auth_type;\n"},    // pgbouncer/pgbouncer
		{"a name like a host's", "+	loc = time.Local\n"}, // miniflux/v2
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t, Config{})
			res, err := e.Redact(c.text, ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "git diff"})
			if err != nil {
				t.Fatal(err)
			}
			testkit.Check(t, testkit.FalsePositive, res.Text == c.text, "git shows %q", res.Text)
		})
	}
}

// A pair's name and value stand on two lines (Kubernetes, compose). Git puts
// a sign before each, and the rule doesn't read over it: a password that only
// an old commit has is shown.
func TestBehaviorPairInADiff(t *testing.T) {
	for _, c := range []struct {
		name, text string
		gap        testkit.Gap
	}{
		{"a file", "  - name: DB_PASSWORD\n    value: VALUE\n", testkit.Works},
		{"added", "+  - name: DB_PASSWORD\n+    value: VALUE\n", testkit.Leak},
		{"taken out", "-  - name: DB_PASSWORD\n-    value: VALUE\n", testkit.Leak},
		{"changed", "   - name: DB_PASSWORD\n-    value: VALUE\n+    value: x\n", testkit.Leak},
		{"on one line", "+DB_PASSWORD=VALUE\n", testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, v := range []string{"hunter2" + "xyz", testkit.Entropy(16, 9302)} {
				e, _ := newEngine(t, Config{})
				res, err := e.Redact(strings.ReplaceAll(c.text, "VALUE", v), ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "git show"})
				if err != nil {
					t.Fatal(err)
				}
				testkit.Check(t, c.gap, !strings.Contains(res.Text, v), "%q", res.Text)
			}
		})
	}
}

// Files that readSource gives up on stay as before, and code in them is taken
// for a secret.
func TestBehaviorSourceNotRead(t *testing.T) {
	for _, c := range []struct{ name, file, text string }{
		// Stirling-PDF's ToolWorkflowContext.tsx, sadmann7/tablecn's
		// data-table-columns.tsx: a type parameter that looks like a tag.
		{"a function's type in TSX", "a.tsx", "interface A { set: <T>(id: string, data: T) => void; auth: AuthConfig; }"},
		// Aider-AI/aider's aider/website/_includes/*.js are HTML.
		{"HTML", "a.js", "<style>\n  a { width: 100%; }\n</style>\n<p>It's\n<script>\nf({auth: cf_auth_type, n: '1'});\n</script>\n"},
		// lobsters' bin/stackprof-gprof2dot.py is Ruby.
		{"another language's name", "a.py", "raise(\"don't\") unless x # it's\ny = 'a\nauth = cf_auth_type\n"},
		// sharkdp/bat keeps sources with a terminal's colours in them.
		{"a terminal's colours", "a.go", "\x1b[38;5;208mvar\x1b[0m x = \x1b[38;5;144m\"a\n\x1b[0m\nauth = cf_auth_type\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile(c.file, c.text, ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			testkit.Check(t, testkit.FalsePositive, res.Text == c.text, "%s: %q", c.file, res.Text)
		})
	}
}

// Some values are hidden only where a rule finds them, because the same word
// stands in other text. If it is somebody's password all the same, that text
// shows it. (TestTextTeachesNoWords has the projects that need it this way.)
func TestBehaviorWordShownElsewhere(t *testing.T) {
	for _, c := range []struct{ name, value, text string }{
		{"letters outside ASCII", "пар" + "оль", "password: VALUE\n"},
		{"a word under a header for a key", "over" + "ride", "{ headers: { 'x-api-key': 'VALUE' } }"},
		{"a word after requirepass in a sentence", "sun" + "shine", "With the requirepass VALUE set, clients log in.\n"},
		{"a password in Markdown's quotes", "hunter2" + "xyz", "Log in as `admin`, password: `VALUE`.\n"},
		{"a password before a colon", "hunter2" + "xyz", "err: \"invalid password: VALUE: refused\"\n"},
		{"a token that reads like text", "my-own" + "-secret", "curl -H 'Authorization: Bearer VALUE' localhost\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t, Config{})
			res, err := e.Redact(strings.ReplaceAll(c.text, "VALUE", c.value), ProfileDefault, fromFile)
			if err != nil || strings.Contains(res.Text, c.value) {
				t.Fatalf("where it was found: %q %v", res.Text, err)
			}
			testkit.Check(t, testkit.Leak, everyPath(t, e, "x = '"+c.value+"'"), "%s is shown elsewhere", c.value)
		})
	}
	// The rule takes one value on a line: here what sed looks for.
	t.Run("requirepass twice in a sed command", func(t *testing.T) {
		e, _ := newEngine(t, Config{})
		pw := "hunter2" + "xyz"
		res, err := e.Redact("sed -i 's/# requirepass foobared/requirepass "+pw+"/' redis.conf", ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		testkit.Check(t, testkit.Leak, !strings.Contains(res.Text, pw), "%q", res.Text)
	})
}

// A line that ends a private key, and none that begins one before it: the code
// up to there once counted as the key, and a piece of it was a marker in every
// other file (charmbracelet/crush, internal/redact/redact_window_test.go). Now
// only what reads as a key next to the line does (keyBlocks).
func TestBehaviorKeyOfCode(t *testing.T) {
	text := "x := []string{\n\tpem,\n\t\"key: |\\n    \" + strings.ReplaceAll(pem, \"\\n\", \"\\n    \"),\n\tviewed(pem),\n" +
		"\tfake(\"\", 64) + \"\\n\" + fake(\"\", 64) + \"\\n-----END RSA PRIVATE" + " KEY-----\",\n}\n"
	const elsewhere = "\tcmd = strings.ReplaceAll(cmd, \"\\t\", \"    \")\n"
	e, _ := newEngine(t, Config{})
	if _, err := e.RedactFile("redact_window_test.go", text, ProfileDefault, fromFile); err != nil {
		t.Fatal(err)
	}
	res, err := e.RedactFile("bash.go", elsewhere, ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	testkit.Check(t, testkit.Works, res.Text == elsewhere, "%q became %q", elsewhere, res.Text)
}
