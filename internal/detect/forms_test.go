package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Forms that a secret has in logs and lists. Most of them are from the
// tests of crush's own redaction. PW is where the secret stands.
func TestSecretInLogsAndLists(t *testing.T) {
	pw := testkit.Entropy(20, 1801)
	for _, text := range []string{
		// What grep -n prints of a settings file.
		"application.properties:5:spring.datasource.password:PW", "creds.txt:3:admin_password:PW!",
		"config.yaml:12:password: PW!", ".env:3:API_KEY=PW", "settings.ini:7:secret_key:PW",
		// A colon in the value.
		"telegram.bot.token:123456789:AAHPW", "loaded config TELEGRAM_BOT_TOKEN:123456789:AAHPW",
		"api_key:AC8f3a91:PW", "credentials:deploy:PW",
		"DB_PASSWORD=PW!;HOST=EXAMPLEHOST", "machine api.example.com login bob password PW",
	} {
		expectRedacted(t, testkit.Works, Config{}, strings.ReplaceAll(text, "PW", pw)+"\n", ProfileDefault, pw)
	}
}

// The name of a secret and its value are two strings, and what stands around
// them says that the one is set to the other, or is what it is without a
// setting. The names behind the lines say where they were read.
func TestNameAndValueAsTwoStrings(t *testing.T) {
	pw := testkit.Entropy(20, 1802)
	for _, tc := range []struct {
		gap  testkit.Gap
		text string
	}{
		// A call that sets a variable.
		{"", `os.Setenv("DB_PASSWORD", "PW")`}, {"", `t.Setenv("ACCESS_SECRET", "PW")`}, // Massad/gin-boilerplate
		{"", `monkeypatch.setenv("API_KEY", "PW")`}, {"", `vi.stubEnv('DB_PASSWORD', 'PW');`},
		{"", `monkeypatch.setattr(settings, "ADMIN_PASSWORD", "PW")`}, // igorbenav/FastAPI-boilerplate
		{"", `setenv("DB_PASSWORD", "PW", 1);`}, {"", `Environment.SetEnvironmentVariable("DB_PASSWORD", "PW");`},
		{"", `    .WithEnvironment("MailOptions__Smtp__Password", "PW")`}, // fullstackhero/dotnet-starter-kit
		{"", `env::set_var("DB_PASSWORD", "PW");`}, {"", "os.environ.setdefault(\n    'DB_PASSWORD',\n    'PW',\n)"},
		// One that sets something in a configuration.
		{"", `config.set('api_key', 'PW')`}, {"", `config()->set('mail.mailers.smtp.password', 'PW');`}, // monicahq/monica
		{"", `Config::set('services.mail.secret', 'PW');`}, {"", `viper.SetDefault("auth_jwt_secret", "PW")`}, // dhax/go-base
		{"", `System.setProperty("db.password", "PW");`}, {"", `props.put("password", "PW");`}, {"", `kwargs.setdefault("password", "PW")`},
		// One that reads it and says what it is without one.
		{"", `password = os.getenv("DB_PASSWORD", "PW")`}, {"", `SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', 'PW')`}, // mdn/django-locallibrary-tutorial
		{"", `password: ENV.fetch("DB_PASSWORD", "PW")`}, {"", `'password' => env('DB_PASSWORD', 'PW'),`},
		{"", "secret_key_base:\n    System.get_env(\n      \"SECRET_KEY_BASE\",\n      \"PW\"\n    )"}, // thechangelog/changelog.com
		{"", `KEY = config("SECRET_KEY", default="PW")`}, {"", `getEnv("DB_PASSWORD", "PW")`}, {"", `System.getProperty("db.password", "PW")`},
		{"", `this.config.get<string>('JWT_SECRET', 'PW')`}, {"", `env.getOrDefault("DB_PASSWORD", "PW")`},
		{"", `const key = process.env['API_KEY'] ?? 'PW'`}, {"", `key = os.environ.get("SECRET_KEY") or "PW"`}, // miguelgrinberg/microblog
		{"", `$pw = getenv('DB_PASSWORD') ?: 'PW';`}, {"", `val pw = System.getenv("DB_PASSWORD") ?: "PW"`}, {"", `$_ENV['DB_PASSWORD'] ?? 'PW'`},
		{"", "Lockbox.master_key = PasswordPusher::EnvOrFile.read(\"MASTER_KEY\") ||\n  \"PW\""}, // pglombardo/PasswordPusher
		// A member, whose name stands in brackets.
		{"", `ENV["DB_PASSWORD"] = "PW"`}, {"", `os.environ['DB_PASSWORD'] = 'PW'`}, {"", `app.config["SECRET_KEY"] = "PW"`},
		{"", `$settings['db']['password'] = 'PW';`}, {"", `["Hangfire:Password"] = "PW",`}, // odan/slim4-skeleton, fullstackhero/dotnet-starter-kit
		{"", `ENV["API_KEY"] ||= "PW"`}, {"", `config[:api_token] = "PW"`}, {"", `config[:db][:password] = 'PW'`},
		// A header, whose name no other thing has.
		{"", `headers.set("X-API-Key", "PW");`}, {"", `headers = {"X-Auth-Token": "PW"}`}, {"", `->setHeader('X-CSRF-TOKEN', 'PW')`}, // codeigniter4/CodeIgniter4
		{"", `req.Header.Add("Authorization", "Basic PW")`}, {"", `[{"Authorization", "Bearer PW"}]`}, // go-gitea/gitea, plausible/analytics
		{"", `headers.set("Authorization", "token PW");`}, {"", `headers.set("Authorization", "PW");`}, {"", `headers['Authorization'] = 'PW'`},
		{"", `curl -H "Authorization: PW" https://api.example.com/`}, {"", `{"Authorization": "PW"}`},
		{"", `headers: {"Authorization": "PW"},`}, {"", `"Authorization": "Atmosphere app_id=example-PW",`}, // alltheplaces/alltheplaces
		{"", `['headers' => ['Authorization' => 'Bearer PW']]`}, {"", `get(url, headers: {"Authorization" => "Basic PW"})`}, // rubygems/gemstash
		// An element.
		{"", `<add key="DbPassword" value="PW" />`}, {"", `<env name="DB_PASSWORD" value="PW" force="true"/>`},
		{"", `<property name="password" value='PW'/>`}, {"", `<meta-data android:name="com.example.geo.API_KEY" android:value="PW" />`},
		{"", `<input type="hidden" name="authenticity_token" value="PW" />`}, {"", `<meta name="csrf-token" content="PW" />`}, // miniflux/v2, rubyforgood/human-essentials

		// Known gaps. Nothing around the two says that they belong together. Of
		// 2,392 such pairs in the source files of 226 projects nearly all are
		// names of things, and none was a secret in use.
		{testkit.Leak, `('api_key', 'PW')`}, {testkit.Leak, `["password", "PW"]`}, {testkit.Leak, `"password",PW`},
		{testkit.Leak, `set "SECRET_TOKEN", PW`}, {testkit.Leak, `form.append("password", "PW")`},
		{testkit.Leak, `os.environ.get("API_KEY", None) or "PW"`}, // simonw/llm, with a key that is none
		// In none of the projects.
		{testkit.Leak, `gh secret set DB_PASSWORD --body "PW"`}, {testkit.Leak, `ENV.fetch("DB_PASSWORD") { "PW" }`},
		{testkit.Leak, `env::var("DB_PASSWORD").unwrap_or("PW".into())`}, {testkit.Leak, `<add value="PW" key="DbPassword" />`},
		// An element's text: all 87 values under a secret's name were a
		// translation (neozhu/CleanArchitectureWithBlazorServer).
		{testkit.Leak, `<entry key="db.password">PW</entry>`},
	} {
		t.Run(tc.text, func(t *testing.T) {
			expectRedacted(t, tc.gap, Config{}, strings.ReplaceAll(tc.text, "PW", pw)+"\n", ProfileDefault, pw)
		})
	}
	// Known gap: a key of words is a name in most places, OPENAI_API_KEY's
	// "test-openai-key". In one of 226 projects it was the default of a real
	// one (miguelgrinberg/microblog). A password may be words.
	words := "you-will-" + "never-guess"
	for _, tc := range []struct {
		gap  testkit.Gap
		name string
	}{{testkit.Leak, "SECRET_KEY"}, {testkit.Works, "DB_PASSWORD"}} {
		expectRedacted(t, tc.gap, Config{}, tc.name+` = os.environ.get("`+tc.name+`") or "`+words+`"`+"\n", ProfileDefault, words)
	}
	// The same forms without a secret. They have to stay readable.
	for _, text := range []string{
		`os.Setenv("TOKEN_FILE", "/run/secrets/token")`, `form.append("password", password)`, `["password", "username", "email"]`,
		`t("password", "Forgot your password?")`, `parser.add_argument("--api-key", "-k", help="the key")`, `<add key="TokenPath" value="~/token.txt" />`,
		`os.Setenv("DB_PASSWORD", dbPassword)`, `os.getenv("DB_PASSWORD", "")`, `os.environ["DB_PASSWORD"] == "` + pw[:4] + `"`,
		`b.HasIndex("AccessToken", "DateLastActivity");`,                                        // jellyfin/jellyfin
		`List.of("Authorization", "Content-Type", "X-API-KEY", "X-CSRF-TOKEN", "X-Browser-Id")`, // Stirling-Tools/Stirling-PDF
		`headers.set("X-API-Key", "not-a-valid-key");`, `headers.set("Authorization", "Bearer " + token)`, `headers.set("Authorization", "Bearer ")`,
		`headers: {'Authorization' => 'Bearer test-token'}`, `{"Authorization": "$(false)"}`, // chatwoot/chatwoot, charmbracelet/crush
		`{ 'Authorization' => 'WebPush jwt.encoded.payload' }`, `"Authorization" => "vapid t=a.b.c,k=#{key.delete('=')}"`, // mastodon/mastodon
		`headers.set("X-Author-Id", "` + strings.ToLower(pw) + `");`, `["Authorization", "tenant"]`,
		`headers.set("Authorization", "GoogleLogin auth=" + key)`, `["authorization", "COGNITO_USER_POOLS"]`, // miniflux/v2, hashicorp/terraform-provider-aws
		// Under the name of a key or token a name is what it says.
		`t.Setenv("OPENAI_API_KEY", "test-openai-key")`, `monkeypatch.setenv("OPENAI_API_KEY", "from-env")`, // holoviz/lumen, simonw/llm
		`process.env.OPENAI_API_KEY ?? 'user_provided'`,                                                  // danny-avila/LibreChat
		`agent.options['api_key'] = 'put-your-key-here'`,                                                 // huginn/huginn
		`f({sessionId: args["sessionId"] ?? 'draft-session-1'})`,                                         // n8n-io/n8n
		`request.GET["token"] = "RANDOM_KEY"`,                                                            // pypi/warehouse
		`<N8nSelect id="existing-search-credential" value="existingCredentialValue" />`,                  // n8n-io/n8n
		`<meta-data android:name="com.google.android.geo.API_KEY" android:value="YOUR_KEY_GOES_HERE" />`, // dotnet/eShop
		// A choice's value is its name (pglombardo/PasswordPusher).
		`<input type="radio" name="kind" id="kind_passphrase" value="passphrase" checked>`,
		`<input name="reset_password" type="submit" value="Zurücksetzen">`,
		// Templates, a sentence, an address.
		`agent.options['basic_auth'] = '{% credential http_basic_auth %}'`, // huginn/huginn
		`<input type="hidden" name="{csrf_token}" value="{csrf_hash}" />`,  // codeigniter4/CodeIgniter4
		`<input name="session_token" value="{{ session_token }}">`,
		`os.Setenv("LICENSE_KEY", "No license key available.")`,
		`os.Setenv("CLUSTER_NODE_WITH_PASSWORD", "127.0.0.1:7100")`,
		// A translation's text (neozhu/CleanArchitectureWithBlazorServer).
		`<data name="Password" xml:space="preserve"><value>Passwort</value></data>`,
	} {
		expectKept(t, testkit.Works, Config{}, text+"\n", ProfileDefault)
	}
}

// A table names its columns once, in its first line or before its rows.
//
// Known gap: in 226 projects (1,935 CSV and TSV files) 138 columns have a
// secret's name, and none of their 705 cells is a password or token that can be
// read today. They hold placeholders, ids of sessions, names of constants, and
// hashes and PEM keys, which are hidden by what they look like. The judge of the
// forms above would have hidden 41 more, one of them a secret, and that one
// encrypted (mastodon/mastodon). In Markdown it would have been 34 of 163, 21 of
// them the logins of a demo (NimblePros/eShopOnWeb, wagtail/bakerydemo).
func TestTableWhoseHeaderNamesASecret(t *testing.T) {
	pw, gh := testkit.Entropy(24, 1810), "ghp_"+testkit.Entropy(36, 1811)
	hash := "$2b$12$" + testkit.Entropy(53, 1812)
	for _, tc := range []struct {
		gap        testkit.Gap
		name, text string
		secret     string
	}{
		{testkit.Leak, "one column", "password\nPW\n", pw},
		{testkit.Leak, "CSV", "user,password\nalice,PW\n", pw},
		{testkit.Leak, "CSV with semicolons", "name;api_key\nci;PW\n", pw},
		{testkit.Leak, "TSV", "user\tpassword\nalice\tPW\n", pw},
		{testkit.Leak, "CSV in quotes", `"User name","Password"` + "\n" + `"alice","PW"` + "\n", pw}, // a new user's file from AWS
		{testkit.Leak, "INSERT", `INSERT INTO users (email, password) VALUES ('a@example.com', 'PW');`, pw},
		{testkit.Leak, "INSERT, second row", "INSERT INTO users (id, api_key) VALUES\n(1, 'x'),\n(2, 'PW');", pw},
		{testkit.Leak, "COPY", "COPY public.users (email, password) FROM stdin;\na@example.com\tPW\n\\.\n", pw},
		{testkit.Leak, "Markdown", "| User | Password |\n|---|---|\n| alice | `PW` |\n", pw},
		// A value that is known by its own form is found in any column.
		{testkit.Works, "a token in a CSV", "user,token\nalice,GH,2026\n", gh},
		{testkit.Works, "a hash in an INSERT", `INSERT INTO users (email, password) VALUES ('a@example.com', 'HASH');`, hash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.NewReplacer("PW", pw, "GH", gh, "HASH", hash).Replace(tc.text)
			expectRedacted(t, tc.gap, Config{}, text, ProfileDefault, tc.secret)
		})
	}
	// The columns of the projects. They have to stay readable.
	for _, text := range []string{
		"access_key,AccessKey\naccount_id,AccountID\ns3_key_prefix,S3KeyPrefix\n",          // no header: hashicorp/terraform-provider-aws
		"INSERT INTO messages (session_id, body) VALUES ('20260511_171303_982a49', 'hi');", // atuinsh/atuin
		"INSERT INTO users (email, password) VALUES ($1, $2)", "INSERT INTO users (email, password) VALUES (:email, :password)",
		"INSERT INTO login (session_token) VALUES (sqlpage.random_string(32));",   // sqlpage/SQLPage
		"| Secret | Used by |\n|---|---|\n| `SM_KEYPAIR_ALIAS` | the signer |\n",  // Stirling-Tools/Stirling-PDF
		"| Param | What to pass |\n|---|---|\n| hash | `verify_plain_bcrypt` |\n", // igorbenav/FastAPI-boilerplate
	} {
		expectKept(t, testkit.Works, Config{}, text, ProfileDefault)
	}
}

// Known gap: outside of a secret file an address with a random path is one
// like any other, though its name says that it is the key to something.
func TestAddressThatIsAKey(t *testing.T) {
	pw := testkit.Entropy(24, 1803)
	for _, name := range []string{"TOKEN_URL", "WEBHOOK_URL"} {
		line := name + "=https://hooks.acme.dev/services/" + pw + "\n"
		expectRedacted(t, testkit.Leak, Config{}, line, ProfileDefault, pw)
		expectRedacted(t, testkit.Works, Config{}, line, ProfileSecretHeavy, pw)
	}
}
