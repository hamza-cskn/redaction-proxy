package detect

import (
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Not the name in front of it says what a secret is, but its place: the argument
// of a call, the value of a header that a server is told to set, the line below
// the name, the file's only word.
func TestSecretByItsPlace(t *testing.T) {
	random, chosen := testkit.Entropy(32, 9201), "Zeytin"+"-Kapi-"+"4817"
	expectHidden(t, []inFile{
		// Arguments, a password's place.
		{"", "db.php", "<?php\n$db = new PDO(\"mysql:host=db;dbname=shop\", \"app\", \"PW\");"}, {"", "db.php", "<?php\n$db = new \\PDO($dsn, 'app', 'PW', [PDO::ATTR_PERSISTENT => true]);"},
		{"", "db.php", "<?php\n$db = new mysqli('localhost', 'app', 'PW', 'shop');"}, {"", "db.php", "<?php\n$db = mysqli_connect(\"localhost\", \"app\", \"PW\", \"shop\");"},
		{"", "index.js", "const sequelize = new Sequelize('shop', 'app', 'PW', { dialect: 'postgres' });"}, {"", "index.js", "const db = new Sequelize(\n  'shop',\n  'app',\n  'PW',\n  {}\n);"},
		{"", "ftp.php", "<?php\nftp_login($c, 'app', 'PW');"}, {"", "mail.php", "<?php\n$in = imap_open('{mail.example.com:993/imap/ssl}INBOX', 'app', 'PW');"},
		{"", "Db.java", "class A { void a() { DriverManager.getConnection(url, \"app\", \"PW\"); } }"}, {"", "Db.java", "class A {\n  Connection c = DriverManager.getConnection(\n      \"jdbc:mysql://db/shop\",\n      \"app\",\n      \"PW\");\n}"},
		{"", "Auth.java", "class A { Object a = new PasswordAuthentication(\"app\", \"PW\".toCharArray()); }"}, {"", "Auth.java", "class A { Object a = new UsernamePasswordCredentials(\"app\", \"PW\"); }"},
		{"", "Auth.kt", "val a = Credentials.basic(\"app\", \"PW\")"}, {"", "Auth.cs", "class A { object a = new NetworkCredential(\"app\", \"PW\"); }"},
		{"", "client.py", "r = requests.get(url, auth=(\"app\", \"PW\"))"}, {"", "client.py", "r = requests.get(url, auth=HTTPBasicAuth('app', 'PW'))"}, {"", "db.py", "db = MySQLdb.connect(\"localhost\", \"app\", \"PW\", \"shop\")"},
		{"", "main.go", "package a\n\nfunc a() { req.SetBasicAuth(\"app\", \"PW\") }"}, {"", "mail.go", "package a\n\nvar a = smtp.PlainAuth(\"\", \"app\", \"PW\", \"mail.example.com\")"},
		{"", "client.rb", "request.basic_auth('app', 'PW')"}, {"", "client.rb", "request.basic_auth 'app', 'PW'"}, {"", "client.test.js", "await request(app).get('/').auth('app', 'PW');"},
		{"", "README.md", "```php\n$db = new PDO($dsn, 'app', 'PW');\n```"},
		// The line below the name.
		{"", "config.yml", "db:\n  password:\n    PW\n  user: app"}, {"", "config.yml", "password:\n  \"PW\""}, {"", "config.yml", "- password: # the old one\n    'PW'\n- user: app"}, {"", "notes.txt", "Password:\n    PW\n\nUser:\n    app"},
		// A mark-up around the name.
		{"", "README.md", "- **Password:** `PW`"}, {"", "README.md", "- **Password:** PW"}, {"", "README.md", "* __DB password:__ `PW`"}, {"", "README.md", "**Password**: PW"}, {"", "README.md", "*Password:* **PW**"},
		{"", "index.html", "<p><b>Password:</b> PW</p>"}, {"", "index.html", "<li><strong>Password:</strong> <code>PW</code></li>"}, {"", "index.html", "<p>Password: PW</p>"}, {"", "index.html", "<p>User: app<br>Password: PW<br></p>"},
		// Of a project's own functions nothing says what they take (etherpad-lite, Stirling-PDF, memcached, litestar-fullstack).
		{testkit.Leak, "admin.spec.ts", "await loginToAdmin(page, 'admin', 'PW');"}, {testkit.Leak, "a.py", `admin_token = login(base_url, "admin", "PW")`},
		{testkit.Leak, "binary-sasl.t", "is ($mc->authenticate('testuser', 'PW'), 0, \"authenticated\");"}, {testkit.Leak, "auth.test.ts", `await useAuthStore.getState().login("user@example.com", "PW")`},
	}, random, chosen)
	// Behind a name that a text stresses a weak one has to be in backticks: it may be the sentence about it.
	expectHidden(t, []inFile{{"", "README.md", "- **Password:** `PW`"}, {"", "README.md", "- Password: PW"}, {testkit.Leak, "README.md", "- **Password:** PW"}, {testkit.Leak, "index.html", "<b>Password:</b> PW"}}, "kedi"+"48")
	expectHidden(t, []inFile{
		// Arguments, a key's place.
		{"", "auth.js", "const t = jwt.sign(payload, 'PW')"}, {"", "auth.js", "const t = jwt.sign({ id: user.id, roles: ['a', 'b'] }, \"PW\", { expiresIn: '1h' })"}, {"", "auth.js", "jwt.verify(token, 'PW', (err, user) => {})"},
		{"", "auth.py", "t = jwt.encode({\"sub\": \"a\"}, \"PW\", algorithm=\"HS256\")"}, {"", "auth.py", "t = jwt.decode(t, \"PW\", algorithms=[\"HS256\"])"}, {"", "auth.php", "<?php\n$t = JWT::encode($payload, 'PW', 'HS256');"},
		{"", "sign.js", "const h = crypto.createHmac('sha256', 'PW').update(body)"}, {"", "sign.php", "<?php\n$h = hash_hmac('sha256', $body, 'PW');"}, {"", "Jwt.java", "class A { Object a = Algorithm.HMAC256(\"PW\"); }"},
		// Before the key stands a payload of any length, with up to 32 brackets in each
		// other. Without brackets a line of 2 KB is read.
		{"", "auth.js", "const t = jwt.sign({ " + strings.Repeat("claim: ['value'], ", 200) + "}, 'PW')"}, {testkit.Leak, "auth.rb", "t = JWT.encode payload, " + strings.Repeat(" ", 2048) + "'PW'"},
		{"", "deep.js", "const t = jwt.sign({ a: " + strings.Repeat("[", 30) + strings.Repeat("]", 30) + " }, 'PW')"}, {testkit.Leak, "deeper.js", "const t = jwt.sign({ a: " + strings.Repeat("[", 32) + strings.Repeat("]", 32) + " }, 'PW')"},
		// The same of the services' own constructors.
		{"", "s3.go", "package a\n\nvar a = credentials.NewStaticCredentialsProvider(\"app-4817\", \"PW\", \"\")"}, {"", "s3.go", "package a\n\nvar a = credentials.NewStaticV4(\"minio\", \"PW\", \"\")"},
		{"", "S3.java", "class A { Object a = AwsBasicCredentials.create(\"app-4817\", \"PW\"); }"}, {"", "S3.java", "class A { Object a = new BasicAWSCredentials(\"app-4817\", \"PW\"); }"}, {"", "s3.rb", "a = Aws::Credentials.new('app-4817', 'PW')"},
		// Headers that a server sets.
		{"", "nginx.conf", "location / {\n  proxy_set_header Authorization \"Bearer PW\";\n}"}, {"", "nginx.conf", "proxy_set_header Authorization 'Basic PW';"}, {"", "nginx.conf", "proxy_set_header X-Api-Key PW;"}, {"", "nginx.conf", "proxy_set_header X-Internal-Token \"PW\";"},
		{"", "nginx.conf", "fastcgi_param HTTP_AUTHORIZATION \"Bearer PW\";"}, {"", "nginx.conf", "fastcgi_param API_KEY PW;"}, {"", "httpd.conf", "RequestHeader set Authorization \"Bearer PW\""}, {"", "httpd.conf", "SetEnv API_KEY PW"},
		{"", "Caddyfile", "reverse_proxy app:80 {\n\theader_up Authorization \"Bearer PW\"\n}"}, {"", "haproxy.cfg", "  http-request set-header Authorization \"Bearer PW\""}, {"", "haproxy.cfg", "  http-request set-header X-Api-Key PW"},
		{"", "index.html", "<code>API_KEY=PW</code>"}, {"", "index.html", "<pre>export API_KEY=PW</pre>"},
	}, random)
}

// The same places without a secret.
func TestPlaceWithoutASecret(t *testing.T) {
	expectReadable(t, []inFile{
		{"", "db.php", "<?php\n$db = new PDO($dsn, $user, $password);"}, {"", "db.php", "<?php\n$db = new PDO('sqlite::memory:');"}, {"", "db.php", "<?php\n$db = new PDO($dsn, 'root', '');\n$x = f('a', 'b', 'Zeytin-4817');"},
		{"", "db.php", "<?php\n$db = new PDO($dsn, getenv('DB_USER'), getenv('DB_PASSWORD_4817'));"}, {"", "db.php", "<?php\n$db = new PDO($dsn, 'app', $config['db']['pass4817']);"},
		{"", "Db.java", "class A { void a() { DriverManager.getConnection(url, user, System.getenv(\"DB_PASSWORD_4817\")); } }"}, {"", "client.py", "r = requests.get(url, auth=(user, os.environ['DB_PASSWORD_4817']))"},
		{"", "main.go", "package a\n\nfunc a() { req.SetBasicAuth(user, pass4817) }"}, {"", "main.go", "package a\n\nfunc a() { req.SetBasicAuth(\"app\", \"\") }"},
		{"", "auth.js", "jwt.sign(payload, process.env.JWT_SECRET_4817, { algorithm: 'HS256' })"}, {"", "auth.js", "jwt.sign(payload, privateKey, { issuer: 'https://auth.example.com/v2/4817' })"}, {"", "auth.js", "jwt.verify(token, 'your-256-bit-secret')"},
		{"", "auth.js", "const h = crypto.createHmac('sha256', secret).update('body-4817-of-the-text')"}, {"", "auth.js", "jwt.sign(payload, fs.readFileSync('keys/private-4817.pem'))"},
		{"", "config.yml", "password:\n  required: true"}, {"", "config.yml", "db:\n  password:\n  user: Zeytin-4817"}, {"", "config.yml", "password:\nuser4817:\n  a: b"}, {"", "config.yml", "password:\n  *default-password-4817"}, {"", "config.yml", "token:\n  - a4817"},
		{"", "config.yml", "password:\n  ${DB_PASSWORD_4817}"}, {"", "config.yml", "secret:\n  &anchor4817\n  a: b"}, {"", "openapi.yml", "password:\n  $ref: '#/components/schemas/Password4817'"}, {"", "a.py", "if password:\n    check4817()"}, {"", "a.py", "class Token:\n    Kind4817"},
		{"", "README.md", "- **Password:** the password of the user, 8 to 64 characters"}, {"", "README.md", "- **Password:** required"}, {"", "README.md", "- **Token:** `string`"}, {"", "README.md", "- **Token:** `config.auth.current`"}, {"", "README.md", "**Password:** see [the docs](https://example.com/4817)"},
		{"", "index.html", "<p>Password: </p>"}, {"", "index.html", "<label>Password:</label> <input name=\"pw4817\">"}, {"", "index.html", "<b>Password:</b> {{ user.password4817 }}"}, {"", "index.html", "<p>Password: <%= pw4817 %></p>"}, {"", "a.jsx", "<p>Password: {this.state.pw4817}</p>"},
		{"", "nginx.conf", "proxy_set_header Authorization $http_authorization;"}, {"", "nginx.conf", "proxy_set_header Authorization \"\";"}, {"", "nginx.conf", "proxy_set_header Authorization \"Bearer $token_4817\";"}, {"", "nginx.conf", "proxy_set_header X-Forwarded-Proto https;"},
		{"", "nginx.conf", "proxy_set_header X-Request-Id 48174817-req;"}, {"", "nginx.conf", "proxy_pass_header Authorization;"}, {"", "nginx.conf", "add_header Access-Control-Allow-Headers \"Authorization, X-Api-Key, X-Token-4817\";"},
		{"", "httpd.conf", "RequestHeader unset Authorization"}, {"", "httpd.conf", "RequestHeader set Authorization \"Bearer %{TOKEN_4817}e\""}, {"", "Caddyfile", "header_up Authorization {http.request.header.X-Token4817}"}, {"", "haproxy.cfg", "http-request set-header Authorization %[req.hdr(X-Token4817)]"},
		{"", "export.rake", "file.puts(\"Header set Set-Cookie '_osm_totp_token=#{token}; domain=#{Settings.totp_domain4817}; path=/'\")"}, {"", "a.js", "res.setHeader('Set-Cookie', 'sid=' + sid + '; domain=${settings.cookieDomain4817}')"},
		{"", "index.js", "const sequelize = new Sequelize(\n  config.database,\n  config.username4817,\n  config.password4817,\n  config\n);"}, {"", "6-sequelize-migration.md", "const sequelize = new Sequelize(\"database\", \"username\", \"password\", {"},
		{"", "keysource_test.go", "package a\n\nvar a = credentials.NewStaticCredentialsProvider(\"test-id\", \"test-secret\", \"test-token\")"}, {"", "S3Clients.java", "class A { Object a = AwsBasicCredentials.create(cfg.getAccessKey(), cfg.getSecretKey4817()); }"},
		{"", "sidekiq.rb", "a = Aws::Credentials.new(ENV.fetch('AWS_ACCESS_KEY_ID'), ENV.fetch('SIDEKIQ_AWS_SECRET_ACCESS_KEY_4817'))"},
		// A name for a test, a character, a workflow's value and what they are called (terraform-provider-aws, etherpad-lite).
		{"", "a_test.go", "package a\n\nvar a = testAccSourceCredentialConfig_basicAuth(token, \"user4817\")"}, {"", "webaccess.ts", "await agent.get('/admin-auth/').auth('admin', '\\ufffd').expect(401);"},
		{"", "docker-compose.yml", `test: ["CMD-SHELL", "curl -u admin:$$OPENSEARCH_INITIAL_ADMIN_PASSWORD --silent --fail http://localhost:9200"]`}, {"", "get-n8n.sh", `curl -s -o /dev/null --max-time 5 -u "${TELEMETRY_WRITE_KEY}:" "$url"`},
		{"", "a.sh", `curl -s -u "%system.teamcity.auth.userId%:%system.teamcity.auth.password%" "$url"`}, {"", "a.yaml", `run: curl -f -u river:"${{ secrets.RIVERPRO_GO_MOD_CREDENTIAL }}" https://example.com`},
		// A mark-up's sign that is no end of the name (requests, monica, n8n, mariadb-connector-nodejs, typescript-starter).
		{"", "advanced.rst", "implementations in ``requests.auth``: :class:`HTTPBasicAuth <requests.auth.HTTPBasicAuth>` and"}, {"", "tasks.md", "count `SignIn` with `method: password`: `refused` in `fail()`"},
		{"", "a.ts", "const a = `<li>${b}${c ? ` — needs <code>${d}</code> credential` : ' — needs parameters'}</li>`"}, {"", "a.js", "const MALICIOUS = { \"secret` = 'PWNED-BY-KEY-4817', `name\": 'ignored' };"},
		{"", "SKILL.md", "- `nestjs-auth`: `@nestjs/authentication` and `@nestjs/authorization`."},
		{"", "index.html", "<code>API_KEY=<your key></code>"}, {"", "index.html", "<code>API_KEY=your-api-key</code>"},
	})
}

// A word in such a place is hidden there and known nowhere else, as under a
// password's name: warehouse has "pypi-" in all of its code.
func TestWordInAPlace(t *testing.T) {
	for _, tc := range [][2]string{
		{`headers["Authorization"] = _basic_auth("__token__", "pypi-")`, "pypi-"}, {`req.AddBasicAuth(token, "x-oauth-basic")`, "x-oauth-basic"}, {`agent.auth("client", "invalid")`, "invalid"},
		{`auth = HTTPDigestAuth("user", "wrongpass")`, "wrongpass"},
	} {
		e, _ := newEngine(t, Config{})
		if res, err := e.RedactFile("a_test.py", tc[0]+"\n", ProfileDefault, fromFile); err != nil || strings.Contains(res.Text, `"`+tc[1]) || len(e.KnownHits("so "+tc[1]+"is it, "+tc[1]+" too")) > 0 {
			t.Errorf("%s: %q %v", tc[0], res.Text, err)
		}
	}
}

// A file that holds a secret alone says by its name what it is: Docker's and
// Kubernetes' secrets, Ansible's password.
func TestFileThatIsASecret(t *testing.T) {
	random, chosen := testkit.Entropy(32, 9202), "Zeytin"+"-Kapi-"+"4817"
	for _, name := range []string{"secrets/db_password.txt", "secrets/db_password", "db-password", ".vault_pass.txt", "ansible/.vault-password", "MYSQL_ROOT_PASSWORD", "password.txt",
		"secrets/db_sifresi.txt", "secrets/db_şifresi", "mot-de-passe.txt"} {
		for _, pw := range []string{random, chosen} {
			for _, format := range []string{"PW", "PW\n", "PW\r\n", "PW\n\n"} {
				if text := projected(t, name, strings.Replace(format, "PW", pw, 1)); strings.Contains(text, pw) || strings.TrimLeft(strings.Replace(format, "PW", "", 1), "\r\n") != "" || !strings.HasSuffix(text, strings.Replace(format, "PW", "", 1)) {
					t.Errorf("%s: %q", name, text)
				}
			}
		}
	}
	for _, name := range []string{"secrets/api_key", "api-key.txt", "run/secrets/jwt_secret", ".github_token", "token", "secrets/api_anahtari"} {
		if text := projected(t, name, random+"\n"); strings.Contains(text, random) {
			t.Errorf("%s: %q", name, text)
		}
	}
	// AWS' session tokens and Azure's refresh tokens have some thousand characters.
	long := ""
	for i := range uint64(20) {
		long += testkit.Entropy(60, 9210+i)
	}
	for _, name := range []string{"secrets/aws_session_token", ".refresh_token", "api-key.txt"} {
		if text := projected(t, name, long+"\n"); strings.Contains(text, long[:60]) || strings.Contains(text, long[1140:]) {
			t.Errorf("%s: %.200q", name, text)
		}
	}
	for _, tc := range [][2]string{
		{"config/credentials.yml.enc", long[:640] + "--" + testkit.Entropy(16, 9240) + "--" + testkit.Entropy(22, 9241) + "==\n"}, // TheOdinProject/theodinproject
		{"token.css", strings.Repeat(".token.comment,.token.prolog{color:gray}", 30) + "\n"},
		{"version.txt", "Zeytin-4817\n"}, {".node-version", "v22.4.817\n"}, {"db_user.txt", "Zeytin-4817\n"}, {"password.txt", "********\n"}, {"db_password.txt", "${DB_PASSWORD_4817}\n"}, {"password.txt", "\n"},
		{"passwords.txt", "sunshine4817\nZeytin4817\n"}, {"password.md", "# Password 4817\n"}, {"token", "string\n"}, {"api_key.txt", "your-api-key\n"},
		{"db_kullanici.txt", "Zeytin-4817\n"}, {"sifre.txt", "parola\n"},
	} {
		if text := projected(t, tc[0], tc[1]); text != tc[1] {
			t.Errorf("%s: %q became %q", tc[0], tc[1], text)
		}
	}
}

// A server reads a name and a password from each line of its list of logins. With one
// marker for the line, memcached -Y said "malformed entry. Should be 'user:password'".
func TestLoginsInAFile(t *testing.T) {
	pw, other := testkit.Entropy(14, 71), testkit.Word(72)+"4817"
	for _, name := range []string{"auth.txt", ".htpasswd", "conf/squid_passwd", "secrets/credentials", "basic-auth"} {
		for _, format := range []string{"bench:PW\n", "bench:PW", "# who may ask\r\nbench:PW\r\nweb.admin@shop:OTHER\r\n", "bench:realm:PW\n"} {
			text := strings.NewReplacer("PW", pw, "OTHER", other).Replace(format)
			want := strings.NewReplacer("realm:PW", "PW", "OTHER", "PW").Replace(format)
			if got := marker.Pattern.ReplaceAllString(projected(t, name, text), "PW"); got != want {
				t.Errorf("%s: %q became %q", name, text, got)
			}
			e, _ := newEngine(t, Config{})
			for _, f := range allOf(e, name, text) {
				if v := strings.TrimPrefix(f.Value, "realm:"); v != pw && v != other {
					t.Errorf("%s: %q has %q for a secret", name, text, f.Value)
				}
			}
		}
	}
	// The whole line is the secret by another name, and by what stands before the colon.
	for name, text := range map[string]string{"db_password.txt": "bench:" + pw + "\n", "auth.txt": testkit.Entropy(24, 73) + ":" + pw + "\n"} {
		if got := projected(t, name, text); marker.Pattern.ReplaceAllString(got, "") != "\n" {
			t.Errorf("%s: %q became %q", name, text, got)
		}
	}
	for name, text := range map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\napp:x:1000:1000::/home/app:/bin/sh\n",
		"t/authfile": "foo:bar\nbaaaz:quux\n", // memcached/memcached, whose tests log in with them
		"auth.go":    "package auth\n",
	} {
		if got := projected(t, name, text); got != text {
			t.Errorf("%s: %q became %q", name, text, got)
		}
	}
}

// allOf is ScanFile for a file of which all is new.
func allOf(e *Engine, name, text string) []Finding {
	return e.ScanFile(name, text, [][2]int{{0, len(text)}}, ProfileDefault)
}

// Git's output has the lines of such a file, of today or of an old version, and a
// push the lines that are new in it. They are read as the file is.
func TestLineOfAFileThatIsASecret(t *testing.T) {
	o := store.Origin{Source: store.SourceFile, Ref: "git"}
	for _, name := range []string{"secrets/db_password.txt", "secrets/db_password", "ansible/.vault-password", "MYSQL_ROOT_PASSWORD", "password.txt", "secrets/db_şifresi.txt"} {
		for _, pw := range []string{testkit.Entropy(32, 9205), "Zeytin" + "-Kapi-" + "4817", "sunshine"} {
			text := pw + "\n\n"
			e, st := newEngine(t, Config{})
			if cuts, err := e.RedactShown(name, text, [][2]int{{len(pw) + 1, len(pw) + 1}}, ProfileDefault, o); err != nil || len(cuts) != 0 {
				t.Errorf("%s, a blank line of it: %v, %v", name, cuts, err)
			} else if _, ok := st.Find(pw); ok {
				t.Errorf("%s: a value that nobody sees is known", name)
			}
			cuts, err := e.RedactShown(name, text, [][2]int{{0, len(pw)}}, ProfileDefault, o)
			if err != nil || len(cuts) != 1 || cuts[0].Start != 0 || cuts[0].End != len(pw) || strings.Contains(cuts[0].By, pw) {
				t.Errorf("%s in git's output: %v, %v", name, cuts, err)
			}
			fs := allOf(e, name, pw+"\n")
			if !slices.ContainsFunc(fs, func(f Finding) bool { return f.Value == pw && f.Type.Valid() }) {
				t.Errorf("%s in a push: %v", name, fs)
			}
			if en, ok := st.Find(pw); !ok || Matched(en) != (pw != "sunshine") { // a word stays one elsewhere
				t.Errorf("%s: %+v", name, en)
			}
			if fs := allOf(e, name, cuts[0].By+"\n"); len(fs) != 0 {
				t.Errorf("%s with its marker, in a push: %v", name, fs)
			}
		}
	}
	// One line that is new in a longer file isn't all that it holds.
	for name, line := range map[string]string{
		"password-reset.blade.php": "@endcomponent", "emails/verify_token.php": "@section('content')", "docs/password.md": "validations.",
		"two_factor_token.yml": "duo_api:", "reset-password.html": "</section>", "version.txt": "Zeytin-4817", "token": "string",
	} {
		e, _ := newEngine(t, Config{})
		if fs := allOf(e, name, line+"\n"); len(fs) != 0 {
			t.Errorf("%s, one new line: %v", name, fs)
		}
	}
}

// The password that curl gets with its user is a value of its own: a log has it
// without the user.
func TestPasswordOfCurl(t *testing.T) {
	random, chosen := testkit.Entropy(12, 9203), "Zeytin"+"-Kapi-"+"4817"
	headers := strings.Repeat("  -H 'Accept: a/b' \\\n", 12) // gitleaks reads five lines
	// One in sixty begins with an x, and gitleaks took each of these for none.
	for _, pw := range []string{random, chosen, "x" + random, "pass" + random, "test-" + random, "token" + random, "pwd" + random, "changeme" + random, "*" + random} {
		for _, text := range []string{
			"curl -u admin:PW https://api.shop.com/", "curl -u 'admin:PW' https://api.shop.com/", `curl --user "admin:PW" https://api.shop.com/`, "curl --user=admin:PW https://api.shop.com/", `curl -u admin:"PW" https://api.shop.com/`,
			"curl -s \\\n  -u admin:PW \\\n  https://api.shop.com/", "curl -s \\\n" + headers + "  -u admin:PW \\\n  https://api.shop.com/", "curl -s ^\r\n" + strings.ReplaceAll(headers, "\\\n", "^\r\n") + "  -u admin:PW ^\r\n  https://api.shop.com/",
		} {
			if pw[0] == '*' && !strings.Contains(text, "PW'") && !strings.Contains(text, `PW"`) {
				continue // the shell's own sign
			}
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile("run.sh", strings.ReplaceAll(text, "PW", pw)+"\n", ProfileDefault, fromFile)
			if err != nil || strings.Contains(res.Text, pw) || !strings.Contains(res.Text, "admin:") {
				t.Errorf("%q: %q %v", text, res.Text, err)
			}
			if len(e.KnownHits("login failed with "+pw)) == 0 {
				t.Errorf("%q: the password is unknown in a log", text)
			}
		}
	}
	// A key with no password behind it is known without its colon.
	key := testkit.Entropy(32, 9204)
	for _, text := range []string{"curl -u KEY: https://api.shop.com/", "curl \\\n" + headers + "  -u KEY: https://api.shop.com/", `curl "https://api.shop.com/?a=1&b=2" -u KEY:`, "curl -d 'a;b|c' -u 'KEY:' https://api.shop.com/", "curl https://api.shop.com/it's -u KEY:"} {
		e, _ := newEngine(t, Config{})
		if res, err := e.RedactFile("run.sh", strings.ReplaceAll(text, "KEY", key)+"\n", ProfileDefault, fromFile); err != nil || strings.Contains(res.Text, key) || len(e.KnownHits("key "+key+" was used")) == 0 {
			t.Errorf("a key as the user: %q %v", res.Text, err)
		}
	}
	// So is one with a password behind it, or with what a service wants to see
	// there, and the password (Twilio's token behind the account's number).
	pw := testkit.Entropy(14, 9205)
	for _, text := range []string{"curl -u KEY:x-oauth-basic https://api.shop.com/", "curl -u KEY:X https://api.shop.com/", "curl -u 'KEY:x' https://api.shop.com/", "curl -u KEY:PW https://api.shop.com/",
		"curl -u 'KEY:PW' https://api.shop.com/", `curl https://api.shop.com/ -u "KEY:PW"`, `curl -X POST --user "{KEY}":"PW" https://api.shop.com/`} {
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile("run.sh", strings.NewReplacer("KEY", key, "PW", pw).Replace(text)+"\n", ProfileDefault, fromFile)
		if err != nil || strings.Contains(res.Text, key) || strings.Contains(res.Text, pw) || strings.Count(res.Text, `"`) != strings.Count(text, `"`) {
			t.Errorf("%q: %q %v", text, res.Text, err)
		}
		if len(e.KnownHits("key "+key+" was used")) == 0 || strings.Contains(text, "PW") && len(e.KnownHits("login failed with "+pw)) == 0 {
			t.Errorf("%q: the key or the password is unknown in a log", text)
		}
	}
	// What everybody writes there is no known value.
	for _, text := range []string{"curl -u admin:x-oauth-basic https://x.example/", "curl -u admin:password https://x.example/", "curl -u user:pass https://x.example/", "curl -u 'user:xxxx' https://x.example/", `curl -u "user:token" https://x.example/`, "curl -u user:changeme https://x.example/", "curl -u admin:sunshine https://x.example/", "curl -u $USER:$PASS4817 https://x.example/", "curl -u admin: https://x.example/"} {
		e, _ := newEngine(t, Config{})
		if _, err := e.RedactFile("run.sh", text+"\n", ProfileDefault, fromFile); err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{"admin", "user", "password", "pass", "sunshine", "$PASS4817", "x-oauth-basic", "xxxx", "token", "changeme"} {
			if len(e.KnownHits("the "+w+" of it")) > 0 {
				t.Errorf("%q: %q is a known value", text, w)
			}
		}
	}
}
