package detect

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Behaviour suite for passwords: key/value syntaxes, key names, values,
// prose, hashes, JSON key context and the taint sweep. The case type and
// runner are in behavior_token_test.go.

// pwValue is a 14-character password without a recognizable shape.
func pwValue(seed uint64) string { return "Vq7" + testkit.Entropy(11, 40+seed) }

func TestBehaviorPwSyntax(t *testing.T) {
	v := pwValue(1)
	b64v := base64.StdEncoding.EncodeToString([]byte(v))
	r := func(name, text string) tokCase { return tokRedact(name, text, v, marker.Password) }
	tokRun(t, []tokCase{
		// Environment and shell.
		r("env", "PASSWORD="+v),
		r("env double quoted", `DB_PASSWORD="`+v+`"`),
		r("env single quoted", `DB_PASSWORD='`+v+`'`),
		r("env with CRLF", "DB_PASSWORD="+v+"\r\nNEXT=1").keeping("NEXT=1"),
		r("shell export", "export DB_PASSWORD="+v),
		r("shell inline variable", "PGPASSWORD="+v+" psql -h db.example.com -U app").keeping(" psql -h"),
		r("commented-out line", "# DB_PASSWORD="+v),

		// Config formats.
		r("yaml", "password: "+v),
		r("yaml nested", "database:\n  user: app\n  password: "+v+"\n").keeping("user: app"),
		r("yaml single quoted", `  password: '`+v+`'`),
		r("yaml block scalar", "password: |\n  "+v+"\n").gapped(testkit.Leak),
		r("yaml flow mapping", "db: {user: app, password: "+v+"}\n").keeping("{user: app, password: ", "}\n"),
		r("yaml flow mapping in a flow sequence", "dbs: [{user: app, password: "+v+"}]\n").keeping("}]\n"),
		r("yaml flow mapping without spaces", "db: {user: app,password:"+v+"}"),
		tokKeep("flow mapping whose value is code", "opts = {password:creds[0]}"),
		r("colon without a space", "password:"+v),
		r("json document", `{"user":"app","password":"`+v+`"}`).keeping(`"user":"app"`),
		r("json fragment", `  "password": "`+v+`",`),
		r("ini", "[client]\nuser = app\npassword = "+v+"\n").keeping("user = app"),
		r("toml", "[database]\npassword = \""+v+"\"\n"),
		r("xml attribute", `<dataSource user="app" password="`+v+`"/>`).keeping(`user="app"`),
		// Maven settings.xml, Tomcat, .NET configs.
		r("xml element", "<server>\n  <username>app</username>\n  <password>"+v+"</password>\n</server>").keeping("<username>app</username>"),
		r("xml element with CDATA", "<password><![CDATA["+v+"]]></password>"),
		r("xml element with an attribute and a namespace", `<m:password encrypted="false">`+v+`</m:password>`),
		tokKeep("xml element with a placeholder", "<password>${env.REPO_PASSWORD}</password>"),
		tokKeep("xml element that is no secret", "<key>NSAppTransportSecurity</key><description>the password policy</description>"),
		r("java properties", "spring.datasource.password="+v),
		r("java properties with a colon", "db.password: "+v),
		// Legal .properties syntax, rare in practice.
		r("java properties with a space", "db.password "+v).gapped(testkit.Leak),
		r("pypirc", "[pypi]\nusername = __token__\npassword = "+v),
		tokRedact("npmrc base64 password", "//registry.example.com/:_password="+b64v, b64v, marker.Password),

		// Source code.
		r("php array", `'password' => '`+v+`',`),
		r("php variable", `$db_password = '`+v+`';`),
		// WordPress wp-config.php.
		r("php define", `define('DB_PASSWORD', '`+v+`');`).gapped(testkit.Leak),
		r("python assignment", `password = "`+v+`"`),
		r("python keyword argument", `conn = connect(host="db", user="app", password="`+v+`")`).keeping(`user="app"`),
		r("python dict", `cfg = {"user": "app", "password": "`+v+`"}`),
		r("python repr", "{'user': 'app', 'password': '"+v+"'}"),
		r("python typed assignment", `password: str = "`+v+`"`).gapped(testkit.Leak),
		r("js const", `const password = "`+v+`";`),
		r("js object literal", `{ user: "app", password: "`+v+`" }`),
		r("js template literal", "const password = `"+v+"`;"),
		r("typescript typed const", `const password: string = "`+v+`";`).gapped(testkit.Leak),
		r("go short declaration", `password := "`+v+`"`),
		r("go struct field", `	Password: "`+v+`",`),
		r("go typed const", `const dbPassword string = "`+v+`"`).gapped(testkit.Leak),
		r("java field", `private String password = "`+v+`";`),
		r("ruby hash rocket", `:password => '`+v+`'`),
		r("rust typed let", `let password: &str = "`+v+`";`).gapped(testkit.Leak),

		// SQL.
		r("postgres alter user", "ALTER USER app WITH PASSWORD '"+v+"';").gapped(testkit.Leak),
		r("mysql set password", "SET PASSWORD FOR 'app'@'%' = '"+v+"';").gapped(testkit.Leak),
		// The column name is far from the value.
		r("sql insert", "INSERT INTO users (name, password) VALUES ('app', '"+v+"');").gapped(testkit.Leak),

		// Containers and infrastructure.
		r("docker run -e", "docker run -e MYSQL_ROOT_PASSWORD="+v+" mysql:8").keeping(" mysql:8"),
		r("docker run --env", "docker run --env DB_PASS="+v+" app"),
		r("dockerfile ENV with equals", "ENV DB_PASSWORD="+v),
		r("dockerfile ENV with a space", "ENV DB_PASSWORD "+v).gapped(testkit.Leak),
		r("compose environment list", "    environment:\n      - POSTGRES_PASSWORD="+v),
		r("compose environment map", "    environment:\n      POSTGRES_PASSWORD: "+v),
		r("kubernetes stringData", "kind: Secret\nstringData:\n  password: "+v),
		tokRedact("kubernetes data in base64", "kind: Secret\ndata:\n  password: "+b64v, b64v, marker.Password).gapped(testkit.Wrong),
		// The name and the value are on two lines.
		r("kubernetes env name and value", "env:\n  - name: DB_PASSWORD\n    value: "+v),
		r("kubernetes env name and quoted value", "env:\n  - name: DB_PASSWORD\n    value: \""+v+"\""),
		r("helm --set", "helm install db chart --set auth.password="+v),
		r("terraform attribute", `  password = "`+v+`"`),
		r("terraform tfvars", `db_password = "`+v+`"`),
		r("terraform variable default", "variable \"db_password\" {\n  default = \""+v+"\"\n}").gapped(testkit.Leak),
		r("ansible become pass", "ansible_become_pass: "+v),
		r("ansible extra vars", `ansible-playbook site.yml -e "ansible_password=`+v+`"`),

		// Command lines.
		r("flag with equals", "mytool login --user app --password="+v),
		r("flag with a space", "mytool login --user app --password "+v).gapped(testkit.Leak),
		r("flag with a quoted value", "mytool login --password '"+v+"'").gapped(testkit.Leak),
		// Debatable: -p is a password for docker login and a port for ssh.
		r("docker login -p", "docker login -u app -p "+v+" registry.example.com").gapped(testkit.Leak),
		r("mongosh -p", "mongosh -u app -p "+v).gapped(testkit.Leak),
		r("curl -u", "curl -u app:"+v+" https://api.example.com/x").keeping("https://api.example.com/x").gapped(testkit.Wrong),
		r("curl --user", "curl --user app:"+v+" https://api.example.com/x").gapped(testkit.Wrong),
		r("wget --password", "wget --user=app --password="+v+" https://example.com/f"),
		r("htpasswd -b", "htpasswd -b /etc/nginx/.htpasswd app "+v).gapped(testkit.Leak),
		r("sshpass -p", "sshpass -p "+v+" ssh app@example.com"),
		r("redis-cli -a", "redis-cli -a "+v+" ping").gapped(testkit.Leak),
		r("ldapsearch -w", "ldapsearch -D cn=admin,dc=example,dc=com -w "+v+" -b dc=example").gapped(testkit.Leak),
		r("openssl passin", "openssl rsa -in key.pem -passin pass:"+v),
		r("smbclient user%password", "smbclient //files/share -U app%"+v).gapped(testkit.Leak),
		r("zip -P", "zip -P "+v+" out.zip notes.txt").gapped(testkit.Leak),
		// Nothing names the value as a password.
		r("piped to password-stdin", "echo "+v+" | docker login -u app --password-stdin").gapped(testkit.Leak),

		// Wire formats and logs.
		r("form body", "username=app&password="+v+"&remember=1").keeping("&remember=1"),
		r("url query", "https://example.com/login?user=app&password="+v),
		r("ado connection string", "Server=db.example.com;Database=app;User Id=sa;Password="+v+";Encrypt=true").keeping(";Encrypt=true"),
		r("jdbc url", "jdbc:mysql://db.example.com:3306/app?user=app&password="+v),
		r("libpq keywords", "host=db.example.com user=app password="+v+" dbname=app").keeping(" dbname=app"),
		r("logfmt", `level=info msg="login ok" user=app password=`+v),
		r("log line with commas", "DEBUG auth: user=app, password="+v+", attempt=2").keeping(", attempt=2"),
		r("mail with labels", "Username: app\nPassword: "+v),
		r("space before the colon", "PASSWORD : "+v),
		r("tabs around the equals sign", "password\t=\t"+v),

		// Tables: the header names the column.
		r("markdown table", "| user | password |\n|------|----------|\n| app  | "+v+" |").gapped(testkit.Leak),
		r("csv", "user,password\napp,"+v+"\n").gapped(testkit.Leak),

		// Network gear and installers: keyword, space, value.
		r("cisco username password", "username admin password "+v).gapped(testkit.Leak),
		r("cisco enable password", "enable password "+v).gapped(testkit.Leak),
		r("kickstart rootpw", "rootpw --plaintext "+v).gapped(testkit.Leak),
	})
}

// pwKeyGaps marks the key-name cases the engine doesn't meet, by subtest name.
var pwKeyGaps = map[string]testkit.Gap{
	"text/pw":                        testkit.Leak,
	"json/pw":                        testkit.Leak,
	"text/pswd":                      testkit.Leak,
	"json/pswd":                      testkit.Leak,
	"text/passcode":                  testkit.Leak,
	"json/passcode":                  testkit.Leak,
	"text/password1":                 testkit.Leak,
	"json/password1":                 testkit.Leak,
	"text/password_confirmation":     testkit.Leak,
	"json/password_confirmation":     testkit.Leak,
	"text/DB_PASSWORD_PROD":          testkit.Leak,
	"json/DB_PASSWORD_PROD":          testkit.Leak,
	"text/PASSWORD_STAGING":          testkit.Leak,
	"json/PASSWORD_STAGING":          testkit.Leak,
	"text/API_KEY_PROD":              testkit.Leak,
	"json/API_KEY_PROD":              testkit.Leak,
	"text/hmac_key":                  testkit.Leak,
	"json/hmac_key":                  testkit.Leak,
	"text/aes_key":                   testkit.Leak,
	"json/aes_key":                   testkit.Leak,
	"text/DOCKER_AUTH_CONFIG":        testkit.Leak,
	"json/DOCKER_AUTH_CONFIG":        testkit.Leak,
	"text/JSESSIONID":                testkit.Leak,
	"json/JSESSIONID":                testkit.Leak,
	"text/bearer":                    testkit.Leak,
	"json/bearer":                    testkit.Leak,
	"text/key":                       testkit.Leak,
	"json/key":                       testkit.Leak,
	"text/auth=kerberos-with-ldap":   testkit.FalsePositive,
	"json/auth=kerberos-with-ldap":   testkit.FalsePositive,
	"text/token=cancellation-source": testkit.FalsePositive,
	"json/token=cancellation-source": testkit.FalsePositive,
	"text/secret=wildcard-tls-cert":  testkit.FalsePositive,
	"json/secret=wildcard-tls-cert":  testkit.FalsePositive,
}

// Key names, as "key: value" text and as a JSON member (RedactField).
func TestBehaviorPwKeyNames(t *testing.T) {
	v := pwValue(2)
	secret := []struct {
		key string
		typ marker.Type
	}{
		{"password", marker.Password}, {"PASSWORD", marker.Password}, {"Password", marker.Password},
		{"passwd", marker.Password}, {"passphrase", marker.Password}, {"pwd", marker.Password},
		{"pass", marker.Password}, {"db_pass", marker.Password}, {"DB_PASSWORD", marker.Password},
		{"dbPassword", marker.Password}, {"MYSQL_ROOT_PASSWORD", marker.Password},
		{"user-password", marker.Password}, {"admin.password", marker.Password},
		{"smtp_passwd", marker.Password}, {"keystorePassword", marker.Password},
		{"ssl_key_passphrase", marker.Password}, {"old_password", marker.Password},
		{"token", marker.Token}, {"TOKEN", marker.Token}, {"access_token", marker.Token},
		{"refresh_token", marker.Token}, {"id_token", marker.Token}, {"authToken", marker.Token},
		{"csrf_token", marker.Token}, {"auth", marker.Token}, {"NPM_AUTH", marker.Token},
		{"session_id", marker.Token}, {"sessionId", marker.Token}, {"sessionid", marker.Token},
		{"device_code", marker.Token}, {"deviceCode", marker.Token},
		{"secret", marker.APIKey}, {"client_secret", marker.APIKey}, {"clientSecret", marker.APIKey},
		{"jwt_secret", marker.APIKey}, {"webhook_secret", marker.APIKey},
		{"api_key", marker.APIKey}, {"apiKey", marker.APIKey}, {"apikey", marker.APIKey},
		{"API-KEY", marker.APIKey}, {"x-api-key", marker.APIKey}, {"access_key", marker.APIKey},
		{"secret_key", marker.APIKey}, {"secretAccessKey", marker.APIKey}, {"auth_key", marker.APIKey},
		{"signing_key", marker.APIKey}, {"encryption_key", marker.APIKey}, {"master_key", marker.APIKey},
		{"license_key", marker.APIKey}, {"credentials", marker.APIKey},
		{"private_key", marker.PrivateKey}, {"preshared_key", marker.PrivateKey},

		// Names the engine may not know. A careful reader takes each for
		// a secret.
		{"pw", marker.Password}, {"pswd", marker.Password}, {"passcode", marker.Password},
		{"password1", marker.Password}, {"password_confirmation", marker.Password},
		{"DB_PASSWORD_PROD", marker.Password}, {"PASSWORD_STAGING", marker.Password},
		{"API_KEY_PROD", marker.APIKey}, {"SECRET_KEY_BASE", marker.APIKey},
		{"APP_KEY", marker.APIKey}, {"hmac_key", marker.APIKey}, {"aes_key", marker.APIKey},
		{"DOCKER_AUTH_CONFIG", marker.Token}, {"JSESSIONID", marker.Token}, {"bearer", marker.Token},
		// Debatable: a bare "key" names a secret as often as a map key.
		{"key", marker.APIKey},
	}
	// Near misses: the name looks like a secret's, the value is not one.
	benign := [][2]string{
		{"pass_through", "enabled-for-all"}, {"passenger", "alice-smith-42"}, {"keyboard", "qwerty-us-intl"},
		{"monkey", "capuchin-7b-zoo"}, {"author", "alice-smith-42"}, {"tokenizer", "cl100k_base_v2"},
		{"secretary", "alice-smith-42"}, {"primary_key", "customer_uuid"}, {"foreign_key", "order_customer_id"},
		{"sort_key", "created_at_desc"}, {"partition_key", "tenant_region_id"}, {"cache_key", tokHex("cache", 32)},
		{"key_id", "9f8a7b6c5d4e"}, {"kms_key_id", "alias/prod-main-2024"}, {"public_key_path", "/etc/ssl/app/pub.pem"},
		{"ssh_key_path", "/home/dev/.ssh/id_ed25519"}, {"key_name", "deploy-key-2024"},
		{"password_hint", "first-pet-name"}, {"password_min_length", "12"}, {"password_policy", "min12-upper-digit"},
		{"passwordless", "magic-link-email"}, {"PASSWORD_FILE", "/run/secrets/db_main"},
		{"token_count", "4096"}, {"max_tokens", "4096"}, {"tokens_per_minute", "90000"},
		{"token_type", "Bearer"}, {"token_endpoint", "https://login.example.com/oauth2/v2"},
		{"secret_name", "db-main-prod-2024"}, {"secret_santa", "alice-draws-bob-7"},
		{"hockey", "bruins-2011-cup"}, {"turkey", "roast-15lb-oven"}, {"surpass", "expectations-2024"},
		{"oauth", "enabled-pkce-s256"}, {"auth_method", "certificate-x509"}, {"auth_type", "oauth2-client-cred"},
		{"session_timeout", "3600s-rolling"},
		// The key is a secret's name, the value a mode or a reference.
		{"auth", "kerberos-with-ldap"}, {"credentials", "same-origin"}, {"credentials", "include"},
		{"token", "cancellation-source"}, {"secret", "wildcard-tls-cert"},
	}

	used := map[string]bool{}
	run := func(c tokCase) {
		if used[c.name] {
			t.Fatalf("test bug: two cases named %q", c.name)
		}
		used[c.name] = true
		c.gap = pwKeyGaps[c.name]
		t.Run(c.name, func(t *testing.T) { tokCheck(t, c) })
	}
	for _, k := range secret {
		run(tokRedact("text/"+k.key, k.key+": "+v, v, k.typ))
		run(tokRedact("json/"+k.key, testkit.Stringify(jsontree.Obj(k.key, v)), v, k.typ))
	}
	for _, k := range benign {
		run(tokKeep("text/"+k[0]+"="+k[1], k[0]+": "+k[1]))
		run(tokKeep("json/"+k[0]+"="+k[1], testkit.Stringify(jsontree.Obj(k[0], k[1]))))
	}
	// Secret-heavy sources know more names.
	for _, key := range []string{"DB_PASSWORD_PROD", "SECRET_KEY_BASE", "APP_KEY", "DOCKER_AUTH_CONFIG"} {
		run(tokRedact("heavy/"+key, key+"="+v, v, "").heavy())
	}
	for name := range pwKeyGaps {
		if !used[name] {
			t.Errorf("gap mark %q names no case", name)
		}
	}
}

func TestBehaviorPwValues(t *testing.T) {
	e := testkit.Entropy
	a, b := e(10, 61), e(10, 62)
	words := e(6, 63) + " " + e(6, 64) + " " + e(6, 65)
	uni := "pä" + e(6, 66) + "ßö"
	cjk := "密码" + e(6, 67)
	withWord := "My" + "Pass" + "word" + e(4, 68)
	withSecret := "Super" + "Secret" + e(4, 69)
	exact := func(name, text, secret string) tokCase { return tokRedact(name, text, secret, marker.Password) }
	cases := []tokCase{
		// Length. Debatable below four characters: `pass: 1` and `auth: on`
		// are flags, but a three-character value under "password" is a password.
		exact("one character", "password: z", "z").gapped(testkit.Leak),
		exact("two characters", "password: zq", "zq").gapped(testkit.Leak),
		exact("three characters", "password: zq7", "zq7").gapped(testkit.Leak),
		tokKeep("flag digit under pass", "pass: 1"),
		tokKeep("switch word under auth", "auth: on"),
		exact("four digits", "password: 4831", "4831"),
		exact("four characters", "password: zq7w", "zq7w"),
		exact("eight digits", "password: 83917264", "83917264"),
		exact("a common word", "password: sunshine", "sunshine"),

		// Real passwords hold the words the placeholder filter looks for.
		exact("value holding the word password", `password = "`+withWord+`"`, withWord).gapped(testkit.Leak),
		exact("value holding the word secret", `password = "`+withSecret+`"`, withSecret).gapped(testkit.Leak),
		// The literal word is a placeholder as often as a password, and
		// guessable either way.
		tokKeep("the word password as the value", "password: password"),
		tokKeep("the word secret as the value", "DB_PASSWORD=secret"),
		// Debatable: a default that is sometimes left in production.
		tokKeep("changeme", "password: changeme").gapped(testkit.FalsePositive),

		// Spaces and quotes.
		exact("quoted passphrase with spaces", `password: "`+words+`"`, words),
		exact("unquoted passphrase with spaces", "password: "+words, words).gapped(testkit.Leak),
		tokRedact("escaped double quote inside", `password = "`+a+`\"`+b+`"`, b, ""),
		exact("single quote inside double quotes", `password: "`+a+`'`+b+`"`, a+"'"+b),
		tokRedact("yaml doubled single quote inside", `password: '`+a+`''`+b+`'`, b, "").gapped(testkit.Leak),

		// Characters.
		exact("unicode letters", "password: "+uni, uni),
		exact("CJK", "password: "+cjk, cjk),
		tokRedact("ampersand in a bare value", "DB_PASSWORD="+a+"&"+b, b, "").gapped(testkit.Leak),
		tokRedact("hash sign in a bare value", "DB_PASSWORD="+a+"#"+b, b, "").gapped(testkit.Leak),
		tokRedact("semicolon in a bare value", "DB_PASSWORD="+a+";"+b, b, "").gapped(testkit.Leak),
		tokRedact("comma in a bare value", "DB_PASSWORD="+a+","+b, b, "").gapped(testkit.Leak),
		exact("dollar in a bare value", "DB_PASSWORD="+a+"$"+b, a+"$"+b).gapped(testkit.Leak),
		exact("percent in a bare value", "DB_PASSWORD="+a+"%"+b, a+"%"+b).gapped(testkit.Leak),
		exact("parenthesis in a bare value", "DB_PASSWORD="+a+"("+b, a+"("+b).gapped(testkit.Leak),
		exact("bracket in a bare value", "DB_PASSWORD="+a+"["+b, a+"["+b).gapped(testkit.Leak),
		exact("dollar in a quoted value", `DB_PASSWORD="`+a+"$"+b+`"`, a+"$"+b),
		exact("quoted value starting with a dollar", `DB_PASSWORD='$`+a+`'`, "$"+a).gapped(testkit.Leak),
		exact("quoted value starting with a percent", `DB_PASSWORD='%`+a+`'`, "%"+a).gapped(testkit.Leak),

		// Not a value.
		tokKeep("empty", "password:\nuser: app"),
		tokKeep("empty quotes", `password=""`),
		tokKeep("empty env", "PASSWORD=\nNEXT=abcdefgh"),
		tokKeep("stars", "password: ********"),
		tokKeep("x placeholder", "password: xxxxxxxx"),
		tokKeep("dots", "password: ..."),
		tokKeep("bullets", "Password: ••••••••").gapped(testkit.FalsePositive),
		tokKeep("removed mark", "password: ***REMOVED***").gapped(testkit.FalsePositive),
		tokKeep("hidden in brackets", "password: [hidden]"),
		tokKeep("redacted in angle brackets", `password: "<redacted>"`),
		tokKeep("angle bracket placeholder", "password: <your-password>"),
		tokKeep("your_password_here", "password: your_password_here"),
		tokKeep("upper-case placeholder", "DB_PASSWORD=CHANGE_ME").gapped(testkit.FalsePositive),
		tokKeep("todo", "password: TODO").gapped(testkit.FalsePositive),

		// A path. Debatable: a password may start with a slash, but this
		// is a file reference.
		tokKeep("path under a password key", "password: /etc/app/db.pw").gapped(testkit.FalsePositive),
		tokKeep("docker secret path", "POSTGRES_PASSWORD_FILE=/run/secrets/pg_main"),

		// Code on the right-hand side.
		tokKeep("getpass call", "password = getpass.getpass()"),
		tokKeep("environment lookup", `password = os.environ["DB_PW"]`),
		tokKeep("getenv call", "password = os.getenv('PGPASS')"),
		tokKeep("input call", `password = input("Enter it: ")`),
		tokKeep("await call", "const password = await promptUser();"),
		tokKeep("viper call", `password := viper.GetString("db.pass")`),
		tokKeep("dotted reference", "password = args.pw"),
		tokKeep("argv index", "password = sys.argv[1]"),
		tokKeep("self assignment", "self.password = password"),
		tokKeep("comparison", "if password == stored_value:"),
		tokKeep("f-string", `print(f"password: {pw}")`),
		tokKeep("shell prompt", `read -s -p "Password: " DB_PW`),
		tokKeep("command substitution", `PASSWORD="$(cat /run/pw)"`),
		tokKeep("backtick substitution", "PASSWORD=`cat /run/pw`"),
		tokKeep("backtick substitution, a longer name", "PASSWORD=`openssl rand -hex 12`").gapped(testkit.FalsePositive),
		tokKeep("pass, no password", "// Second pass: re-scan the files").gapped(testkit.FalsePositive),
		// n8n-io/n8n, routing-node.test.ts: an expression of its own. Pieces
		// of it are markers in 34 more lines.
		tokKeep("n8n expression", `pass: "={{ $json.url.startsWith('https://example.com') && $json.age > 40 }}"`).gapped(testkit.FalsePositive),
		// monicahq/monica: a table of checks. The file's name is a marker in
		// 228 more lines.
		tokKeep("pass, a verdict", "| API | Pass: contracts/api.md covers it |").gapped(testkit.FalsePositive),
		// Debatable: unquoted snake_case reads as a variable in code and
		// as a value in an env file.
		tokKeep("snake_case variable", "password = form_value").gapped(testkit.FalsePositive),
		tokKeep("type String", "password: String,"),
		tokKeep("type annotation Buffer", "password: Buffer").gapped(testkit.FalsePositive),
		tokKeep("type annotation CharArray", "fun login(user: String, password: CharArray)"),
		tokKeep("type annotation SecureString", "password: SecureString").gapped(testkit.FalsePositive),
		tokKeep("optional type", "password: Optional[str] = None"),

		// References to a secret stored elsewhere.
		tokKeep("shell variable", "password: $DB_PASS"),
		tokKeep("braced variable", "password: ${DB_PASS}"),
		tokKeep("positional parameter", "PASSWORD=$1"),
		tokKeep("jinja", `password: "{{ vault_db_pw }}"`),
		tokKeep("erb", "password: <%= ENV['DB_PW'] %>"),
		tokKeep("python percent format", "password=%(pw)s"),
		tokKeep("github actions", "password: ${{ secrets.DB_PW }}"),
		tokKeep("terraform variable", "password = var.db_pw"),
		tokKeep("ansible vault tag", "password: !vault |").gapped(testkit.FalsePositive),
		tokKeep("cloudformation ref", "MasterUserPassword: !Ref DbPw").gapped(testkit.FalsePositive),
		tokKeep("sops value", "password: ENC[AES256_GCM,data:abc,iv:def,type:str]"),

		// Prose after the key.
		tokKeep("help text", "  --password string   Password for the registry"),
		tokKeep("markdown definition", "`password`: the credential of the user"),
		tokKeep("validation message", "invalid password: must contain a digit").gapped(testkit.FalsePositive),
		tokKeep("log message", `log.Info("password: updated successfully")`).gapped(testkit.FalsePositive),
		tokKeep("description", "password: Database user credentials for the app").gapped(testkit.FalsePositive),
		tokKeep("instruction", "Forgot your password: click the link below").gapped(testkit.FalsePositive),
	}
	for _, w := range []string{"null", "true", "false", "None", "nil", "undefined", "~"} {
		cases = append(cases, tokKeep("literal "+w, "password: "+w))
	}
	tokRun(t, cases)
}

// A password in prose has no syntax around it. Each case is wanted, and
// most cannot be met without redacting ordinary words.
func TestBehaviorPwProse(t *testing.T) {
	v := pwValue(3)
	r := func(name, text string) tokCase { return tokRedact(name, text, v, marker.Password) }
	tokRun(t, []tokCase{
		r("password is: value", "the password is: "+v).gapped(testkit.Leak),
		r("password = value in a sentence", "set password="+v+" and restart").keeping(" and restart"),
		r("the password is value", "the password is "+v).gapped(testkit.Leak),
		r("my password was value", "my password was "+v+" until today").gapped(testkit.Leak),
		r("password in brackets then colon", "Password (prod): "+v).gapped(testkit.Leak),
		r("pw: value", "pw: "+v).gapped(testkit.Leak),
		r("pw is value", "pw is "+v).gapped(testkit.Leak),
		r("arrow", "password -> "+v).gapped(testkit.Leak),
		r("dash", "passphrase — "+v).gapped(testkit.Leak),
		r("login with user / value", "log in with app / "+v).gapped(testkit.Leak),
		// No word says what it is: not detectable in principle.
		r("no context at all", "use "+v+" to get in").gapped(testkit.Leak),

		// Other languages.
		r("turkish şifre", "şifre: "+v).gapped(testkit.Leak),
		r("turkish Şifre capitalized", "Şifre = "+v).gapped(testkit.Leak),
		r("turkish parola", "parola: "+v).gapped(testkit.Leak),
		r("german Passwort", "Passwort: "+v).gapped(testkit.Leak),
		r("german Kennwort", "Kennwort: "+v).gapped(testkit.Leak),
		r("french mot de passe", "mot de passe: "+v).gapped(testkit.Leak),
		r("spanish contraseña", "contraseña: "+v).gapped(testkit.Leak),
		r("portuguese senha", "senha: "+v).gapped(testkit.Leak),
		r("russian пароль", "пароль: "+v).gapped(testkit.Leak),
		r("chinese 密码", "密码: "+v).gapped(testkit.Leak),
		r("japanese パスワード", "パスワード: "+v).gapped(testkit.Leak),

		tokKeep("the password is wrong", "the password is wrong, try again"),
		tokKeep("password is required", "A password is required for login."),
		tokKeep("forgot password", "Forgot password? Reset it here."),
		tokKeep("enter password prompt", "Enter password: "),
		tokKeep("password rules", "The password must have 12 characters, a digit and a symbol."),
	})
}

func TestBehaviorPwHashes(t *testing.T) {
	e := testkit.Entropy
	v := pwValue(4)
	b64 := func(seed string, n int) string { return base64.StdEncoding.EncodeToString(tokBytes(seed, n)) }
	bcrypt := func(id string) string { return "$" + id + "$" + "12$" + e(53, 71) }
	argon := func(kind string) string {
		return "$" + kind + "$" + "v=19$m=65536,t=3,p=4$" + e(22, 72) + "$" + e(43, 73)
	}
	sha512c := "$6" + "$" + e(16, 74) + "$" + e(86, 75)
	sha512r := "$6" + "$rounds=656000$" + e(16, 74) + "$" + e(86, 76)
	sha256c := "$5" + "$" + e(16, 77) + "$" + e(43, 78)
	md5c := "$1" + "$" + e(8, 79) + "$" + e(22, 80)
	apr1 := "$apr1" + "$" + e(8, 81) + "$" + e(22, 82)
	yes := "$y" + "$j9T$" + e(22, 83) + "$" + e(43, 84)
	scrypt7 := "$7" + "$CU..../....$" + e(22, 85) + "$" + e(43, 86)
	scryptP := "$scrypt" + "$ln=16,r=8,p=1$" + e(22, 87) + "$" + e(43, 88)
	pbkdf2P := "$pbkdf2-sha256" + "$29000$" + e(22, 89) + "$" + e(43, 90)
	django := "pbkdf2_sha256" + "$600000$" + e(22, 91) + "$" + b64("django", 32)
	werkzeug := "pbkdf2:sha256:600000" + "$" + e(16, 92) + "$" + tokHex("werkzeug", 64)
	scram := "SCRAM-SHA-256" + "$4096:" + b64("scram-salt", 16) + "$" + b64("scram-stored", 32) + ":" + b64("scram-server", 32)
	pgMD5 := "md5" + tokHex("pgmd5", 32)
	mysqlNative := "*" + strings.ToUpper(tokHex("mysql", 40))
	lm, nt := tokHex("lm", 32), tokHex("nt", 32)
	md5hex, sha1hex := tokHex("pwmd5", 32), tokHex("pwsha1", 40)
	h := func(name, text, hash string) tokCase { return tokRedact(name, text, hash, marker.PasswordHash) }
	tokRun(t, []tokCase{
		h("bcrypt 2a", "hash "+bcrypt("2a"), bcrypt("2a")),
		h("bcrypt 2y", "hash "+bcrypt("2y"), bcrypt("2y")),
		h("bcrypt in quotes", `"`+bcrypt("2b")+`"`, bcrypt("2b")),
		h("bcrypt under a password key", "password: "+bcrypt("2b"), bcrypt("2b")),
		h("bcrypt in a SQL insert", "INSERT INTO users VALUES ('app', '"+bcrypt("2b")+"');", bcrypt("2b")),
		h("argon2id", argon("argon2id"), argon("argon2id")),
		h("argon2i", argon("argon2i"), argon("argon2i")),
		h("sha512-crypt", sha512c, sha512c),
		h("sha512-crypt with rounds", sha512r, sha512r),
		h("sha256-crypt", sha256c, sha256c),
		h("md5-crypt", md5c, md5c),
		h("apache apr1", apr1, apr1),
		h("yescrypt", yes, yes),
		h("scrypt $7$", scrypt7, scrypt7).gapped(testkit.Leak),
		h("passlib scrypt", scryptP, scryptP).gapped(testkit.Leak),
		h("passlib pbkdf2", pbkdf2P, pbkdf2P).gapped(testkit.Leak),
		h("django pbkdf2", `"password": "`+django+`"`, django).gapped(testkit.Wrong),
		h("werkzeug pbkdf2", "pw_hash = '"+werkzeug+"'", werkzeug).gapped(testkit.Leak),
		h("postgres SCRAM verifier", "ALTER ROLE app PASSWORD '"+scram+"';", scram).gapped(testkit.Leak),
		h("postgres md5 verifier", "app | "+pgMD5+" |", pgMD5).gapped(testkit.Leak),
		// Debatable: a star and 40 hex digits, only recognizable in a
		// mysql.user dump.
		h("mysql native hash", "authentication_string: "+mysqlNative, mysqlNative).gapped(testkit.Leak),
		tokRedact("windows pwdump line", "Administrator:500:"+lm+":"+nt+":::", nt, marker.PasswordHash).gapped(testkit.Leak),

		// /etc/shadow, /etc/passwd and htpasswd lines.
		h("shadow sha512 line", "root:"+sha512c+":19000:0:99999:7:::\n", sha512c).keeping("root:", ":19000:0:99999:7:::"),
		h("shadow yescrypt line", "alice:"+yes+":19500:0:99999:7:::\n", yes).keeping("alice:"),
		h("shadow locked account with a hash", "bob:!"+sha512c+":19000:0:99999:7:::\n", sha512c),
		tokKeep("shadow accounts without a password", "daemon:*:19000:0:99999:7:::\nsshd:!:19000::::::\n"),
		tokKeep("passwd line", "root:x:0:0:root:/root:/bin/bash\n"),
		h("htpasswd apr1 line", "alice:"+apr1+"\n", apr1).keeping("alice:"),
		h("htpasswd bcrypt line", "alice:"+bcrypt("2y")+"\n", bcrypt("2y")).keeping("alice:"),
		// user:plaintext has no shape at all.
		tokRedact("htpasswd plaintext line", "alice:"+v+"\n", v, marker.Password).gapped(testkit.Leak),

		// Unsalted hex digests look like any checksum; only the key tells.
		h("md5 hex under password_hash", "password_hash: "+md5hex, md5hex).gapped(testkit.Leak),
		h("sha1 hex under passwordHash in JSON", `{"user":"app","passwordHash":"`+sha1hex+`"}`, sha1hex).gapped(testkit.Leak),
		h("md5 hex under password_md5", "password_md5="+md5hex, md5hex).gapped(testkit.Leak),
		tokRedact("md5 hex under password", "password: "+md5hex, md5hex, ""),
		tokKeep("md5 hex without a key", "md5: "+md5hex),
	})
}

// JSON documents: a string value is judged with its key (RedactField).
func TestBehaviorPwJSON(t *testing.T) {
	v, v2 := pwValue(5), pwValue(6)
	a, b := testkit.Entropy(10, 93), testkit.Entropy(10, 94)
	cursor := base64.RawURLEncoding.EncodeToString(tokBytes("cursor", 30))
	r := func(name, text string) tokCase { return tokRedact(name, text, v, marker.Password) }
	tokRun(t, []tokCase{
		r("nested objects", `{"db":{"credentials":{"user":"app","password":"`+v+`"}}}`).keeping(`"user":"app"`),
		r("pretty printed", "{\n  \"user\": \"app\",\n  \"password\": \""+v+"\"\n}").keeping(`"user": "app"`),
		r("JSON inside a string", testkit.Stringify(jsontree.Obj("arguments", testkit.Stringify(jsontree.Obj("password", v))))),
		r("JSON inside a string inside a string", testkit.NestedArgs(testkit.Stringify(jsontree.Obj("password", v)))),
		r("env map", `{"env":{"DB_PASSWORD":"`+v+`","PORT":"8080"}}`).keeping(`"PORT":"8080"`),
		r("unicode-escaped key", `{"password":"`+v+`"}`),
		tokRedact("unicode-escaped value", `{"password":"V`+v[1:]+`"}`, v[1:], ""),
		tokRedact("escaped quote in the value", `{"password":"`+a+`\"`+b+`"}`, a+`"`+b, marker.Password).keeping(`{"password":"`),
		r("form body in a string", `{"body":"user=app&password=`+v+`&x=1"}`).keeping("&x=1"),
		r("trailing comma", `{"password":"`+v+`",}`),
		tokRedact("JSON lines", `{"user":"a","password":"`+v+`"}`+"\n"+`{"user":"b","password":"`+v2+`"}`, v2, marker.Password),
		r("hint next to the password", `{"password":"`+v+`","password_hint":"first-pet-name"}`).keeping("first-pet-name"),

		tokRedact("digits in a string", `{"password":"83917264"}`, "83917264", marker.Password),
		tokRedact("three characters in a string", `{"password":"zq7"}`, "zq7", marker.Password).gapped(testkit.Leak),
		r("sentence under a password key", `{"password":"`+v+` is the one, keep it"}`).widened(),
		r("array of objects", `{"users":[{"name":"app","password":"`+v+`"}]}`).keeping(`"name":"app"`),
		// A JSON document stored as a string under a secret key.
		tokRedact("JSON string under a secret key", testkit.Stringify(jsontree.Obj("credentials", testkit.Stringify(jsontree.Obj("user", "app", "password", v)))), v, ""),
		tokRedact("JSON string under a plain key keeps its other members", testkit.Stringify(jsontree.Obj("config", testkit.Stringify(jsontree.Obj("user", "app", "password", v)))), v, marker.Password).keeping(`user`, `app`),
		tokKeep("literal words in strings under secret keys", `{"password":"null","token":"true","secret":"false"}`),
		tokKeep("float under a key name", `{"temperature":0.7,"top_p":0.95,"max_tokens":256}`),

		// The key that names the secret is not the string's own key.
		r("array under a plural key", `{"passwords":["`+v+`","`+v2+`"]}`).gapped(testkit.Leak),
		r("array under the singular key", `{"password":["`+v+`"]}`).gapped(testkit.Leak),
		r("object under a secret key", `{"secrets":{"database":"`+v+`"}}`).gapped(testkit.Leak),
		r("name and value members", `{"name":"DB_PASSWORD","value":"`+v+`"}`),
		r("key and value members", `[{"key":"password","value":"`+v+`"}]`).gapped(testkit.Leak),
		r("pair in an array", `[["password","`+v+`"]]`).gapped(testkit.Leak),
		// A JSON number is not a string, so no rule sees it with its key.
		tokRedact("number under a secret key", `{"password":83917264}`, "83917264", marker.Password).gapped(testkit.Leak),
		tokRedact("number under a token key", `{"api_token":839172645501}`, "839172645501", marker.Token).gapped(testkit.Leak),

		tokKeep("null, true and false under secret keys", `{"password":null,"token":true,"secret":false}`),
		tokKeep("empty string", `{"password":""}`),
		tokKeep("LLM usage counters", `{"usage":{"prompt_tokens":512,"completion_tokens":128,"total_tokens":640},"max_tokens":4096}`),
		// Log probabilities in an LLM answer: "token" is a piece of text.
		tokKeep("logprobs short token", `{"token":" the","logprob":-0.01}`),
		tokKeep("logprobs long token", `{"token":" responsibility","logprob":-0.12}`).gapped(testkit.FalsePositive),
		tokKeep("tokenizer special tokens", `{"bos_token":"<s>","eos_token":"</s>","pad_token":"[PAD]","unk_token":"[UNK]"}`),
		tokKeep("token type", `{"token_type":"Bearer","expires_in":3600}`),
		tokKeep("type field naming a password", `{"type":"password","required":true}`),
		tokKeep("schema property", `{"properties":{"password":{"type":"string","minLength":12}}}`),
		tokKeep("column names under key names", `{"primary_key":"customer_uuid","sort_key":"created_at_desc"}`),
		tokKeep("kubernetes secretName", `{"secretName":"wildcard-tls-cert"}`),
		// Debatable: a pagination cursor is not a credential, but its key
		// ends in "token" like one.
		tokKeep("pagination cursor", `{"next_page_token":"`+cursor+`"}`).gapped(testkit.FalsePositive),
	})
}

// JSON documents: a string under a neutral key ("value") is a secret when
// its object says so: a "sensitive": true or a secret "type" beside it, an
// "id" under /secrets/, or Terraform's sensitive_attributes.
func TestBehaviorPwJSONDeclaredSensitive(t *testing.T) {
	v, v2 := testkit.Entropy(28, 9701), testkit.Entropy(28, 9702)
	r := func(name, text string) tokCase { return tokRedact(name, text, v, marker.Password) }
	tfstate := func(result, rest string) string {
		return `{"version": 4, "outputs": {"db_password": {"value": "` + v + `", "type": "string", "sensitive": true},
  "db_endpoint": {"value": "appdb.example.com:5432", "type": "string"}},
  "resources": [{"mode": "managed", "type": "random_password", "name": "db",
    "instances": [{"schema_version": 3, "attributes": {"id": "none", "length": 28, "result": "` + result + `", "special": false}` + rest + `}]}]}`
	}
	tokRun(t, []tokCase{
		r("Key Vault secret bundle", `{"value": "`+v+`", "id": "https://myvault.vault.azure.net/secrets/db-password/0f3a9c2b7d1e4f60", "attributes": {"enabled": true}}`).
			keeping(`/secrets/db-password/`, `"attributes": {"enabled": true}`),
		r("Key Vault bundle, id first", `{"id":"https://myvault.vault.azure.net/secrets/db-password","value":"`+v+`"}`),
		r("Terraform output", tfstate("none", "")).keeping(`"appdb.example.com:5432"`, `"type": "string"`, `"id": "none"`),
		tokRedact("Terraform output, the same value in a resource", tfstate(v, ""), v, "").keeping(`"appdb.example.com:5432"`),
		tokRedact("Terraform sensitive attribute", tfstate(v2, `, "sensitive_attributes": [[{"type": "get_attr", "value": "result"}]]`), v2, marker.Password).
			keeping(`"id": "none"`, `"value": "result"`),
		r("sensitive false first, then true", `[{"value":"plain-text","sensitive":false},{"sensitive":true,"value":"`+v+`"}]`).keeping("plain-text"),
		r("sensitive list", `{"sensitive":true,"type":["list","string"],"value":["`+v+`"]}`),
		r("sensitive object", `{"sensitive":true,"value":{"primary":"`+v+`"}}`),
		r("type secret", `{"key":"db","value":"`+v+`","type":"secret"}`).keeping(`"key":"db"`),
		r("type SecureString", `{"Parameter":{"Name":"/prod/db","Type":"SecureString","Value":"`+v+`","Version":3}}`).keeping(`"/prod/db"`),
		r("JSON inside a string", testkit.Stringify(jsontree.Obj("stdout", `{"sensitive":true,"value":"`+v+`"}`))),

		r("Secrets Manager SecretString", `{"ARN":"arn:aws:secretsmanager:eu-west-1:123456789012:secret:db","Name":"db","SecretString":"`+v+`","VersionStages":["AWSCURRENT"]}`).
			keeping(`"Name":"db"`, `"AWSCURRENT"`),
		tokRedact("SecretString, a plain word", `{"Name":"db","SecretString":"plainvalue123"}`, "plainvalue123", marker.Password),
		tokRedact("SecretString holding JSON keeps its shape", `{"Name":"db","SecretString":"{\"username\":\"admin\",\"password\":\"`+v+`\"}"}`, v, marker.Password).
			keeping(`\"username\":\"admin\"`),

		tokKeep("value under no declaration", `{"name":"build","value":"`+v+`"}`),
		tokKeep("sensitive false", `{"value":"`+v+`","type":"string","sensitive":false}`),
		tokKeep("sensitive as a string", `{"value":"`+v+`","sensitive":"no"}`),
		tokKeep("sensitive in another object", `{"a":{"sensitive":true},"b":{"value":"`+v+`"}}`),
		tokKeep("id that is no secret's", `{"value":"`+v+`","id":"https://example.com/items/42"}`),
		tokKeep("type that is no secret", `{"value":"`+v+`","type":"string"}`),
		tokKeep("a name under a sensitive declaration", `{"sensitive":true,"value":"db_password_secret"}`),
		tokKeep("placeholder under a sensitive declaration", `{"sensitive":true,"value":"<sensitive>"}`),
	})
}

// The taint sweep: a value redacted once is known, and found again without
// its key. The first text teaches the value, the second is the case.
func TestBehaviorPwSweep(t *testing.T) {
	v := pwValue(7)
	teach := "DB_PASSWORD=" + v
	a, b := testkit.Entropy(9, 95), testkit.Entropy(9, 96)
	special := a + " &/" + b // needs escaping in URLs, HTML and shells
	teachSpecial := `DB_PASSWORD="` + special + `"`
	quoted := a + `"` + b
	teachQuoted := testkit.Stringify(jsontree.Obj("password", quoted))
	nfc, nfd := "pässwörd"+a, "pässwörd"+a
	long := testkit.Entropy(40, 97)
	longChanged := long[:20] + "#" + long[21:]
	rev := []byte(v)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(v))
	spacedHex := strings.TrimSpace(strings.ReplaceAll(hex.EncodeToString([]byte(v)), "", " "))
	var xEsc strings.Builder
	for i := 0; i < len(v); i++ {
		xEsc.WriteString(`\x` + hex.EncodeToString([]byte{v[i]}))
	}
	s := func(name, text, secret string) tokCase { return tokRedact(name, text, secret, "").after(teach) }
	tokRun(t, []tokCase{
		tokRedact("again without context", "retry with "+v+" now", v, marker.Password).after(teach).keeping("retry with ", " now"),
		tokRedact("before its key in the same text", "tried "+v+" first\n"+teach, v, ""),
		tokRedact("inside a longer word", "abc"+v+"xyz", v, marker.Password).after(teach).keeping("abc", "xyz"),
		s("twice, glued", v+v, v),
		s("in escaped quotes", `echo \"`+v+`\"`, v),
		s("base64", "auth "+b64, b64),
		s("base64url without padding", "auth "+base64.RawURLEncoding.EncodeToString([]byte(v)), base64.RawURLEncoding.EncodeToString([]byte(v))),
		s("base64 twice", "x "+base64.StdEncoding.EncodeToString([]byte(b64)), base64.StdEncoding.EncodeToString([]byte(b64))),
		s("hex", "x "+hex.EncodeToString([]byte(v)), hex.EncodeToString([]byte(v))),
		s("hex escapes", "x "+xEsc.String(), xEsc.String()[8:]),
		s("hex with spaces", "x "+spacedHex, spacedHex).gapped(testkit.Leak),
		tokRedact("URL-encoded", "q="+url.QueryEscape(special)+"&x=1", url.QueryEscape(special), "").after(teachSpecial),
		tokRedact("URL-encoded with lower-case hex", "q="+strings.ReplaceAll(url.PathEscape(special), "%2F", "%2f"), b, "").after(teachSpecial),
		tokRedact("HTML-escaped", "<td>"+a+" &amp;/"+b+"</td>", b, "").after(teachSpecial).gapped(testkit.Leak),
		tokRedact("backslash-escaped for a shell", "login "+a+`\ \&/`+b, b, "").after(teachSpecial).gapped(testkit.Leak),
		tokRedact("JSON-escaped", `log: "`+a+`\"`+b+`"`, b, "").after(teachQuoted),
		tokRedact("long token with one character changed", "x "+longChanged, long[:20], "").after("API_TOKEN=" + long),

		// Debatable: none of these is the password itself, but each
		// gives it away. Matching them means fuzzy matching.
		s("upper case", "x "+strings.ToUpper(v), strings.ToUpper(v)).gapped(testkit.Leak),
		s("lower case", "x "+strings.ToLower(v), strings.ToLower(v)).gapped(testkit.Leak),
		s("one character changed", "x "+v[:6]+"#"+v[7:], v[7:]).gapped(testkit.Leak),
		s("split by a line break", "x "+v[:7]+"\n"+v[7:], v[:7]).gapped(testkit.Leak),
		s("split by a backslash and a line break", "x "+v[:7]+"\\\n"+v[7:], v[:7]).gapped(testkit.Leak),
		s("reversed", "x "+string(rev), string(rev)).gapped(testkit.Leak),
		tokRedact("other unicode normalization", "x "+nfd, nfd, "").after("password: " + nfc).gapped(testkit.Leak),
		// Values of four and five characters are swept as whole tokens:
		// as plain bytes they would match inside ordinary words.
		tokRedact("five-character password again", "try zq7wk now", "zq7wk", "").after("password: zq7wk"),
		tokRedact("four-character password again", "try (zq7w), now", "zq7w", "").after("password: zq7w"),
		tokKeep("five-character password inside a longer token", "the hash 9zq7wk1 and zq7wk_id").after("password: zq7wk"),
		tokKeep("three-character password again", "try zq7 now").after("password: zq7w\npassword: zq7"),

		// The other side of the sweep: a word learnt from a weak context
		// is a plain word (words.go), hidden there and nowhere after.
		tokKeep("word used as a password in a compose file", "image: postgres:16\ncommand: psql -U postgres\n").after("POSTGRES_PASSWORD=postgres"),
		tokKeep("word learnt from a log message", "the file was updated yesterday").after(`log.Info("password: updated successfully")`),
		tokKeep("word learnt from a description", "Database migrations ran").after("password: Database user credentials for the app"),
	})
}

// A password that is the service named in its own key, or the user name
// given for the same service next to it, is a default credential, as
// user:user is in a URL. As a known value the word would be redacted in
// every image name, user name and scheme that holds it. The cost: a real
// password that is this word stays readable.
func TestBehaviorPwDefaultCredentials(t *testing.T) {
	v := pwValue(9)
	tok, letters := "6f1c2a4e-9b3d-4f7a-8e2c-1d5b7a9c3e0f", "qkzjvhrmxwptaldnbgfy"
	compose := "services:\n  db:\n    image: postgres:16.4\n    environment:\n      POSTGRES_USER: postgres\n      POSTGRES_PASSWORD: postgres\n" +
		"  app:\n    environment:\n      DATABASE_URL: postgres://postgres:postgres@db:5432/app\n"
	pw := func(name, text, secret string) tokCase { return tokRedact(name, text, secret, marker.Password) }
	tokRun(t, []tokCase{
		tokKeep("compose file", compose),
		tokKeep("env", "POSTGRES_PASSWORD=postgres"),
		tokKeep("env quoted, other case", `POSTGRES_PASSWORD="Postgres"`),
		tokKeep("compose list form", "environment:\n  - POSTGRES_PASSWORD=postgres\n  - POSTGRES_DB=app\n"),
		tokKeep("mysql", "MYSQL_PASSWORD=mysql"),
		tokKeep("word in the middle of the key", "MYSQL_ROOT_PASSWORD: root"),
		tokKeep("camel case key", "postgresPassword: postgres"),
		tokKeep("env file", "POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=postgres\n").heavy(),
		tokKeep("JSON member", `{"POSTGRES_PASSWORD": "postgres"}`),
		tokKeep("name and value pair", "- name: POSTGRES_PASSWORD\n  value: postgres\n"),
		tokKeep("XML element", "<postgresPassword>postgres</postgresPassword>"),
		tokKeep("user of the same service", "DB_USER: billing\nDB_PASSWORD: billing\n"),
		tokKeep("user after the password", "DB_PASSWORD=billing\nDB_USERNAME=billing\n"),
		tokKeep("user without a service", "username: billing\npassword: billing\n"),
		tokKeep("user in an env file", "DB_USER=billing\nDB_PASSWORD=billing\n").heavy(),
		tokKeep("later uses stay readable", "image: postgres:16.4\nurl: postgres://db:5432/app\n").after("POSTGRES_PASSWORD: postgres"),

		// The nearest secrets stay hidden.
		pw("service name and a digit", "POSTGRES_PASSWORD=postgres1", "postgres1"),
		pw("service name and a digit, env file", "POSTGRES_PASSWORD=postgres1", "postgres1").heavy(),
		pw("service name twice", "POSTGRES_PASSWORD=postgrespostgres", "postgrespostgres"),
		pw("another service's name", "POSTGRES_PASSWORD=mysql", "mysql"),
		pw("part of a word of the key", "POSTGRESQL_PASSWORD=postgres", "postgres"),
		pw("a real password under the same key", "POSTGRES_PASSWORD: "+v, v),
		pw("credential word of the key", "DB_AUTH_PASSWORD=auth", "auth"),
		tokRedact("token key, env file", "POSTGRES_TOKEN=postgres", "postgres", marker.Token).heavy(),
		tokRedact("api key, env file", "POSTGRES_API_KEY=postgres", "postgres", marker.APIKey).heavy(),
		pw("user name and a digit", "DB_USER: billing\nDB_PASSWORD: billing1\n", "billing1"),
		// A plain word (words.go): matched in the other line too in
		// paranoid mode only.
		pw("user of another service", "APP_USER: billing\nDB_PASSWORD: billing\n", "billing").paranoid(),
		pw("user of a longer key", "MY_DB_USER: billing\nDB_PASSWORD: billing\n", "billing").paranoid(),
		pw("user name that only starts with the password", "DB_USER: billing-admin\nDB_PASSWORD: billing\n", "billing").paranoid(),
		pw("user far away", "DB_USER: billing\n"+strings.Repeat("# filler line of a long file\n", 80)+"DB_PASSWORD: billing\n", "billing").paranoid(),
		pw("no user given", "DB_NAME: billing\nDB_PASSWORD: billing\n", "billing").paranoid(),
		tokKeep("user of another service, hidden in place", "APP_USER: billing\nDB_PASSWORD: billing\n", "APP_USER: billing\n", "DB_PASSWORD: __redacted_password_"),
		// Some services take one API token as both user and password.
		pw("token as user and password", "SMTP_USERNAME="+tok+"\nSMTP_PASSWORD="+tok+"\n", tok),
		pw("token of letters as user and password", "SMTP_USERNAME="+letters+"\nSMTP_PASSWORD="+letters+"\n", letters),
	})
}

// The same value gets the same marker every time, so the model can tell
// that two places hold the same secret.
func TestBehaviorPwSweepStableMarker(t *testing.T) {
	v := pwValue(8)
	e, _ := newEngine(t, Config{})
	first, err := e.Redact("DB_PASSWORD="+v, ProfileDefault, store.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.Redact("retry with "+v, ProfileDefault, store.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	m1 := strings.TrimPrefix(first.Text, "DB_PASSWORD=")
	m2 := strings.TrimPrefix(second.Text, "retry with ")
	testkit.Check(t, testkit.Works, testkit.Markers(m1) == 1 && m1 == m2, "markers differ: %q and %q", m1, m2)
}
