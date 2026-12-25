package detect

import (
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// Passwords beside the address of their server, as projects write them. A pair is
// "password@host"; what has none waits for the user's approval.
var loginCases = map[string]struct {
	file, text string
	want       string
}{
	// Names that differ in the word for the password and the one for the host.
	"names in .env":                 {".env", "MYSQL_HOST=db.internal\nMYSQL_PORT=3306\nMYSQL_PASSWORD=pw1\n", "pw1@db.internal"},     // fastify/demo
	"a longer word":                 {".env", "DEV_DB_PASSWORD=pw1\nDEV_DB_NAME=x\nDEV_DB_HOSTNAME=db.internal\n", "pw1@db.internal"}, // conduit-realworld-example-app
	"the user's own computer":       {".env", "DB_HOST=localhost\nDB_PASSWORD=pw1\nA_HOST=127.0.0.1:5432\nA_PASSWORD=pw1\nB_HOST=[::1]:5432\nB_PASSWORD=pw1\nC_URL=postgres://localhost:5432/x\nC_PASSWORD=pw1\nD_HOST=0.0.0.0\nD_PASSWORD=pw1\n", "pw1@localhost pw1@127.0.0.1 pw1@::1 pw1@localhost pw1@0.0.0.0"},
	"names without a sign between":  {".env", "DBNAME=app\nDBHOST=db.internal\nDBUSER=u\nDBPASS=pw1\n", "pw1@db.internal"}, // msdocs-flask-postgresql-sample-app
	"libpq's":                       {".env", "PGHOST=10.4.7.8\nPGPASSWORD=pw1\n", "pw1@10.4.7.8"},
	"export and quotes":             {".environment", "export POSTGRES_PASSWORD=\"pw1\"\nexport POSTGRES_HOST=\"db.internal\"\nexport PASSWORD_CHARACTERS=\"abcdef23\"\nexport TUMBLR_BLOG_HOSTNAME=\"blog.example.org\"\n", "pw1@db.internal"}, // djangogirls
	"a port behind the host":        {".env", "DB_PASS=\"pw1\"\nDB_HOST=\"db.internal\"\nREDIS_HOST=cache.internal:6379\nREDIS_PASSWORD=pw2\n", "pw1@db.internal pw2@cache.internal"},                                                           // gin-boilerplate
	"a host without a password":     {".env", "REDIS_HOST=cache\nREDIS_PWD=pw2\nDB_HOST=db.internal\n", "pw2@cache"},                                                                                                                            // eladmin
	"the word in the middle":        {".env", "DB_HOST_TEST=t.internal\nDB_PASSWORD_TEST=pw1\nDB_HOST=p.internal\nDB_PASSWORD=pw2\n", "pw1@t.internal pw2@p.internal"},
	"camel case":                    {"settings.py", "dbHost = 'db.internal'\ndbPassword = 'pw1'\n", "pw1@db.internal"},
	"names with dots":               {"application.properties", "app.db.host=db.internal\napp.db.password=pw1\n", "pw1@db.internal"},
	"an IPv6 address":               {".env", "DB_HOST=[fd00::5]:5432\nDB_PASSWORD=pw1\nR_HOST=fd00::6\nR_PASSWORD=pw2\n", "pw1@fd00::5 pw2@fd00::6"},
	"capitals and a dot at the end": {".env", "DB_HOST=Db1.Corp.Example.\nDB_PASSWORD=pw1\n", "pw1@db1.corp.example"},
	"comments behind":               {".env", "DB_HOST=db.internal # the new one\nDB_PASSWORD=pw1 # ask ops\n", "pw1@db.internal"},
	"the same line twice":           {".env", "DB_HOST=db.internal\nDB_PASSWORD=pw1\nDB_HOST=db.internal\n", "pw1@db.internal"},
	"lines that end as on Windows":  {".env", "DB_HOST=db.internal\r\nDB_PASSWORD=pw1\r\n", "pw1@db.internal"},
	"a list of settings":            {"compose.yaml", "services:\n  api:\n    environment:\n      - DB_HOST=db\n      - DB_PASSWORD=pw1\n  db:\n    environment:\n      - POSTGRES_PASSWORD=pw1\n", "pw1@db"},
	"a map of settings":             {"compose.yaml", "services:\n  mailer:\n    environment:\n      DB_HOST: db\n      DB_PASSWORD: pw1\n", "pw1@db"},

	"the user's password": {".env", "DATABASE_HOST=db.internal\nDATABASE_USER=u\nDATABASE_USER_PASSWORD=pw1\nA_HOST=a.internal\nA_USERNAME_PASS_TEST=x\nA_HOST_TEST=t.internal\n", "pw1@db.internal x@t.internal"}, // mindwendel
	"tcp":                 {".env", "DB_ADDRESS=tcp://db.internal:5432\nDB_PASSWORD=pw1\n", "pw1@db.internal"},

	// One string, as StackExchange.Redis takes it.
	"Redis for .NET":         {".env", "CachingOptions__Redis=\"cache.internal:6379,password=pw1,ssl=True,abortConnect=False\"\nA__Redis=b.internal:6380,ssl=True,password=pw2 # ours\n", "pw1@cache.internal pw2@b.internal"}, // fullstackhero/dotnet-starter-kit
	"Redis in JSON":          {"appsettings.json", "{\n  \"CachingOptions\": {\n    \"Redis\": \"localhost:6379,password=pw1\"\n  }\n}\n", "pw1@localhost"},
	"Redis in YAML and XML":  {"values.yaml", "redis: cache.internal:6379, password=pw1\n<add key=\"r\" value=\"[fd00::5]:6379,password=pw2\"/>\n", "pw1@cache.internal pw2@fd00::5"},
	"several Redis":          {".env", "R=a.internal:6379,b.internal:6379,password=pw1\nS=a.internal:6379, b.internal:6379, password=pw1\nT=a.internal:6379,password=pw1,password=pw2\n", ""},
	"Redis without its port": {".env", "R=cache.internal,password=pw1\nS=$HOST:6379,password=pw1\nT=6379,password=pw1\nU=a:6379,password=\n", ""},
	"Redis in a comment":     {".env", "# R=old.internal:6379,password=pw1\nS=x # R=old.internal:6379,password=pw1\n", ""},
	"the form for another":   {".env", "SMTP=mx.internal:25,password=pw1\nR=smtp.example.com:6379,password=pw1\n", ""},
	"the form in a program":  {"main.cs", "// var r = \"old.internal:6379,password=pw1\";\nvar s = 1;\n", ""},

	// Members of one object or section.
	"an object in JavaScript":      {"app/config/db.config.js", "module.exports = {\n  HOST: \"db.internal\",\n  USER: \"u\",\n  PASSWORD: \"pw1\",\n  DB: \"testdb\",\n  pool: {\n    max: 5\n  }\n};\n", "pw1@db.internal"},                                                                                                       // nodejs-express-sequelize-mysql
	"the host behind the password": {"config.js", "module.exports = {\n  username: \"u\",\n  password: \"pw1\",\n  database: \"shop\",\n  host: \"db.internal\",\n  port: 5432,\n};\n", "pw1@db.internal"},                                                                                                                          // nodejs-integration-tests-best-practices
	"each environment its own":     {"config.js", "module.exports = {\n  development: { password: 'pw1', host: 'dev.internal' },\n  test: {\n    password: 'pw2',\n    host: 'test.internal',\n  },\n  production: {\n    password: process.env.PW,\n    host: 'prod.internal',\n  },\n};\n", "pw1@dev.internal pw2@test.internal"}, // Sequelize's config.js
	"an object in TypeScript":      {"data-source.ts", "export const db = new DataSource({\n  type: 'postgres',\n  host: 'db.internal', // ours\n  password: 'pw1',\n});\n", "pw1@db.internal"},
	"JSON":                         {"config.json", `{"db": {"host": "db.internal", "password": "pw1"}, "cache": {"host": "c.internal", "password": "pw2"}}`, "pw1@db.internal pw2@c.internal"},
	"JSON over lines":              {"config.json", "{\n  \"development\": {\n    \"username\": \"root\",\n    \"password\": \"pw1\",\n    \"host\": \"db.internal\"\n  }\n}\n", "pw1@db.internal"},
	"JSON with comments":           {"config.jsonc", "{\n// ours\n\"db\": {\n\"host\": \"db.internal\",\n\"password\": \"pw1\",\n},\n}\n", "pw1@db.internal"},
	"YAML":                         {"database.yml", "development:\n  host: dev.internal\n  # the password\n  password: pw1\nproduction:\n  host: prod.internal\n# not this one\n  password: \"pw2\"\n", "pw1@dev.internal pw2@prod.internal"},
	"a list in YAML":               {"dbs.yaml", "dbs:\n- host: a.internal\n  password: pw1\n- host: b.internal\n  password: pw2\n", "pw1@a.internal pw2@b.internal"},
	"an address with its scheme":   {"configuration.yml", "storage:\n  postgres:\n    address: 'tcp://db.internal:5432'\n    username: 'u'\n    password: 'pw1'\n", "pw1@db.internal"}, // authelia
	"YAML in one line":             {"db.yaml", "db: {host: db.internal, password: pw1}\n", "pw1@db.internal"},
	"TOML":                         {"config.toml", "[database]\nhost = \"db.internal\"\npassword = \"pw1\"\n\n[cache]\nserver = \"c.internal\"\npassword = \"pw2\"\n", "pw1@db.internal pw2@c.internal"},
	"INI":                          {"my.cnf", "[client]\nhost=db.internal\npassword=pw1\n[mysqldump]\nquick\n", "pw1@db.internal"},
	"Django":                       {"settings.py", "DATABASES = {\n    'default': {\n        'ENGINE': 'x',\n        'PASSWORD': 'pw1',\n        'HOST': 'db.internal',\n    }\n}\n", "pw1@db.internal"},
	"PHP":                          {"db.php", "<?php\nreturn ['host' => 'db.internal', 'password' => 'pw1'];\n", "pw1@db.internal"},
	"a struct in Go":               {"main.go", "var c = Config{\n\tHost:     \"db.internal\",\n\tPassword: \"pw1\",\n}\n", "pw1@db.internal"},
	"the arguments of a call":      {"db.py", "conn = psycopg2.connect(host=\"db.internal\", password=\"pw1\")\n", "pw1@db.internal"},

	// A URL without a password.
	"a URL of Java's":            {".env", "POSTGRES_URL=jdbc:postgresql://db.internal:5432/petclinic\nPOSTGRES_USER=petclinic\nPOSTGRES_PASS=pw1\n", "pw1@db.internal"},                                                       // spring-petclinic
	"a URL for a logger of them": {".env", "SPRING_DATASOURCE_DRUID_URL=\"jdbc:p6spy:mysql://db.internal:3306/eladmin?serverTimezone=Asia/Shanghai&useSSL=false\"\nSPRING_DATASOURCE_DRUID_PASSWORD=pw1\n", "pw1@db.internal"}, // eladmin
	"Spring's properties":        {"application.properties", "spring.datasource.url=jdbc:mysql://db.internal/app\nspring.datasource.password=pw1\n", "pw1@db.internal"},
	"Spring's YAML":              {"application.yml", "spring:\n  datasource:\n    url: jdbc:postgresql://db.internal:5432/app\n    password: pw1\n", "pw1@db.internal"},
	"a URL with the user":        {".env", "DATABASE_URL=postgres://app@db.internal/app\nDATABASE_PASSWORD=pw1\n", "pw1@db.internal"},
	"Redis":                      {".env", "REDIS_URL=redis://cache.internal:6379/0\nREDIS_PASSWORD=pw1\n", "pw1@cache.internal"},
	"jdbcUrl":                    {"db.yml", "jdbcUrl: jdbc:mariadb://db.internal/app\npassword: pw1\n", "pw1@db.internal"},
	"Quarkus":                    {"application.properties", "quarkus.datasource.jdbc.url=jdbc:postgresql://db.internal/app\nquarkus.datasource.password=pw1\n", "pw1@db.internal"},
	"a URL made of the host":     {".env", "DB_HOST=db.internal\nDB_PASSWORD=pw1\nDB_URL=postgres://app:${DB_PASSWORD}@${DB_HOST}/app\n", "pw1@db.internal"},

	// Nothing is bound: two hosts, or none that is written out.
	"two hosts for one name":      {".env", "DB_HOST=a.internal\nDB_SERVER=b.internal\nDB_PASSWORD=pw1\n", ""},
	"the user's and another":      {".env", "DB_HOST=a.internal\nDB_USER_PASSWORD=pw1\nDB_USERNAME_PASSWORD=pw2\nB_HOST=b.internal\nB_USER_HOST=c.internal\nB_USER_PASSWORD=pw1\nB_USERNAME_PASSWORD=pw1\nUSER_PASSWORD=pw1\nHOST=d.internal\n", "pw1@c.internal pw1@b.internal"},
	"the user's beside its own":   {".env", "DB_HOST=a.internal\nDB_PASSWORD=pw1\nDB_USER_PASSWORD=pw2\n", "pw1@a.internal"},
	"another scheme":              {"c.yml", "address: 'smtp://a.internal:25'\npassword: pw1\nb:\n  address: 'unix:///run/x.sock'\n  password: pw1\nc:\n  address: tcp://$H:5432\n  password: pw1\n", ""},
	"a URL to another host":       {".env", "DB_HOST=a.internal\nDB_URL=postgres://b.internal/app\nDB_PASSWORD=pw1\n", ""},
	"a name twice":                {".env", "DB_HOST=a.internal\nDB_PASSWORD=pw1\nDB_HOST=b.internal\n", ""},
	"a password twice":            {".env", "DB_HOST=a.internal\nDB_PASSWORD=pw1\nDB_PASSWORD=pw2\n", ""},
	"two databases in one .env":   {".env", "# dev\nDB_HOST=a.internal\nDB_PASSWORD=pw1\n# prod\nDB_HOST=b.internal\nDB_PASSWORD=pw2\n", ""},
	"a variable":                  {".env", "DB_HOST=$HOST\nDB_PASSWORD=pw1\nA_HOST=${HOST}\nA_PASSWORD=pw1\nB_HOST=${HOST:-db}\nB_PASSWORD=pw1\nC_HOST=db.$DOMAIN\nC_PASSWORD=pw1\nD_HOST=\"db.\"$X\nD_PASSWORD=pw1\n", ""},
	"a variable and a host":       {"c.yaml", "env:\n  DB_HOST: ${DB_HOST:-a}\n  DB_HOSTNAME: b\n  DB_PASSWORD: pw1\n", ""},
	"a template":                  {"values.yaml", "db:\n  host: {{ .Values.host }}\n  password: pw1\na:\n  host: \"{{ host }}\"\n  password: pw1\nb:\n  host: <%= host %>\n  password: pw1\nc:\n  host: \"@host@\"\n  password: pw1\nd:\n  host: %s\n  password: pw1\n", ""},
	"a template and a host":       {"values.yaml", "host: {{ .Values.host }}\nhostname: db.internal\npassword: pw1\n", ""},
	"an expression":               {"config.js", "x = [{ host: process.env.H, password: 'pw1' }, { host: process.env.H || 'db.internal', password: 'pw1' }, { host: 'db.' + d, password: 'pw1' },\n { host: 'db'\n + d, password: 'pw1' }, { host: `db.${d}`, password: 'pw1' }, { host: env('DB', 'db.internal'), password: 'pw1' }, { host, password: 'pw1' }, { host: 'db' as string, password: 'pw1' }]\n", ""},
	"a type":                      {"config.ts", "interface C { host: string; password: string }\nclass D { host: string = 'db.internal'; password: string = 'pw1' }\n", ""},
	"several hosts":               {".env", "DB_HOST=a.internal,b.internal\nDB_PASSWORD=pw1\nA_URL=postgres://a.internal,b.internal/x\nA_PASSWORD=pw1\n", ""},
	"a socket, a path, a word":    {".env", "DB_HOST=/run/mysqld.sock\nDB_PASSWORD=pw1\nA_HOST=db/x\nA_PASSWORD=pw1\nB_HOST=true\nB_PASSWORD=pw1\nC_HOST=5432\nC_PASSWORD=pw1\nD_HOST=\nD_PASSWORD=pw1\nE_HOST=a b\nE_PASSWORD=pw1\nF_HOST=10.0.0\nF_PASSWORD=pw1\n", ""},
	"other URLs":                  {".env", "DB_URL=https://db.example\nDB_PASSWORD=pw1\nA_URL=sqlite:///a.db\nA_PASSWORD=pw1\nB_URL=jdbc:h2:mem:x\nB_PASSWORD=pw1\nC_URL=mongodb://db/x\nC_PASSWORD=pw1\nD_HOST=http://db.example\nD_PASSWORD=pw1\n", ""},
	"a URL with its own password": {".env", "DB_URL=postgres://app:pw2@db.internal/app\nDB_PASSWORD=pw1\nA_URL=jdbc:mysql://db.internal/app?user=a&password=pw3\nA_PASSWORD=pw1\n", ""},

	// Nothing is bound: the two don't stand side by side.
	"names of two services":           {".env", "DB_HOST=db.internal\nPG_PASSWORD=pw1\nMYSQL_HOST=m.internal\nMYSQL_ROOT_PASSWORD=pw2\n", ""},
	"a name that only holds the word": {".env", "DB_HOST=db.internal\nDB_PASSWORD_FILE=/run/pw\nDB_PASSWORD_CHARACTERS=abc\nDB_HOSTPORT=1\n", ""},
	"the outer host":                  {"config.js", "module.exports = {\n  host: 'app.example.com',\n  db: {\n    password: 'pw1',\n  },\n};\n", ""},
	"the outer password":              {"config.js", "module.exports = {\n  password: 'pw1',\n  replica: { host: 'r.internal' },\n};\n", ""},
	"the outer host, no indent":       {"config.js", "module.exports = {\nhost: 'app.example.com',\ndb: {\npassword: 'pw1',\n},\n};\n", ""},
	"the outer host in JSON":          {"config.json", "{\n\"host\": \"app.example.com\",\n\"db\": {\n\"password\": \"pw1\"\n}\n}\n", ""},
	"the outer host in JSON5":         {"config.json5", "{\nhost: \"app.example.com\",\ndb: {\npassword: \"pw1\",\n},\n}\n", ""},
	"the outer host in YAML":          {"config.yml", "host: app.example.com\ndb:\n  password: pw1\n", ""},
	"the object beside":               {"config.yml", "a:\n  host: a.internal\nb:\n  password: pw1\n", ""},
	"the section beside":              {"config.ini", "[a]\nhost=a.internal\n[b]\npassword=pw1\n", ""},
	"the next item":                   {"dbs.yaml", "- host: a.internal\n- password: pw1\n", ""},
	"the service beside":              {"compose.yaml", "a:\n  environment:\n    - DB_HOST=db\nb:\n  environment:\n    - DB_PASSWORD=pw1\n", ""},
	"a bracket in a string":           {"config.js", "const c = { a: '{', host: 'app.example.com', db: { b: '}', password: 'pw1' } };\n", ""},
	"a comment":                       {".env", "# DB_HOST=old.internal\nDB_PASSWORD=pw1\n;A_HOST=old.internal\nA_PASSWORD=pw1\n", ""},
	"a comment in code":               {"config.js", "x = {\n  // host: 'old.internal',\n  /* host: 'older.internal', */\n  socketPath: '/run/db.sock',\n  password: 'pw1', // host: 'oldest.internal'\n};\n", ""},
	"a comment behind a value":        {"db.yaml", "db:\n  password: pw1 # host: old.internal\n", ""},
	"a change":                        {"a.patch", "@@ -1,2 +1,2 @@\n-DB_HOST=a.internal\n DB_PASSWORD=pw1\n", ""},
	"code that can't be read":         {"config.js", "x = { host: 'db.internal', password: 'pw1' \n", ""},

	// Nothing is bound: forms that aren't read.
	"a name and its value apart": {"deploy.yaml", "env:\n- name: DB_HOST\n  value: db.internal\n- name: DB_PASSWORD\n  value: pw1\n", ""},                                          // Kubernetes
	"arguments of a call":        {"wp-config.php", "<?php\ndefine('DB_HOST', 'db.internal');\ndefine('DB_PASSWORD', 'pw1');\n", ""},                                               // WordPress
	"names in one string":        {"db.py", "conn = psycopg2.connect(\"host=db.internal password=pw1\")\n", ""},                                                                    // libpq
	"a server and its users":     {"pgbouncer.ini", "[databases]\napp = host=db.internal port=5432 dbname=app\n[pgbouncer]\nauth_file = userlist.txt\nadmin_password = pw1\n", ""}, // pgbouncer

	// Nothing is bound: another service's.
	"mail and others":     {".env", "SMTP_HOST=a.example\nSMTP_PASSWORD=pw1\nMAIL_HOST=a.example\nMAIL_PASSWORD=pw1\nLDAP_HOST=a.example\nLDAP_PASSWORD=pw1\nFTP_HOST=a.example\nFTP_PASSWORD=pw1\nEMAIL_HOST=a.example\nEMAIL_HOST_PASSWORD=pw1\nAPI_HOST=a.example\nAPI_PASSWORD=pw1\nRABBITMQ_HOST=a.example\nRABBITMQ_PASSWORD=pw1\n", ""},
	"an object of mail's": {"config.js", "module.exports = {\n  smtp: { host: 'a.example', password: 'pw1' },\n  mail: {\n    options: {\n      host: 'a.example',\n      password: 'pw1',\n    },\n  },\n};\nnodemailer.createTransport({ host: 'a.example', password: 'pw1' });\nsftp.connect({ host: 'a.example', password: 'pw1' });\n", ""},
	"mail in YAML":        {"config.yml", "mail:\n  host: a.example\n  password: pw1\nldap:\n- host: b.example\n  password: pw1\n- host: c.example\n  password: pw1\nx: {smtp: {host: d.example, password: pw1}}\n", ""},
	"a section of mail's": {"config.toml", "[mail.out]\nhost = \"a.example\"\npassword = \"pw1\"\n", ""},
	"a file of mail's":    {"config/mail.php", "<?php\nreturn ['host' => 'a.example', 'password' => 'pw1'];\n", ""},
	"a host that says so": {"config.yml", "host: smtp.example.com\npassword: pw1\n", ""},
}

func TestLogins(t *testing.T) {
	for name, c := range loginCases {
		var got []string
		for _, l := range Logins(c.file, c.text) {
			got = append(got, l.Password+"@"+l.Host)
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: got %q, want %q", name, s, c.want)
		}
	}
}

// Every host that Logins pairs is one that LoginHosts knows, however the text is written,
// and also without the password beside it: what a sandbox wrote is told from what the user
// did by LoginHosts alone.
func TestLoginHostsKnowsThemAll(t *testing.T) {
	bits := strings.Split("\n|\r\n| |  |\t|:|=|=>|:=|\"|'|`|,|;|{|}|[|]|(|)|<|>|/|//|#|\\|- |_|.|@|$|+|host|HOST|password|url|b.example|10.0.0.7|postgres://c.example/x|jdbc:|export |const |<a |/>|/*|*/|\u00a0", "|")
	rnd := rand.New(rand.NewPCG(1, 2))
	pairs := 0
	for _, name := range slices.Sorted(maps.Keys(loginCases)) {
		c := loginCases[name]
		for range 400 {
			text := c.text
			for range rnd.IntN(4) {
				at := rnd.IntN(len(text) + 1)
				text = text[:at] + bits[rnd.IntN(len(bits))] + text[min(len(text), at+rnd.IntN(4)):]
			}
			for _, l := range Logins(c.file, text) {
				pairs++
				texts := []string{text}
				if strings.HasPrefix(l.Password, "pw") { // else it can be a sign that stands anywhere
					texts = append(texts, strings.ReplaceAll(text, l.Password, ""), strings.ReplaceAll(text, l.Password, "your-password"))
				}
				for _, before := range texts {
					if !slices.ContainsFunc(LoginHosts(before), func(h string) bool { return strings.HasSuffix(h, "="+l.Host) }) {
						t.Errorf("%s: LoginHosts doesn't know %s in %q", name, l.Host, before)
					}
				}
			}
		}
	}
	if pairs < 1000 {
		t.Errorf("only %d pairs were looked at", pairs)
	}
}
