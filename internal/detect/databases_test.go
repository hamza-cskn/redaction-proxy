package detect

import (
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/database"
)

// Files as projects write them, and the databases that they name: "PG db.internal:5432".
var databaseCases = map[string]struct{ text, want string }{
	"a URL":                          {"DATABASE_URL=postgres://app:pw1@localhost:5432/app\n", "PG localhost:5432"},
	"without a port":                 {"DATABASE_URL=\"postgres://postgres:postgres@localhost/template1\"\n", "PG localhost:5432"},
	"a port of its own":              {"DATABASE_URL=postgresql+asyncpg://app:app@127.0.0.1:15432/app\n", "PG localhost:15432"},
	"another driver's scheme":        {"DB = 'asyncpg://postgres:pw1@localhost:5432/test'\n", "PG localhost:5432"},
	"MySQL":                          {"DATABASE_URL=mysql+aiomysql://root:pw1@db.internal:3307/app\n", "MySQL db.internal:3307"},
	"Redis":                          {"REDIS_URL=redis://:pw1@localhost:6379/0\nCACHE=rediss://default:pw1@cache.internal\n", "Redis localhost:6379 Redis cache.internal:6379"},
	"a password with signs":          {"DATABASE_URL=\"postgresql://app:!ChangeMe!@127.0.0.1:5432/app?serverVersion=16&charset=utf8\"\n", "PG localhost:5432"},
	"an IPv6 address":                {"A=postgres://app:pw1@[::1]:5433/app\nB=postgres://app:pw1@[fd00::5]/app\n", "PG localhost:5433 PG [fd00::5]:5432"},
	"a URL that is made of the rest": {"DB_HOST=localhost\nDB_PORT=5433\nPOSTGRES_PASSWORD=pw1\nDATABASE_URL=postgresql://prisma:${POSTGRES_PASSWORD}@${DB_HOST}:${DB_PORT}/blog?schema=public\n", "PG localhost:5433"},
	"with defaults":                  {"x: postgres://app:${PW:-pw1}@${DB_HOST:-localhost}:${DB_PORT:-5433}/app\n", "PG localhost:5433"},
	"Go's driver":                    {"dsn := \"root:pw1@tcp(127.0.0.1:3306)/test?charset=utf8mb4\"\n", "MySQL localhost:3306"},
	".NET":                           {`{"ConnectionStrings": {"Default": "Host=localhost;Port=5432;Database=app;Username=postgres;Password=pw1"}}`, "PG localhost:5432"},
	".NET with MySQL":                {`{"Db": "Server=localhost;Port=3306;Database=app;Uid=root;Pwd=pw1;"}`, "MySQL localhost:3306"},
	"pairs that say no kind":         {"dsn := \"host=localhost user=gorm password=pw1 dbname=gorm port=9920 sslmode=disable\"\n", ""},
	"with the kind":                  {"DB_CONNECTION=pgsql\nDB_HOST=127.0.0.1\nDB_PORT=5432\nDB_DATABASE=app\nDB_USERNAME=app\nDB_PASSWORD=pw1\n", "PG localhost:5432"},
	"the kind and no port":           {"DB_TYPE=mysql\nDB_HOST=db.internal\nDB_PASSWORD=pw1\n", "MySQL db.internal:3306"},
	"a port and no kind":             {"DB_HOST=db.internal\nDB_PORT=3306\nDB_PASSWORD=pw1\n", "MySQL db.internal:3306"},
	"a port like one":                {"DB_HOST=localhost\nDB_PORT=5433\nDB_PASS=pw1\n", "PG localhost:5433"},
	"the name says it":               {"POSTGRES_HOST=db.internal\nPOSTGRES_PASSWORD=pw1\nREDIS_HOST=127.0.0.1:6380\nREDIS_PASSWORD=pw2\n", "PG db.internal:5432 Redis localhost:6380"},
	"libpq's names":                  {"PGHOST=10.4.7.8\nPGPORT=5433\nPGPASSWORD=pw1\n", "PG 10.4.7.8:5433"},
	"a URL and a password":           {"spring:\n  datasource:\n    url: jdbc:p6spy:mysql://localhost:3306/eladmin?useSSL=false\n    username: root\n    password: 123456\n", "MySQL localhost:3306"},
	"Spring's Redis":                 {"spring:\n  redis:\n    host: 127.0.0.1\n    port: 6379\n    password: pw1\n", "Redis localhost:6379"},
	"no password":                    {"DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_PASSWORD=\n", "MySQL localhost:3306"},
	"a URL without a password":       {"A=redis://localhost:6379\nB=postgres://postgres@localhost/x\nC=postgresql://postgres:@localhost:5433/x\n", "Redis localhost:6379 PG localhost:5432 PG localhost:5433"},
	"an object in JavaScript":        {"module.exports = {\n  dialect: 'postgres',\n  host: 'localhost',\n  port: 5433,\n  username: 'u',\n  password: 'pw1',\n};\n", "PG localhost:5433"},
	"the kind around it":             {"module.exports = {\n  client: 'pg',\n  connection: {\n    host: '127.0.0.1',\n    user: 'u',\n    password: 'pw1',\n    database: 'app',\n  },\n};\n", "PG localhost:5432"},
	"Django":                         {"DATABASES = {\n    'default': {\n        'ENGINE': 'django.db.backends.postgresql',\n        'PASSWORD': os.environ['PW'],\n        'HOST': 'localhost',\n        'PORT': '',\n    }\n}\n", "PG localhost:5432"},
	"Rails":                          {"default: &default\n  adapter: postgresql\ndevelopment:\n  <<: *default\n  host: localhost\n  password: pw1\n", "PG localhost:5432"},
	"a section":                      {"[database]\nhost = \"db.internal\"\nport = 5432\npassword = \"pw1\"\n\n[redis]\nhost = \"c.internal\"\npassword = \"pw2\"\n", "PG db.internal:5432 Redis c.internal:6379"},
	"the arguments of a call":        {"conn = psycopg2.connect(host=\"localhost\", port=5432, password=\"pw1\")\n", "PG localhost:5432"},
	"a host that is a variable":      {"DB_HOST=$HOST\nDB_PORT=5432\nDB_PASSWORD=pw1\n", ""},
	"a socket":                       {"DB_HOST=/var/run/postgresql\nDB_PORT=5432\nDB_PASSWORD=pw1\nA=postgres:///app?host=/run/pg&password=pw1\n", ""},
	"a change":                       {"@@ -1,2 +1,2 @@\n-A=postgres://app:pw1@a.internal/x\n+A=postgres://app:pw1@b.internal/x\n", ""},
	"MongoDB and others":             {"A=mongodb://root:pw1@localhost:27017\nB=amqp://guest:guest@localhost:5672\nMONGO_HOST=localhost\nMONGO_PASSWORD=pw1\nC=https://user:pw1@example.com\nELASTIC_HOST=localhost\nELASTIC_PASSWORD=pw1\nMSSQL_HOST=localhost\nMSSQL_PASSWORD=pw1\n", ""},
	"a service beside a database":    {"DB_NAME=app\nES_HOST=localhost\nES_PORT=9201\nES_PASS=pw1\nOBJECT_STORAGE_HOST=127.0.0.1\nOBJECT_STORAGE_PASSWORD=pw1\n", ""},
	"another database by its port":   {"<?php\nreturn ['hostname' => 'localhost', 'password' => 'pw1', 'database' => 'app', 'port' => 1433];\n", ""},
	"a service of any kind":          {"printer:\n  host: printer.example.com\n  user: u\n  password: pw1\n", ""},
}

func TestDatabases(t *testing.T) {
	short := map[database.Kind]string{database.Postgres: "PG", database.MySQL: "MySQL", database.Redis: "Redis"}
	for name, c := range databaseCases {
		var got []string
		for _, d := range Databases(c.text, nil) {
			got = append(got, short[d.Kind]+" "+d.String())
		}
		slices.Sort(got)
		want := strings.Split(c.want, " ")
		if g := strings.Join(got, " "); !slices.Equal(strings.Fields(g), strings.Fields(sorted(want))) {
			t.Errorf("%s: got %q, want %q", name, g, sorted(want))
		}
	}
}

// sorted puts pairs of words in order.
func sorted(words []string) string {
	var pairs []string
	for i := 0; i+1 < len(words); i += 2 {
		pairs = append(pairs, words[i]+" "+words[i+1])
	}
	slices.Sort(pairs)
	return strings.Join(pairs, " ")
}
