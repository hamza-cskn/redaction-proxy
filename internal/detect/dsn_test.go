package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// The data source name of Go's MySQL driver has no scheme. Its password
// alone is hidden, in a secret file as in any other: the user, the server
// and the database are what the program needs to connect with a marker.
// PW is where the password stands; the name ends in the repository the line
// is from.
func TestMySQLDriverDSN(t *testing.T) {
	pw := testkit.Entropy(20, 1720)
	for _, tc := range []struct{ name, text string }{
		{"Go (sqlc)", `	source := "root:PW@tcp(127.0.0.1:3306)/mysql?multiStatements=true&parseTime=true"`},
		{"sql.Open", `db, err := sql.Open("mysql", "app:PW@tcp(db.example.com:3306)/app")`},
		{"YAML (go-admin)", "    source: app:PW@tcp(127.0.0.1:3306)/dbname?charset=utf8&parseTime=True&loc=Local&timeout=1000ms"},
		{"a workflow's port (sqlc)", `  MYSQL_SERVER_URI: root:PW@tcp(localhost:${{ job.services.mysql.ports['3306'] }})/mysql`},
		{"a command", "go run ./cmd/migrate -dsn=app:PW@tcp(db.example.com:3306)/app up"},
		{"a variable", "MYSQL_DSN=app:PW@tcp(db.example.com:3306)/app?tls=true"},
		{"a variable that says nothing", "APP_DB='app:PW@tcp(db.example.com:3306)/app'"},
		{"a time zone in it", "MYSQL_DSN=app:PW@tcp(db.example.com:3306)/app?parseTime=true&loc=Asia%2FShanghai"},
		{"JSON", `{"dsn":"app:PW@tcp(db.example.com:3306)/app"}`},
		{"JSON in JSON", `{"body":"{\"dsn\":\"app:PW@tcp(db.example.com:3306)/app\"}"}`},
		{"Markdown", "Set it to `app:PW@tcp(db.example.com:3306)/app`, or 'x:y'."},
		{"HTML", "<code>app:PW@tcp(db.example.com:3306)/app</code>"},
		{"no port", "app:PW@tcp(db.example.com)/app"},
		{"no network", "app:PW@(db.example.com:3306)/app"},
		{"IPv6", "app:PW@tcp([::1]:3306)/app"},
		{"a socket (dbmate)", `"bob:PW@unix(/var/run/mysqld/mysqld.sock)/foo?charset=utf8"`},
		{"a dialer's network", "app:PW@cloudsql(project:europe-west1:main)/app"},
		{"the local server (goose)", `goose mysql "app:PW@/dbname?parseTime=true" status`},
		{"no database", `"app:PW@tcp(db.example.com:3306)/"`},
		{"the server from a call", `"app:PW@tcp(" + net.JoinHostPort(os.Getenv("DB_HOST"), port(3306)) + ")/app"`},
		{"the server from a format", `fmt.Sprintf("app:PW@tcp(%s:%d)/app", host, port)`},
		{"the user from a variable", `os.Getenv("DB_USER") + ":PW@tcp(db.example.com:3306)/app"`},
		{"the user from a template", `"{{ .Values.user }}:PW@tcp({{ .Values.host }}:3306)/app"`},
		{"two on a line", `"a:b", "app:PW@tcp(one.example.com)/app", "app:PW@tcp(two.example.com)/app"`},
		{"signs in it (dbmate)", `"bob+alice:PW^[*()@tcp(host:123)/foo?charset=utf8"`},
		{"an at sign in it (dbmate)", `"duhfsd7s:PW!@123!@@tcp(host:123)/foo?charset=utf8"`},
		{"a slash and a colon in it", "app:PW/x:y@tcp(db.example.com:3306)/app"},
		{"a space in it", `"app:two PW words@tcp(db.example.com:3306)/app"`},
		{"a quote in it", `'app:x"PW@tcp(db.example.com:3306)/app'`},
		{"an escaped quote in it", `"app:x\"PW@tcp(db.example.com:3306)/app"`},
		{"it looks like a variable", "app:$PW@tcp(db.example.com:3306)/app"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
				res, _ := redactFresh(t, Config{}, strings.ReplaceAll(tc.text, "PW", pw)+"\n", p)
				testkit.AssertNoLeak(t, res.Text, "the text", pw)
				// The whole password is one marker, and nothing else is.
				from, to := strings.Index(tc.text, "PW"), strings.LastIndex(tc.text, "PW")+len("PW")
				from = strings.LastIndex(tc.text[:from], ":") + 1
				if i := strings.LastIndex(tc.text, "@tcp("); i > to && !strings.HasPrefix(tc.name, "two") {
					to = i
				}
				want := tc.text[:from] + "<password>" + tc.text[to:] + "\n"
				if strings.HasPrefix(tc.name, "two") {
					want = strings.ReplaceAll(tc.text, "PW", "<password>") + "\n"
				}
				if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); got != want {
					t.Errorf("got  %swant %s", got, want)
				}
			}
		})
	}
}

// In an environment file the value has no quotes around it, or others than
// the one in the password. What only has the shape by chance is judged as
// before: the short form needs a user and a database that read as names.
func TestMySQLDriverDSNInEnvironmentFile(t *testing.T) {
	pw := testkit.Entropy(20, 1721)
	for _, c := range [][2]string{
		{`MYSQL_DSN=app:x"PW@tcp(db.example.com:3306)/app`, `MYSQL_DSN=app:<password>@tcp(db.example.com:3306)/app`},
		{`MYSQL_DSN=app:x PW@tcp(db.example.com:3306)/app`, `MYSQL_DSN=app:<password>@tcp(db.example.com:3306)/app`},
		{`DB="app:PW@/app"`, `DB="app:<password>@/app"`},
	} {
		res, _ := redactFresh(t, Config{}, strings.Replace(c[0], "PW", pw, 1)+"\n", ProfileSecretHeavy)
		if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); got != c[1]+"\n" {
			t.Errorf("%s: got %s", c[0], got)
		}
	}
	for _, v := range []string{"x9@/" + pw, "x9:q@/" + pw + "/q", "x9:" + pw + "@/" + testkit.Entropy(9, 1723), pw + "@(q)/", "https://hooks.example.com/" + pw + "@(q)/x"} {
		expectRedacted(t, testkit.Works, Config{}, "SERVICE_THING="+v+"\n", ProfileSecretHeavy, pw)
	}
	// Two in one value: neither password shows.
	expectRedacted(t, testkit.Works, Config{}, "DSNS=a:"+pw+"@tcp(h1:3306)/x,b:"+pw+"z@tcp(h2:3306)/x\n", ProfileSecretHeavy, pw)
	expectRedacted(t, testkit.Works, Config{}, "dsns: a:"+pw+"@tcp(h1:3306)/x,b:"+pw+"z@tcp(h2:3306)/x\n", ProfileDefault, pw)
}

// Known gaps of the data source name, on both sides.
func TestMySQLDriverDSNKnownGaps(t *testing.T) {
	pw := testkit.Entropy(20, 1722)
	// Without quotes around it, a quote in the password ends the text that
	// is searched, as in a URL. In an environment file it is hidden.
	expectRedacted(t, testkit.Leak, Config{}, "  source: app:"+pw+`"x@tcp(db.example.com:3306)/app`+"\n", ProfileDefault, pw)
	expectRedacted(t, testkit.Works, Config{}, "MYSQL_DSN=app:"+pw+`"x@tcp(db.example.com:3306)/app`+"\n", ProfileSecretHeavy, pw)
	// The driver's own documentation, copied into others (sqlc). The words
	// are a password here as they are in a URL.
	expectKept(t, testkit.FalsePositive, Config{}, `db, err := sql.Open("mysql", "user:password@/dbname?parseTime=true")`+"\n", ProfileDefault)
	expectRedacted(t, testkit.Works, Config{}, `db, err := sql.Open("mysql", "user:`+pw+`@/dbname?parseTime=true")`+"\n", ProfileDefault, pw)
	// Two in one value are hidden whole: the hosts are, too.
	expectKept(t, testkit.FalsePositive, Config{}, "DSNS=a:"+pw+"@tcp(h1:3306)/x,b:"+pw+"z@tcp(h2:3306)/x\n", ProfileSecretHeavy, "@tcp(h1:3306)/x", "@tcp(h2:3306)/x")
}

// What holds no password stays as it is, and so does what only looks like
// a data source name (the first lines are from sqlc, the first with "src/"
// is from Stirling-PDF).
func TestMySQLDriverDSNWithoutPassword(t *testing.T) {
	for _, text := range []string{
		`db, err := sql.Open("mysql", "root@tcp(localhost:3306)/mysql")`,
		"MYSQL_DSN=root@tcp(localhost:3306)/mysql?parseTime=true",
		"MYSQL_DSN=goadmin:@tcp(db.example.com:3306)/go-admin",
		"MYSQL_DSN=root:root@tcp(127.0.0.1:3306)/app",
		"  uri: root:${MYSQL_ROOT_PASSWORD}@tcp(${MYSQL_HOST}:${MYSQL_PORT})/test?multiStatements=true",
		"MYSQL_DSN=root:${MYSQL_ROOT_PASSWORD}@tcp(127.0.0.1:3306)/test",
		`dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?charset=utf8mb4&parseTime=True&loc=Local", user, pass, host, port, name)`,
		`dsn := fmt.Sprintf("%s:%s@(%s)/%s?charset=%s&parseTime=%t&loc=%s", user, pass, addr, name, charset, true, "Local")`,
		`dsn := fmt.Sprintf("root:%v@tcp(localhost:3306)/app", pass)`,
		`return m.Username + ":" + m.Password + "@tcp(" + m.Path + ":" + m.Port + ")/" + m.Dbname + "?" + m.Config`,
		`"goadmin:" + secret + "@tcp(db.example.com:3306)/go-admin?charset=utf8mb4&parseTime=True",`,
		`f"{user}:{password}@tcp({host}:{port})/{db}"`,
		"`${user}:${config.db.password}@tcp(${host}:3306)/${db}`",
		`dsn: "{{ .Values.user }}:{{ .Values.password }}@tcp({{ .Values.host }}:3306)/app"`,
		`dsn: "root:{{ .Values.password }}@tcp({{ .Values.host }}:3306)/app"`,
		"-dsn $DB_USER:$DB_PASS@tcp($DB_HOST:3306)/$DB_NAME",
		`      "src/editor/@(core|proprietary)/**/*.stories.@(ts|tsx)",`,
		`"files:src/@(core|shared)/**/*.ts",`,
		`import { x } from '@/components/x'; const y = {a:'@/b'};`,
		`const re = /^([^:]+):([^@]+)@([^/]+)/; const re2 = /(\w+):(\w+)@(\w+)/;`,
		`.replace(/(https?:\/\/)([^\s/@]+):([^\s/@]+)@/gi, '$1')`,
		"Contact: dev@example.com (see https://example.com/@(x)/y)",
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			if strings.Contains(text, "dev@") {
				expectKept(t, testkit.Works, Config{}, text+"\n", p, "Contact: ", "https://example.com/@(x)/y")
				continue
			}
			expectKept(t, testkit.Works, Config{}, text+"\n", p)
		}
	}
}
