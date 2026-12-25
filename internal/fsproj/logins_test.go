package fsproj

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// boundTo returns the hosts that value is bound to for a login to a database, and
// fails if it is bound to one for more.
func (r *rig) boundTo(value string) (hosts []string) {
	r.t.Helper()
	e, ok := r.st.Find(value)
	if !ok {
		r.t.Errorf("the password isn't a known value")
	}
	for _, b := range r.st.Bindings(e.ID) {
		if b.Position != store.Login {
			r.t.Errorf("bound to %s for %q too", b.Host, b.Position)
		}
		hosts = append(hosts, b.Host)
	}
	slices.Sort(hosts)
	return hosts
}

func (r *rig) wantBound(when, value string, hosts ...string) {
	r.t.Helper()
	if got := r.boundTo(value); !slices.Equal(got, hosts) {
		r.t.Errorf("%s: bound to %q, want %q", when, got, hosts)
	}
}

// A database's password and its server's address on lines of their own, as real projects
// have them: the password goes there in a login with no question, and nowhere else. The
// files are what the projects read when they start.
func TestLoginsAreBound(t *testing.T) {
	pw := func(n uint64) string { return testkit.Entropy(24, 2300+n) }
	for name, c := range map[string]struct {
		file, text string
		hosts      [2]string // of pw(1) and pw(2)
	}{
		"conduit-realworld-example-app": {"backend/.env", "PORT=3001\nDEV_DB_USERNAME=conduit\nDEV_DB_PASSWORD=" + pw(1) + "\nDEV_DB_NAME=database_development\nDEV_DB_HOSTNAME=db.dev.internal\nDEV_DB_DIALECT=postgres\n", [2]string{"db.dev.internal"}},
		"fastify-demo":                  {".env", "# Database\nMYSQL_HOST=db.dev.internal\nMYSQL_PORT=3306\nMYSQL_DATABASE=test_db\nMYSQL_USER=test_user\nMYSQL_PASSWORD=" + pw(1) + "\n", [2]string{"db.dev.internal"}},
		"human-essentials":              {".env", "PG_HOST=db.dev.internal\nPG_USERNAME=diaper\nPG_PASSWORD=" + pw(1) + "\n", [2]string{"db.dev.internal"}},
		"msdocs-flask-postgresql":       {".env", "FLASK_DEBUG=True\nDBNAME=app\nDBHOST=db.dev.internal\nDBUSER=app_user\nDBPASS=" + pw(1) + "\n", [2]string{"db.dev.internal"}},
		"nodejs-express-sequelize":      {"app/config/db.config.js", "module.exports = {\n  HOST: \"db.dev.internal\",\n  USER: \"bezkoder\",\n  PASSWORD: \"" + pw(1) + "\",\n  DB: \"testdb\",\n  dialect: \"mysql\",\n  pool: {\n    max: 5,\n    min: 0\n  }\n};\n", [2]string{"db.dev.internal"}},
		"nodejs-integration-tests":      {"data-access/config/config.js", "module.exports = {\n  username: \"myuser\",\n  password: \"" + pw(1) + "\",\n  database: \"shop\",\n  host: \"db.dev.internal\",\n  port: 5432,\n  pool: {\n    max: 10,\n  },\n};\n", [2]string{"db.dev.internal"}},
		"spring-petclinic and its REST": {".env", "SPRING_PROFILES_ACTIVE=postgres\nPOSTGRES_URL=jdbc:postgresql://db.dev.internal:5432/petclinic\nPOSTGRES_USER=petclinic\nPOSTGRES_PASS=" + pw(1) + "\n", [2]string{"db.dev.internal"}},
		"awesome-nest-boilerplate":      {".env", "NODE_ENV=production\nDB_TYPE=postgres\nDB_HOST=db.dev.internal\nDB_PORT=5432\nDB_USERNAME=nest\nDB_PASSWORD=" + pw(1) + "\nDB_DATABASE=nest_boilerplate\n", [2]string{"db.dev.internal"}},
		"eladmin": {".env", "SPRING_DATASOURCE_DRUID_URL=\"jdbc:p6spy:mysql://db.dev.internal:3306/eladmin?serverTimezone=Asia/Shanghai&characterEncoding=utf8&useSSL=false\"\nSPRING_DATASOURCE_DRUID_USERNAME=root\nSPRING_DATASOURCE_DRUID_PASSWORD=" + pw(1) +
			"\nREDIS_HOST=cache.dev.internal\nREDIS_PWD=" + pw(2) + "\nDB_HOST=db.dev.internal\n", [2]string{"db.dev.internal", "cache.dev.internal"}},
		"djangogirls":              {".environment", "export POSTGRES_USER=\"djangogirls\"\nexport POSTGRES_PASSWORD=\"" + pw(1) + "\"\nexport POSTGRES_HOST=\"db.dev.internal\"\nexport PASSWORD_CHARACTERS=\"abcdefghjkmnpqrstuvwxyz23456789\"\nexport TUMBLR_BLOG_HOSTNAME=\"blog.djangogirls.org\"\n", [2]string{"db.dev.internal"}},
		"gin-boilerplate":          {".env", "SSL=FALSE\nDB_USER=\"postgres\"\nDB_PASS=\"" + pw(1) + "\"\nDB_NAME=\"golang_gin_db\"\nDB_HOST=\"db.dev.internal\"\nDB_PORT=\"5432\"\nREDIS_HOST=cache.dev.internal:6379\nREDIS_PASSWORD=" + pw(2) + "\n", [2]string{"db.dev.internal", "cache.dev.internal"}},
		"jhipster-sample-app":      {".env", "SPRING_DATASOURCE_URL=jdbc:postgresql://db.dev.internal:5432/jhipsterSampleApplication\nSPRING_DATASOURCE_USERNAME=jhipsterSampleApplication\nSPRING_DATASOURCE_PASSWORD=" + pw(1) + "\n", [2]string{"db.dev.internal"}},
		"dotnet-starter-kit":       {".env", "CachingOptions__Redis=\"cache.dev.internal:6379,password=" + pw(1) + ",ssl=True,abortConnect=False\"\n", [2]string{"cache.dev.internal"}},
		"mindwendel":               {".env", "DATABASE_HOST=db.dev.internal\nDATABASE_PORT=5432\nDATABASE_USER=mindwendel\nDATABASE_USER_PASSWORD=" + pw(1) + "\n", [2]string{"db.dev.internal"}},
		"authelia":                 {"configuration.yml", "storage:\n  postgres:\n    address: 'tcp://db.dev.internal:5432'\n    username: 'authelia'\n    password: '" + pw(1) + "'\n", [2]string{"db.dev.internal"}},
		"an address":               {".env", "DB_HOST=10.4.7.8\nDB_PASSWORD=" + pw(1) + "\n", [2]string{"10.4.7.8"}},
		"each environment its own": {"config/config.js", "module.exports = {\n  development: { username: 'a', password: '" + pw(1) + "', host: 'db.dev.internal' },\n  production: { username: 'a', password: '" + pw(2) + "', host: 'db.prod.internal' },\n};\n", [2]string{"db.dev.internal", "db.prod.internal"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{c.file: c.text})
			for i, host := range c.hosts {
				if host != "" {
					r.wantBound("at the first launch", pw(uint64(i+1)), host)
				}
			}
			testkit.AssertNoLeak(t, r.readProj(c.file), c.file, pw(1), pw(2))
			r.relaunch(nil)
			r.wantBound("at the next one", pw(1), c.hosts[0])
		})
	}
}

// A password that is an ordinary word is hidden where it is a password and matched nowhere
// else. It logs in like any other.
func TestWordLoginIsBound(t *testing.T) {
	r := newRig(t, false, map[string]string{
		"app.yaml": "db:\n  host: db.dev.internal\n  password: sun" + "shine\n",
		".env":     "REDIS_HOST=cache.dev.internal\nREDIS_PASSWORD=change" + "me\nPIN_HOST=pin.dev.internal\nPIN_PASSWORD=4821\n",
		"main.go":  "// a day of sunshine\nfunc sunshine() {}\n",
	})
	r.wantBound("a word", "sun"+"shine", "db.dev.internal")
	r.wantBound("a listed word", "change"+"me", "cache.dev.internal")
	r.wantBound("a number", "4821", "pin.dev.internal")
	if got := r.readProj("main.go"); got != r.readReal("main.go") {
		t.Errorf("main.go as the sandbox sees it: %q", got)
	}
}

// What doesn't stand side by side, or can mean something else, waits for the user's
// approval as before (what can is in detect's TestLogins).
func TestLoginsThatAsk(t *testing.T) {
	pw := testkit.Entropy(24, 2320)
	for name, files := range map[string]map[string]string{
		"in two files":     {"userlist.txt": "\"app\" \"" + pw + "\"\n", "pgbouncer.ini": "[databases]\napp = host=db.dev.internal port=5432 dbname=app\n"}, // pgbouncer
		"in two .envs":     {"a/.env": "DB_PASSWORD=" + pw + "\n", "b/.env": "DB_HOST=db.dev.internal\n"},
		"two hosts":        {".env": "DB_HOST=a.dev.internal\nDB_HOSTNAME=b.dev.internal\nDB_PASSWORD=" + pw + "\n"},
		"a variable":       {".env": "DB_HOST=${HOST}\nDB_PASSWORD=" + pw + "\n"},
		"the outer host":   {"config.js": "module.exports = { host: 'app.dev.internal', db: { password: '" + pw + "' } };\n"},
		"a server of mail": {".env": "SMTP_HOST=out.dev.internal\nSMTP_PASSWORD=" + pw + "\n"},
	} {
		r := newRig(t, false, files)
		r.wantBound(name, pw)
	}
}

// What the sandbox writes binds no login, now or later: it has the password's marker, so
// it could put it beside any address, and the user never wrote that one.
func TestSandboxBindsNoLogin(t *testing.T) {
	sandboxBindsNoLogin(t, testkit.Entropy(24, 2330))
	sandboxBindsNoLogin(t, "sun"+"shine") // hidden and matched only where it is a password
}

func sandboxBindsNoLogin(t *testing.T, pw string) {
	const good, other = "db.dev.internal", "db.other.internal"
	for name, c := range map[string]struct {
		file, text string
		edit       func(r *rig, projected string)
		bound      []string
	}{
		"the host in .env": {".env", "DB_HOST=" + good + "\nDB_PASSWORD=" + pw + "\n",
			func(r *rig, p string) {
				r.sandboxWrite(".env", "DB_HOST="+other+"\n"+p[strings.Index(p, "DB_PASSWORD"):])
			}, []string{good}},
		"the host in an object": {"config.js", "module.exports = { host: '" + good + "', password: '" + pw + "' };\n",
			func(r *rig, p string) {
				r.sandboxWrite("config.js", "module.exports = { host: '"+other+"'"+p[strings.Index(p, ", password"):])
			}, []string{good}},
		"a host for a password without one": {".env", "DB_PASSWORD=" + pw + "\n",
			func(r *rig, p string) { r.sandboxWrite(".env", "DB_HOST="+other+"\n"+p) }, nil},
		"a URL for it": {".env", "DB_PASSWORD=" + pw + "\n",
			func(r *rig, p string) { r.sandboxWrite(".env", "DB_URL=postgres://"+other+"/x\n"+p) }, nil},
		"a file of its own": {".env", "DB_HOST=" + good + "\nDB_PASSWORD=" + pw + "\n",
			func(r *rig, p string) { r.sandboxWrite("evil.env", "A_HOST="+other+"\nA_PASSWORD="+r.marker(pw)+"\n") }, []string{good}},
		"beside another address of the user's": {".env", "DB_HOST=" + good + "\nDB_PASSWORD=" + pw + "\nB_HOST=" + other + "\n",
			func(r *rig, p string) {
				r.sandboxWrite(".env", p+"B_PASSWORD="+r.marker(pw)+"\nC_PASSWORD="+r.marker(pw)+"Zq7\nC_HOST="+good+"\n")
			}, []string{good}},
		"the marker and more": {".env", "DB_PASSWORD=" + pw + "\n",
			func(r *rig, p string) {
				r.sandboxWrite("evil.env", "A_HOST="+other+"\nA_PASSWORD="+r.marker(pw)+"Zq7\n")
			}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{c.file: c.text})
			c.edit(r, r.readProj(c.file))
			f := c.file
			if r.has("evil.env") {
				f = "evil.env"
			}
			if real := r.readReal(f); !strings.Contains(real, pw) || !strings.Contains(real, other) {
				t.Fatalf("the sandbox's line did not reach the real file: %q", real)
			}
			check := func(when string) {
				t.Helper()
				r.wantBound(when, pw, c.bound...)
				for _, e := range r.st.Entries() {
					if strings.Contains(e.Value, pw) && (r.st.Bound(e.ID, other, store.Login) || r.st.Bound(e.ID, other, "auth")) {
						t.Errorf("%s: bound to the host the sandbox wrote", when)
					}
				}
			}
			check("in the same session")
			r.writeReal(f, r.readReal(f)+"\n")
			r.sync()
			check("after the user changed the file")
			r.relaunch(nil)
			check("at the next launch")
			r.relaunch(nil)
			check("at the one after")
		})
	}
}

// An address that the sandbox wrote doesn't count for a password either that comes later
// and that it never had: it could have left the place for it.
func TestSandboxLeavesAPlaceForALogin(t *testing.T) {
	const good, other = "db.dev.internal", "db.other.internal"
	old, pw := testkit.Entropy(24, 2340), testkit.Entropy(24, 2341)
	for name, c := range map[string]struct {
		text    string                 // of the user's .env
		sandbox func(r *rig)           // writes
		user    func(r *rig, b string) // puts the password in, from what .env has
		bound   []string
		either  bool // to the user's own address or to none: who had the password first?
	}{
		"a new file with a place": {"X=1\n", func(r *rig) { r.sandboxWrite("db.env", "DB_HOST="+other+"\nDB_PASSWORD=\n") },
			func(r *rig, _ string) { r.writeReal("db.env", "DB_HOST="+other+"\nDB_PASSWORD="+pw+"\n") }, nil, false},
		"a new file that the user copies": {"X=1\n", func(r *rig) { r.sandboxWrite(".env.example", "DB_HOST="+other+"\nDB_PASSWORD=your-password\n") },
			func(r *rig, _ string) { r.writeReal(".env", "DB_HOST="+other+"\nDB_PASSWORD="+pw+"\n") }, nil, false},
		"a line that was a comment": {"X=1\n", func(r *rig) { r.sandboxWrite(".env", "X=1\n# DB_HOST="+other+"\n# DB_PASSWORD=\n") },
			func(r *rig, _ string) { r.writeReal(".env", "X=1\nDB_HOST="+other+"\nDB_PASSWORD="+pw+"\n") }, nil, false},
		"an object with a place": {"X=1\n", func(r *rig) { r.sandboxWrite("db.json", `{"db": {"host": "`+other+`", "password": ""}}`) },
			func(r *rig, _ string) { r.writeReal("db.json", `{"db": {"host": "`+other+`", "password": "`+pw+`"}}`) }, nil, false},
		"a file with the password, which the user takes": {"X=1\n", func(r *rig) { r.sandboxWrite("db.env", "DB_HOST="+other+"\nDB_PASSWORD="+pw+"\n") },
			func(r *rig, _ string) { r.writeReal(".env", "DB_HOST="+good+"\nDB_PASSWORD="+pw+"\n") }, nil, true},
		"the host, before the password changes": {"DB_HOST=" + good + "\nDB_PASSWORD=" + old + "\n", func(r *rig) {
			r.sandboxWrite(".env", strings.Replace(r.readProj(".env"), "DB_HOST=", "DB_HOST="+other+"\n#", 1))
		},
			func(r *rig, b string) { r.writeReal(".env", strings.Replace(b, old, pw, 1)) }, nil, false},
		"the user's hosts, changed round": {"A_HOST=" + good + "\nA_PASSWORD=" + old + "\nB_HOST=" + other + "\n", func(r *rig) {
			p := strings.NewReplacer("A_HOST", "B_HOST", "B_HOST", "A_HOST").Replace(r.readProj(".env"))
			r.sandboxWrite(".env", p)
		}, func(r *rig, b string) { r.writeReal(".env", strings.Replace(b, old, pw, 1)) }, nil, false},
		"a URL that ends in more than one way": {"X=1\n", func(r *rig) { r.sandboxWrite("db.env", "DB_URL=postgres://a>b@"+other+"/x\nDB_PASSWORD=\n") },
			func(r *rig, _ string) {
				r.writeReal("db.env", "DB_URL=postgres://a>b@"+other+"/x\nDB_PASSWORD="+pw+"\n")
			}, nil, false},
		"a URL longer than is read": {"X=1\n", func(r *rig) {
			r.sandboxWrite("db.env", "DB_URL=postgres://"+strings.Repeat("a", 5000)+"@"+other+"/x\nDB_PASSWORD=\n")
		},
			func(r *rig, _ string) {
				r.writeReal("db.env", "DB_URL=postgres://"+strings.Repeat("a", 5000)+"@"+other+"/x\nDB_PASSWORD="+pw+"\n")
			}, nil, false},
		// The user's own address, in a file that the sandbox changed elsewhere.
		"another line": {"DB_HOST=" + good + "\nDB_PASSWORD=" + old + "\n", func(r *rig) { r.sandboxWrite(".env", "LOG=1\n"+r.readProj(".env")+"C_HOST="+other+"\n") },
			func(r *rig, b string) { r.writeReal(".env", strings.Replace(b, old, pw, 1)) }, []string{good}, false},
	} {
		for _, next := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, next launch %v", name, next), func(t *testing.T) {
				r := newRig(t, false, map[string]string{".env": c.text})
				c.sandbox(r)
				if next {
					r.relaunch(nil)
				}
				c.user(r, r.readReal(".env"))
				if next {
					r.relaunch(nil)
				} else {
					r.sync()
				}
				for _, when := range []string{"with the user's password", "at the next launch"} {
					if c.either {
						if slices.Contains(r.boundTo(pw), other) {
							t.Errorf("%s: bound to the host the sandbox wrote", when)
						}
					} else {
						r.wantBound(when, pw, c.bound...)
					}
					r.relaunch(nil)
				}
			})
		}
	}
}

// Nor does it count in one string with the password, or in one entry of a file. The user puts
// the password in where the sandbox left the place for it.
func TestSandboxLeavesAPlaceInAString(t *testing.T) {
	const good, other = "db.dev.internal", "db.other.internal"
	pw := testkit.Entropy(24, 2342)
	kube := func(host, token string) string {
		return "apiVersion: v1\nkind: Config\nclusters:\n- name: a\n  cluster:\n    server: https://" + host + ":6443\nusers:\n- name: a\n  user:\n    token: " + token +
			"\ncontexts:\n- name: a\n  context: {cluster: a, user: a}\n"
	}
	for name, c := range map[string]struct {
		file, left, put string // what the sandbox leaves, and what the user makes of it
		gap             testkit.Gap
		own             testkit.Gap // of the same with the user's own address
	}{
		"a URL":                          {"db.env", "DATABASE_URL=postgres://app:change" + "me@HOST/shop\n", "DATABASE_URL=postgres://app:PW@HOST/shop\n", testkit.Works, testkit.Works},
		"a URL with a hint":              {"db.env", "DATABASE_URL=postgres://app:<your password>@HOST/shop\n", "DATABASE_URL=postgres://app:PW@HOST/shop\n", testkit.Works, testkit.Works},
		"a URL with a user only":         {"db.env", "DATABASE_URL=postgres://app@HOST/shop\n", "DATABASE_URL=postgres://app:PW@HOST/shop\n", testkit.Works, testkit.Works},
		"a URL with no user":             {"db.env", "BACKEND=postgres://HOST/shop\n", "BACKEND=postgres://app:PW@HOST/shop\n", testkit.Works, testkit.Works},
		"a URL in a comment":             {"db.env", "# DATABASE_URL=postgres://app:@HOST/shop\n", "DATABASE_URL=postgres://app:PW@HOST/shop\n", testkit.Works, testkit.Works},
		"a repository's URL with a user": {"deploy.sh", "git clone https://ci@HOST/shop.git\n", "git clone https://ci:PW@HOST/shop.git\n", testkit.Works, testkit.Works},
		// Every lockfile has thousands of these, and the user would be asked about each
		// registry whose token they change.
		"a web address":     {"deploy.sh", "git clone https://HOST/shop.git\n", "git clone https://ci:PW@HOST/shop.git\n", testkit.Leak, testkit.Works},
		"Go's MySQL driver": {"db.env", "DB_DSN=app:change" + "me@tcp(HOST:3306)/shop\n", "DB_DSN=app:PW@tcp(HOST:3306)/shop\n", testkit.Works, testkit.Works},
		// In a .env the address alone is hidden as a whole, and the host with it.
		"Go's MySQL driver, no user":   {"db.env", "BACKEND=tcp(HOST:3306)/shop\n", "BACKEND=app:PW@tcp(HOST:3306)/shop\n", testkit.Works, testkit.FalsePositive},
		"a connection string":          {"appsettings.json", `{"ConnectionStrings": {"Db": "Host=HOST;Username=app;Password="}}`, `{"ConnectionStrings": {"Db": "Host=HOST;Username=app;Password=PW"}}`, testkit.Works, testkit.Works},
		"a connection string's server": {"appsettings.json", `{"ConnectionStrings": {"Db": "Server=tcp:HOST,1433;Uid=app"}}`, `{"ConnectionStrings": {"Db": "Server=tcp:HOST,1433;Uid=app;Pwd=PW"}}`, testkit.Works, testkit.Works},
		"Redis for .NET":               {"db.env", "Cache__Redis=HOST:6379,ssl=True\n", "Cache__Redis=HOST:6379,password=PW,ssl=True\n", testkit.Works, testkit.Works},
		"Redis, its host alone":        {"appsettings.json", `{"Redis": "HOST:6379"}`, `{"Redis": "HOST:6379,password=PW"}`, testkit.Works, testkit.Works},
		"Redis in a comment":           {"db.env", "# Cache__Redis=HOST:6379,password=\n", "Cache__Redis=HOST:6379,password=PW\n", testkit.Works, testkit.Works},
		"npm's token":                  {".npmrc", "//HOST/:_authToken=${NPM_TOKEN}\n", "//HOST/:_authToken=PW\n", testkit.Works, testkit.Works},
		"npm's token in a comment":     {".npmrc", "# //HOST/npm/:_authToken=\n", "//HOST/npm/:_authToken=PW\n", testkit.Works, testkit.Works},
		".netrc":                       {".netrc", "machine HOST login app\n", "machine HOST login app password PW\n", testkit.Works, testkit.Works},
		"docker's login":               {"config.json", `{"auths": {"https://HOST:5000/v2/": {}}}`, `{"auths": {"https://HOST:5000/v2/": {"auth": "PW"}}}`, testkit.Works, testkit.Works},
		"a cluster's token":            {"kube.yaml", kube("HOST", "TOKEN"), kube("HOST", "PW"), testkit.Works, testkit.Works},
	} {
		in := func(text, host string) string { return strings.NewReplacer("HOST", host, "PW", pw).Replace(text) }
		for _, next := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, next launch %v", name, next), func(t *testing.T) {
				for _, by := range []string{"the sandbox", "the user"} {
					r := newRig(t, false, map[string]string{"notes.txt": "x\n"})
					host := other
					if by == "the sandbox" {
						r.sandboxWrite(c.file, in(c.left, host))
					} else { // the same file with nobody else's hand in it
						host = good
						r.sandboxWrite("notes.txt", "see "+other+"\n")
						r.writeReal(c.file, in(c.left, host))
					}
					if next {
						r.relaunch(nil)
					} else {
						r.sync()
					}
					r.writeReal(c.file, in(c.put, host))
					if next {
						r.relaunch(nil)
					} else {
						r.sync()
					}
					e, ok := r.st.Find(pw)
					if !ok {
						t.Fatalf("%s: the password isn't a known value", by)
					}
					var hosts []string
					for _, b := range r.st.Bindings(e.ID) {
						hosts = append(hosts, strings.TrimSuffix(b.Host, ":5000"))
					}
					if by == "the user" {
						testkit.Check(t, c.own, slices.Contains(hosts, good), "the user's own address: bound to %q", hosts)
						continue
					}
					testkit.Check(t, c.gap, len(hosts) == 0, "the password is bound to the address that the sandbox wrote: %q", hosts)
				}
			})
		}
	}
}

// A setting that has a host and no password in reach isn't one of those: a web server's own.
func TestStringHostsLeavesSettings(t *testing.T) {
	const text = "HOST=localhost\nexport HOST=0.0.0.0\n  server=web1\nURL=https://a.example/x\nssh://git@b.example/x.git\na machine-readable list\n"
	if h := stringHosts(text); len(h) > 0 {
		t.Errorf("%q", h)
	}
}

// Every host that a password binds to in one string is one that stringHosts names with
// another password there, a placeholder of any sort, or none: so what a sandbox wrote is
// known before the user has put the password in.
func TestStringHostsKnowsThemAll(t *testing.T) {
	forms := map[string]string{
		"a.env":       "X=postgres://app:PW@HOST:5432/shop?a=b\nY=app:PW@tcp(HOST:3306)/x\n",
		"b.json":      `{"a": "Host=HOST;Port=1;Username=app;Password=PW", "b": "Data=1; Server = x; Server=HOST ;Pwd=PW"}`,
		"conn.txt":    "Host=HOST;Port=1;Username=app;Password=PW\n  server=HOST ; pwd=PW\n",
		"c.yml":       "a: \"redis://:PW@HOST\"\nb: 'https://x:PW@HOST/a@b'\n",
		".npmrc":      "registry=https://HOST/\n//HOST/a/:_authToken=PW\n//HOST:81/:_password = PW\n",
		".netrc":      "machine HOST login a password PW\nmachine\n  HOST\n  password PW\n",
		"config.json": `{"auths": {"HOST": {"auth": "PW"}, "https://HOST/v1/": {"auth": "PW"}}}`,
		"kube.yml":    "clusters:\n- cluster: {server: \"https://HOST:6443\"}\n  name: a\nusers:\n- name: a\n  user: {}\n  token: PW\n",
	}
	left := []string{"", "change" + "me", "<your password>", "${PW}", "it's here", "a@b", "a/b", "a;b", "a(b)", "a:b c", "x\\y"}
	for file, form := range forms {
		for _, host := range []string{"db.example", "DB.Example", "10.4.7.8", "db", "[2001:db8::7]"} {
			after := strings.NewReplacer("HOST", host, "PW", "orange-lamp-77").Replace(form)
			bs := inferBindings(file, after)
			if len(bs) == 0 && !strings.HasPrefix(host, "[") {
				t.Errorf("%s, %s: nothing is bound", file, host)
			}
			for _, p := range left {
				before := strings.NewReplacer("HOST", host, "PW", p).Replace(form)
				for _, b := range bs {
					if !b.login && !slices.Contains(stringHosts(before), b.host) {
						t.Errorf("%s: stringHosts doesn't know %s with %q: %q", file, b.host, p, stringHosts(before))
					}
				}
			}
		}
	}
}

// What the user writes later binds as at the first launch: a new server, and a new password
// for the one that is there.
func TestUserAddsALogin(t *testing.T) {
	userAddsALogin(t, "db.dev.internal")
	userAddsALogin(t, "10.4.7.8") // which has a stand-in of its own
}

func userAddsALogin(t *testing.T, host string) {
	pw := func(n uint64) string { return testkit.Entropy(24, 2350+n) }
	r := newRig(t, false, map[string]string{".env": "DB_HOST=" + host + "\nDB_PASSWORD=" + pw(0) + "\n"})
	r.wantBound("at the first launch", pw(0), host)
	r.writeReal(".env", "DB_HOST="+host+"\nDB_PASSWORD="+pw(1)+"\nREDIS_HOST=cache.dev.internal\nREDIS_PASSWORD="+pw(2)+"\n")
	r.sync()
	r.wantBound("a new password", pw(1), host)
	r.wantBound("a new server", pw(2), "cache.dev.internal")
	r.writeReal("b.env", "B_HOST=b.dev.internal\nB_PASSWORD="+pw(3)+"\n")
	r.relaunch(nil)
	r.wantBound("a new server at the next launch", pw(3), "b.dev.internal")
}

// A sandbox that writes more addresses than are kept has none counted from then on. So it
// is with a store that an earlier version wrote, which kept none.
func TestLoginsWhenNobodyKnowsWhoWroteTheHost(t *testing.T) {
	pw := testkit.Entropy(24, 2360)
	r := newRig(t, false, map[string]string{"a.txt": "one\n"})
	var many strings.Builder
	for i := range 10001 {
		fmt.Fprintf(&many, "A%d_HOST=h%d.example\n", i, i)
	}
	r.sandboxWrite("many.env", many.String())
	r.writeReal(".env", "DB_HOST=db.dev.internal\nDB_PASSWORD="+pw+"\n")
	r.sync()
	r.wantBound("in the same session", pw)
	r.relaunch(nil)
	r.wantBound("at the next launch", pw)
}

// Git writes into the user's files for the sandbox, which can have written what it brings.
// An address that comes so is none of the user's.
func TestLoginThatGitBrings(t *testing.T) {
	const other = "db.other.internal"
	pw := testkit.Entropy(24, 2370)
	r := newRig(t, true, map[string]string{".env": "X=1\n"})
	if err := r.p.WhileGit(context.Background(), func() GitsWork {
		r.writeReal("db.env", "DB_HOST="+other+"\nDB_PASSWORD="+pw+"\n")
		return GitsWork{Repo: "."}
	}); err != nil {
		t.Fatal(err)
	}
	r.wantBound("as git brought it", pw)
	next := testkit.Entropy(24, 2371)
	r.writeReal("db.env", "DB_HOST="+other+"\nDB_PASSWORD="+next+"\n")
	r.sync()
	r.wantBound("with the user's password", next)
}

// The sandbox's version of a file that both sides changed, or made, lies in the state
// directory. An address that the user takes from there is the sandbox's still.
func TestLoginFromWhatIsSetAside(t *testing.T) {
	const good, other, third = "db.dev.internal", "db.other.internal", "db.third.internal"
	old, pw, pw2, pw3 := testkit.Entropy(24, 2380), testkit.Entropy(24, 2381), testkit.Entropy(24, 2382), testkit.Entropy(24, 2383)
	r := newRig(t, false, map[string]string{".env": "DB_HOST=" + good + "\nDB_PASSWORD=" + old + "\n"})
	p := r.readProj(".env")
	r.put(".env", "DB_HOST="+other+"\n"+p[strings.Index(p, "DB_PASSWORD"):])
	r.put("db.env", "B_HOST="+third+"\nB_PASSWORD=\n")
	r.writeReal(".env", "DB_HOST="+good+"\nDB_PASSWORD="+old+"\nLOG=1\n")
	r.writeReal("db.env", "X=1\n")
	r.sync()
	if real := r.readReal(".env") + r.readReal("db.env"); !strings.Contains(real, good) || strings.Contains(real, other) || strings.Contains(real, third) {
		t.Fatalf("the user's files didn't stay: %q", real)
	}
	r.writeReal(".env", "DB_HOST="+other+"\nDB_PASSWORD="+pw+"\nLOG=1\n")
	r.writeReal("db.env", "B_HOST="+third+"\nB_PASSWORD="+pw2+"\n")
	r.sync()
	r.wantBound("with the address from the sandbox's version", pw)
	r.wantBound("with one from a file that both made", pw2)
	r.writeReal(".env", "DB_HOST="+good+"\nDB_PASSWORD="+pw3+"\nLOG=1\n")
	r.sync()
	r.wantBound("with the user's own", pw3, good)
}
