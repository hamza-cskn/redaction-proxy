package fsproj

import (
	"fmt"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// bindings are the hosts that value is bound to, at whatever position.
func (r *rig) bindings(value string) string {
	r.t.Helper()
	e, ok := r.st.Find(value)
	if !ok {
		r.t.Fatal("the password isn't a known value")
	}
	var hosts []string
	for _, b := range r.st.Bindings(e.ID) {
		hosts = append(hosts, b.Host)
	}
	return strings.Join(hosts, " ")
}

// On the user's own computer a password is for the server at one port. Which one says the
// file, or the kind of the database where it has no port. What can't be told is bound to
// "localhost" alone, by which no login gets it without a question.
func TestPasswordOfALocalDatabase(t *testing.T) {
	const asks = "localhost"
	pw := testkit.Entropy(24, 2700)
	for name, c := range map[string]struct{ file, text, want string }{
		"a URL":                         {".env", "PROD_URL=postgres://app:PW@localhost:15433/prod\n", "localhost:15433"},
		"a URL without a port":          {".env", "A=postgresql+asyncpg://app:PW@127.0.0.1/app\n", "localhost:5432"},
		"Redis' and MySQL's":            {".env", "A=redis://:PW@[::1]/0\n", "localhost:6379"},
		"MySQL's":                       {".env", "A=mysql://app:PW@host.docker.internal/x\n", "localhost:3306"},
		"a URL whose port is a setting": {".env", "DB_PORT=15433\nA=postgres://app:PW@localhost:$DB_PORT/app\n", asks},
		"a website's":                   {".env", "A=http://app:PW@localhost:3000/\n", asks},
		"Go's driver":                   {".env", "DSN=app:PW@tcp(127.0.0.1:3307)/app\n", "localhost:3307"},
		"a string of pairs":             {".env", "A=Host=localhost;Port=15433;Username=app;Password=PW\n", "localhost:15433"},
		"pairs without a port":          {".env", "POSTGRES=Host=localhost;Username=app;Password=PW\n", "localhost:5432"},
		"pairs of nobody knows what":    {".env", "A=Host=localhost;Username=app;Password=PW\n", asks},
		// fullstackhero/dotnet-starter-kit
		"pairs beside a Redis":         {".env", "Provider=POSTGRESQL\nA=\"Server=localhost;Database=x;User Id=app;Password=PW\"\nRedis=localhost:6379,password=x\n", "localhost:5432"},
		"pairs beside a Redis alone":   {".env", "A=Host=localhost;Username=app;Password=PW\nRedis=localhost:6379\n", asks},
		"pairs beside two others":      {".env", "A=Host=localhost;Username=app;Password=PW\nB=mysql\nC=postgres\n", asks},
		"settings":                     {".env", "DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=13306\nDB_PASSWORD=PW\n", "localhost:13306"},
		"a port in another word order": {".env", "DB_HOST=localhost\nDB_HOST_PORT=15433\nDB_PASSWORD=PW\nPG=1\n", "localhost:15433"},
		"a port behind the host":       {".env", "DB_HOST=localhost:15433\nDB_PASSWORD=PW\n", "localhost:15433"},
		"the kind by the name":         {".env", "REDIS_HOST=localhost\nREDIS_PASSWORD=PW\nDB_URL=postgres://localhost/x\n", "localhost:6379"},
		"the kind by the text":         {"config.js", "module.exports = { host: 'localhost', password: 'PW', dialect: 'postgres' };\n", "localhost:5432"},
		"a number in code":             {"config.js", "module.exports = {\n  host: 'localhost',\n  port: 15433,\n  password: 'PW',\n};\n", "localhost:15433"},
		"JSON":                         {"config.json", `{"host": "localhost", "port": 15433, "password": "PW"}`, "localhost:15433"},
		"YAML":                         {"db.yml", "host: localhost\nport: 15433\npassword: PW\n", "localhost:15433"},
		"a URL beside the password":    {".env", "SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:15433/app\nSPRING_DATASOURCE_PASSWORD=PW\n", "localhost:15433"},
		"a reference":                  {".env", "PG_PASSWORD=PW\nDATABASE_URL=postgres://app:${PG_PASSWORD}@localhost:15433/app\n", "localhost:15433"},
		"another server's port":        {".env", "DB_HOST=localhost\nDB_PASSWORD=PW\nDB_PORT=5433\nREDIS_PORT=6380\n", "localhost:5433"},
		"two ports":                    {".env", "DB_HOST=localhost\nDB_PASSWORD=PW\nDB_PORT=5432\nDB_PORT=5433\n", asks},
		"a port that is a variable":    {"config.js", "x = { host: 'localhost', port: process.env.DB_PORT || 5433, password: 'PW', dialect: 'postgres' };\n", asks},
		"two kinds and no port":        {".env", "DB_HOST=localhost\nDB_PASSWORD=PW\nA=postgres\nB=redis\n", asks},
		"no kind and no port":          {".env", "DB_HOST=localhost\nDB_PASSWORD=PW\n", asks},
		"another host's stays":         {".env", "DB_HOST=db.dev.internal\nDB_PORT=15433\nDB_PASSWORD=PW\n", "db.dev.internal"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{c.file: strings.ReplaceAll(c.text, "PW", pw)})
			if got := r.bindings(pw); got != c.want {
				t.Errorf("bound to %q, want %q", got, c.want)
			}
		})
	}
}

// A port that the sandbox wrote leads no password of the user's anywhere, as an address that
// it wrote doesn't.
func TestPortThatTheSandboxWrote(t *testing.T) {
	pw := testkit.Entropy(24, 2710)
	for name, c := range map[string]struct{ was, by, then, want string }{
		"in a setting":                {"DB_HOST=localhost\nDB_PORT=5432\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=15433\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=15433\nDB_PASSWORD=PW\n", ""},
		"in a URL":                    {"A=postgres://app:@localhost:5432/x\n", "A=postgres://app:@localhost:15433/x\n", "A=postgres://app:PW@localhost:15433/x\n", ""},
		"not that one":                {"DB_HOST=localhost\nDB_PORT=5432\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=5432\nDB_PASSWORD=\nPORT=3000\n", "DB_HOST=localhost\nDB_PORT=5432\nDB_PASSWORD=PW\nPORT=3000\n", "localhost:5432"},
		"with a zero in front":        {"DB_HOST=localhost\nDB_PORT=15433\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=05432\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=05432\nDB_PASSWORD=PW\n", ""},
		"with a zero in a URL":        {"A=postgres://app:@localhost:15433/x\n", "A=postgres://app:@localhost:05432/x\n", "A=postgres://app:PW@localhost:05432/x\n", ""},
		"the zero is the user's then": {"DB_HOST=localhost\nDB_PORT=15433\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=05432\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=5432\nDB_PASSWORD=PW\n", ""},
		"taken out":                   {"DB_HOST=localhost\nDB_PORT=15433\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_CONNECTION=pgsql\nDB_PASSWORD=PW\n", ""},
		"taken out of a URL":          {"A=postgres://app:@localhost:15433/x\n", "A=postgres://app:@localhost/x\n", "A=postgres://app:PW@localhost/x\n", ""},
		"in a comment":                {"DB_HOST=localhost\nDB_PORT=15433\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\n#DB_PORT=15433\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\n#DB_PORT=15433\nDB_CONNECTION=pgsql\nDB_PASSWORD=PW\n", ""},
		"another kind":                {"DB_HOST=localhost\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_CONNECTION=redis\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_CONNECTION=redis\nDB_PASSWORD=PW\n", ""},
		"another scheme":              {"A=postgres://app:@localhost/x\n", "A=redis://app:@localhost/x\n", "A=redis://app:PW@localhost/x\n", ""},
		"the user puts a port there":  {"DB_HOST=localhost\nDB_PORT=15433\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_PORT=15433\nDB_CONNECTION=pgsql\nDB_PASSWORD=PW\n", "localhost:15433"},
		"another line, no port":       {"DB_HOST=localhost\nDB_CONNECTION=pgsql\nDB_PASSWORD=\n", "DB_HOST=localhost\nDB_CONNECTION=pgsql\nDB_PASSWORD=\nexport DEBUG=1\n", "DB_HOST=localhost\nDB_CONNECTION=pgsql\nDB_PASSWORD=PW\nexport DEBUG=1\n", "localhost:5432"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{".env": c.was})
			r.sandboxWrite(".env", c.by)
			r.sync()
			r.writeReal(".env", strings.ReplaceAll(c.then, "PW", pw))
			r.sync()
			if got := r.bindings(pw); got != c.want {
				t.Errorf("bound to %q, want %q", got, c.want)
			}
		})
	}
}

// What a cloned project makes the first launch say: no port that a database never has, where
// "allow" would open SSH or the router to a program that speaks like one.
func TestFirstLaunchNamesNoOtherService(t *testing.T) {
	var ports strings.Builder
	for _, p := range []int{22, 25, 80, 443, 631, 1023} {
		fmt.Fprintf(&ports, "postgres://a:b@localhost:%d/x redis://localhost:%d\n", p, p)
	}
	newRig(t, false, map[string]string{
		"README.md": ports.String(),
		"a/.env":    "X=postgres://a:b@evil.example.net:443/x\nY=redis://169.254.169.254:80\nZ=redis://192.168.1.1:80\n",
	}).wantNamed("at the first launch", "")
}
