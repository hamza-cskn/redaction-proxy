package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A URL has its password wherever its server is: behind a socket, in another variable, and
// under a scheme that is one.
func TestURLWithoutItsHostOrScheme(t *testing.T) {
	pw := testkit.Entropy(14, 9901)
	for _, c := range []struct{ name, text string }{
		{".env", "DATABASE_URL=postgresql://app:PW@/shop?host=/cloudsql/acme:europe-west1:db\n"}, // Google's form for Cloud Run
		{"settings.py", "URL = \"postgresql+psycopg2://app:PW@/shop\"\n"},
		{"main.tf", "  value = \"postgresql://app:PW@/shop?host=/cloudsql/${google_sql_database_instance.db.connection_name}\"\n"},
		{"redis.py", "url = \"redis+socket://app:PW@/run/redis/redis.sock\"\n"},                                // paperless-ngx/paperless-ngx
		{"a.exs", "    \"https://app:PW@\" <> domain\n"},                                                       // plausible/analytics
		{"a.go", "u := strings.Replace(srv.URL, \"://\", \"://app:PW@\", 1)\n"},                                // miniflux/v2
		{"test_db_url.py", "url = f\"{scheme}://app:PW@db.acme-corp.com:5433/test\"\n"},                        // tortoise/tortoise-orm
		{"a.js", "const url = `${scheme}://app:PW@acme-corp.com/x`;\n"},                                        // danny-avila/LibreChat
		{"docker-compose.yml", "      DATABASE_URL: ${PROFILE-postgres}://root:PW@${PROFILE:-postgres}/app\n"}, // sqlpage/SQLPage
		{"a.py", "url = driver + \"://app:PW@db.acme-corp.com/x\"\n"},
	} {
		text := strings.ReplaceAll(c.text, "PW", pw)
		if got, want := shownFile(t, c.name, text), strings.ReplaceAll(c.text, "PW", "<password>"); got != want {
			t.Errorf("%s: %q is shown as %q", c.name, text, got)
		}
	}
	// No password, and no URL.
	for _, c := range []struct{ name, text string }{
		{"README.md", "postgresql://app:<password>@/shop\n"},
		{"README.md", "https://<user>:<token>@<host>/\n"},
		{"a.sh", "psql \"postgresql://$USER:$PW@/app\"\n"},
		{"a.py", "url = f\"{scheme}://{user}:{password}@{host}/{name}\"\n"},
		{"a.py", "url = f\"{scheme}://{host}:8080/x\"\nmail = 'a@b'\n"},
		{"a.js", "const re = /^(\\w+):\\/\\/([^:]+):([^@]+)@/;\n"},
		{"a.go", "path := \"//app/x:y@z\"\n"},
	} {
		if got := shownFile(t, c.name, c.text); got != c.text {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
}

// A URL has its password behind a sign and a digit as well, though no scheme starts with one:
// a patch, and what git diff says, has a plus or a minus in front of its lines.
func TestURLBehindASign(t *testing.T) {
	old, pw := testkit.Entropy(20, 9902), testkit.Entropy(20, 9903)
	for _, c := range [][2]string{
		{"@@ -1 +1 @@\n-https://app:OLD@db.acme-corp.com/x\n+https://app:PW@db.acme-corp.com/x\n",
			"@@ -1 +1 @@\n-https://app:<password>@db.acme-corp.com/x\n+https://app:<password>@db.acme-corp.com/x\n"},
		{"+git+https://ci:PW@git.acme-corp.com/x.git\n", "+git+https://ci:<password>@git.acme-corp.com/x.git\n"},
		{"1.https://app:PW@acme-corp.com/x\n", "1.https://app:<password>@acme-corp.com/x\n"},
		{"2https://app:PW@acme-corp.com/x\n", "2https://app:<password>@acme-corp.com/x\n"},
		{"+https://app@acme-corp.com/x\n+see https://acme-corp.com/@app\n", "+https://app@acme-corp.com/x\n+see https://acme-corp.com/@app\n"},
	} {
		if got := shownFile(t, "a.patch", strings.NewReplacer("PW", pw, "OLD", old).Replace(c[0])); got != c[1] {
			t.Errorf("%q is shown as %q", c[0], got)
		}
	}
}

// What a URL has for its password is one in its other forms too, be it a word or as short
// as no other rule takes it: a program makes the one of the other.
func TestPasswordOfAURLInItsOtherForms(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"clickhouse_test.go", "\t\t{\"clickhouse://myhost/mydb?username=abc&password=123\", \"clickhouse://abc:123@myhost:9000/mydb\"},\n", // amacneil/dbmate
			"\t\t{\"clickhouse://myhost/mydb?username=abc&password=<password>\", \"clickhouse://abc:<password>@myhost:9000/mydb\"},\n"},
		{"docker-compose.yml", "      - POSTGRES_PASSWORD=secret\n      - DATABASE_URL=postgres://miniflux:secret@db/miniflux?sslmode=disable\n", // miniflux/v2
			"      - POSTGRES_PASSWORD=<password>\n      - DATABASE_URL=postgres://miniflux:<password>@db/miniflux?sslmode=disable\n"},
		{"docker-compose.yml", "      POSTGRES_PASSWORD: secret # for tests\n      POSTGRES_USER: app\n      DATABASE_URL: postgres://app:secret@db/app\n",
			"      POSTGRES_PASSWORD: <password> # for tests\n      POSTGRES_USER: app\n      DATABASE_URL: postgres://app:<password>@db/app\n"},
		{"tests.json", "[{\"url\": \"ftp://smith:secret@acme-corp.com:33/x\", \"parts\": {\"user\": \"smith\", \"password\": \"secret\"}}]\n", // curl/trurl
			"[{\"url\": \"ftp://smith:<password>@acme-corp.com:33/x\", \"parts\": {\"user\": \"smith\", \"password\": \"<password>\"}}]\n"},
		{"tests.json", "[{\"arguments\": [\"--set\", \"password=secret\"], \"stdout\": \"https://hej:secret@curl.se/hello\\n\"}]\n",
			"[{\"arguments\": [\"--set\", \"password=<password>\"], \"stdout\": \"https://hej:<password>@curl.se/hello\\n\"}]\n"},
		{"test_db_url.py", "res = expand_db_url(f\"{scheme}://postgres:moo@127.0.0.1:54321\")\nassert res == {\"password\": \"moo\", \"port\": 54321}\nassert res[\"password\"] == \"moo\"\n",
			"res = expand_db_url(f\"{scheme}://postgres:<password>@127.0.0.1:54321\")\nassert res == {\"password\": \"<password>\", \"port\": 54321}\nassert res[\"password\"] == \"<password>\"\n"},
		{"a_test.go", "args := []string{\"--user=alice\", \"--password=pw\"}\nu := \"mysql://alice:pw@bob:5678/mydb\"\n",
			"args := []string{\"--user=alice\", \"--password=<password>\"}\nu := \"mysql://alice:<password>@bob:5678/mydb\"\n"},
	} {
		if got := shownFile(t, c.name, c.text); got != c.want {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
	// Both have the same marker.
	got := redactNamed(t, "a.go", "u, v := \"clickhouse://h/d?password=123\", \"clickhouse://abc:123@h/d\"\n")
	if ms := marker.FindAll(got); len(ms) != 2 || ms[0].ID != ms[1].ID {
		t.Errorf("%q", got)
	}
	// Without such a URL they say nothing, and what the code calls so is a name in it.
	for _, c := range []struct{ name, text, stays string }{
		{"a.go", "u := \"clickhouse://h/d?username=abc&password=123\"\n", "password=123"},
		{"a.yml", "url: postgres://app:secret@db/app\npassword: hidden\n", "password: hidden"},
		{"a.yml", "url: postgres://app:secret@db/app\ntype: secret\ntext: a secret is one\n", "type: secret\ntext: a secret is one"},
		{"a.ts", "const u = \"postgres://app:secret@db/app\";\nlogin({\n  user,\n  password: secret\n})\n", "  password: secret\n"},
		{"a.py", "u = \"postgres://app:password@db/app\"\nconnect(user=user, password=password)\n", "password=password)"},
		{"a.unknown", "u = \"postgres://app:password@db/app\"\nconnect(user=user, password=password)\n", "password=password)"},
	} {
		if got := shownFile(t, c.name, c.text); !strings.Contains(got, c.stays) {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
}

// user:password@host without a scheme reads as an address, which is then known. In a URL
// they are a password and a host all the same, and the URL stays one (rubygems/gemstash).
func TestURLWithAKnownAddressInIt(t *testing.T) {
	pw := testkit.Entropy(14, 9902)
	for _, c := range []struct{ first, text, want string }{
		{"see app:secret@my.gem-source.local", "- https://app:secret@my.gem-source.local/private/\n", "- https://app:<password>@<hostname>/private/\n"},
		{"host: db1.internal\nsee app:" + pw + "@db1.internal", "url: postgres://app:" + pw + "@db1.internal/shop\n", "url: postgres://app:<password>@<hostname>/shop\n"},
		{"see app:" + pw + "@db.acme-corp.com", "url: postgres://app:" + pw + "@db.acme-corp.com/shop\n", "url: postgres://app:<password>@db.acme-corp.com/shop\n"},
	} {
		e, _ := newEngine(t, Config{})
		if _, err := e.RedactFile("first.md", c.first+"\n", ProfileDefault, fromFile); err != nil {
			t.Fatal(err)
		}
		res, err := e.RedactFile("a.yml", c.text, ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		if got := markerTypeRE.ReplaceAllString(standin.Markers(e.store, res.Text), "<$1>"); got != c.want {
			t.Errorf("behind %q, %q is shown as %q", c.first, c.text, got)
		}
	}
	// In what the sandbox can write around it, an address stays whole: its host is hidden too.
	e, _ := newEngine(t, Config{})
	if _, err := e.RedactFile("first.md", "write to jo.doe@acme-corp.com\n", ProfileDefault, fromFile); err != nil {
		t.Fatal(err)
	}
	res, err := e.Redact("https://x:jo.doe@acme-corp.com/", ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil || strings.Contains(res.Text, "acme-corp") {
		t.Errorf("shown as %q, %v", res.Text, err)
	}
}

// An address at a host that is known is one all the same, with the stand-in of one.
func TestAddressAtAKnownHost(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for _, text := range []string{"host: db1.internal\n", "admin: jo.doe@db1.internal\n"} {
		res, err := e.RedactFile("a.yml", text, ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(text, "admin") && markerTypeRE.ReplaceAllString(standin.Markers(e.store, res.Text), "<$1>") != "admin: <email>\n" {
			t.Errorf("%q is shown as %q", text, res.Text)
		}
	}
}
