package detect

import (
	"strings"
	"testing"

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
