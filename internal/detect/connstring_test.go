package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// A connection string keeps where to connect to, whatever its setting is called. As one
// marker it named no host to the program, and an answer of "no secret" for it gave the
// password away too.
func TestConnectionStringInASetting(t *testing.T) {
	passwords := []string{testkit.Entropy(16, 41), testkit.Word(41) + "-4817", "Tr0ub4 dor;3"}
	for _, line := range []string{
		"PSYCOPG_TEST_DSN=\"host=db.example.com port=5432 user=postgres password=%\"\n",                             // psycopg/psycopg
		"PSYCOPG_TEST_DSN=host=127.0.0.1 port=5432 user=postgres password='%' dbname=test\n",                        // the same
		"CachingOptions__Redis=\"cache.example.com:6379,password=%,ssl=True,abortConnect=False\"\n",                 // fullstackhero/dotnet-starter-kit
		"ConnectionStrings__Redis=cache-1:6379,cache-2:6379,password=%\n",                                           //
		"REDIS_CONNECTION_STRING=localhost,password=%\n",                                                            //
		"DB_CONN_STRING=\"Server=db.example.com;Database=app;User Id=app;Password='%';Encrypt=True\"\n",             //
		"DATABASE_DSN=\"Driver={ODBC Driver 18 for SQL Server};Server=tcp:db.example.com,1433;Uid=app;Pwd='%';\"\n", //
	} {
		for _, pw := range passwords {
			if strings.ContainsAny(pw, " ;") && !strings.Contains(line, "'%'") {
				continue // that has to be in quotes
			}
			text := strings.ReplaceAll(line, "%", pw)
			got := redactAll(t, ProfileSecretHeavy, text)[0]
			if marker.Pattern.ReplaceAllString(got, "%") != line {
				t.Errorf("%q became %q", text, got)
			}
		}
	}
	// One without a password has no secret, and a default one is none.
	for _, line := range []string{
		"PSYCOPG_TEST_DSN=\"host=127.0.0.1 user=runner dbname=postgres\"\n", "PSYCOPG_TEST_DSN=\"host=127.0.0.1 user=postgres password=postgres\"\n",
		"DB_CONN_STRING=Server=db.example.com;Database=app;Integrated Security=true;TrustServerCertificate=true;\n",
		"REDIS_CONN_STR=cache.example.com:6379,ssl=True,abortConnect=False\n",
	} {
		if got := redactAll(t, ProfileSecretHeavy, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
	// What only looks like one is hidden as a whole.
	pw := testkit.Word(43) + "4817"
	for _, line := range []string{
		"MY_AUTH=%,mode=fast\n", "MY_AUTH=cache:6379,auth=%\n", "MY_AUTH=mode=fast user=%\n", "DB_PASSWORD=cache:6379,password=%\n",
		"DB_PASSWORD=\"host=db user=% password=postgres\"\n",
	} {
		text := strings.ReplaceAll(line, "%", pw)
		if got := redactAll(t, ProfileSecretHeavy, text)[0]; strings.Contains(got, pw) {
			t.Errorf("%q shows it: %q", text, got)
		}
	}
}
