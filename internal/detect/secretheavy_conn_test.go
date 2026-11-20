package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// A connection string in a secret file (.env) is one secret, as on main:
// its server, database and options go with the password, and the value
// is a single marker.
func TestSecretHeavyConnectionStrings(t *testing.T) {
	pw, key := "Ms-Aa1"+testkit.Entropy(20, 61), testkit.Entropy(40, 62)+"=="
	tok := testkit.Entropy(32, 63)
	for _, c := range []struct{ line, before, after string }{
		{"MSSQL_CONNECTION=Server=mssql.test,1433;Database=master;User Id=sa;Password=" + pw + ";TrustServerCertificate=True\n", "MSSQL_CONNECTION=", "\n"},
		{"ConnectionStrings__Main=\"Data Source=db;Initial Catalog=shop;Pwd='" + pw + "';\"\n", "ConnectionStrings__Main=\"", "\"\n"},
		{"AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + key + ";EndpointSuffix=core.windows.net\n", "AZURE_STORAGE_CONNECTION_STRING=", "\n"},
		{"DB_CONN=Server=db;Password=" + pw + ";Encryption Password=" + key + ";\n", "DB_CONN=", "\n"},
		{"SERVICEBUS_CONN=Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=" + tok + "\n", "SERVICEBUS_CONN=", "\n"},
		{"DB_DSN=host=db.example.com;user=app;password=" + pw + "\n", "DB_DSN=", "\n"},
	} {
		res, _ := redactFresh(t, Config{}, c.line, ProfileSecretHeavy)
		ms := marker.FindAll(res.Text)
		if len(ms) != 1 || res.Text != c.before+res.Text[ms[0].Start:ms[0].End]+c.after {
			t.Errorf("%q: not one marker for the whole value: %q; findings %s", c.line, res.Text, describe(res.Findings))
		}
	}
}

// A value that only looks like a connection string (a cookie, a list of
// settings) leaves no random value in clear either.
func TestSecretHeavyConnectionStringsRandomGone(t *testing.T) {
	tok, tok2 := testkit.Entropy(32, 63), testkit.Entropy(32, 64)
	for _, line := range []string{
		"SESSION_COOKIE=sid=" + tok + "; Path=/; token=abcd",
		"DB_CONN=Server=h;User Id=sa;Password=Pw0rd!xyz;ApiClientId=" + tok,
		"CONN=Server=db;Password=ab;cd" + tok + ";Database=x",
		"MY_SECRETS=a=" + tok + ";b=" + tok2 + ";apikey=x1",
		"SETTINGS=id=" + tok + ";key=abcd",
		"APP_CFG=clientid=" + tok + ";clientsecret=xyz",
		"COOKIE=sessionid=8f3a9c2b7e1d4f6a9b0c5d2e7f1a3b4c; csrftoken=" + tok,
		"SETTINGS=host=" + tok + ";key=abcd",
		"DB=Server=" + tok + ".example.com;Password=x",
		"DB=Server=db;Database=x;ApiClientId=" + tok,
	} {
		res, _ := redactFresh(t, Config{}, line+"\n", ProfileSecretHeavy)
		if strings.Contains(res.Text, tok) || strings.Contains(res.Text, tok2) {
			t.Errorf("%q: a random value is left: %q", line, res.Text)
		}
	}
}
