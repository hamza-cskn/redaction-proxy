package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// A connection string in a secret file (.env) keeps where to connect: its
// server, database and options stay, so a program in the sandbox still
// reads them, and each password or key in it is a marker of its own.
func TestSecretHeavyConnectionStrings(t *testing.T) {
	pw, key := "Ms-Aa1"+testkit.Entropy(20, 61), testkit.Entropy(40, 62)+"=="
	tok := testkit.Entropy(32, 63)
	for _, c := range []struct {
		line    string
		secrets []string
		keep    []string
	}{
		{"MSSQL_CONNECTION=Server=mssql.test,1433;Database=master;User Id=sa;Password=" + pw + ";TrustServerCertificate=True\n",
			[]string{pw}, []string{"MSSQL_CONNECTION=Server=mssql.test,1433;Database=master;User Id=sa;Password=", ";TrustServerCertificate=True\n"}},
		{"ConnectionStrings__Main=\"Data Source=db;Initial Catalog=shop;Pwd='" + pw + "';\"\n",
			[]string{pw}, []string{"ConnectionStrings__Main=\"Data Source=db;Initial Catalog=shop;Pwd='", "';\"\n"}},
		{"AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + key + ";EndpointSuffix=core.windows.net\n",
			[]string{key}, []string{"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=", ";EndpointSuffix=core.windows.net\n"}},
		{"DB_CONN=Server=prod-sql-01.database.windows.net;Password=" + pw + ";Encryption Password=" + key + ";\n",
			[]string{pw, key}, []string{"DB_CONN=Server=prod-sql-01.database.windows.net;Password=", ";Encryption Password=", ";\n"}},
		{"SERVICEBUS_CONN=Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=" + tok + "\n",
			[]string{tok}, []string{"SERVICEBUS_CONN=Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=", "\n"}},
		{"DB_DSN=host=db.example.com;user=app;password=" + pw + "\n",
			[]string{pw}, []string{"DB_DSN=host=db.example.com;user=app;password=", "\n"}},
		// A short password is one all the same.
		{"X_CONN=Server=h;Database=d;Password=p\n", nil, []string{"X_CONN=Server=h;Database=d;Password=__redacted_password_"}},
		// A random value under another name goes too; the rest stays.
		{"DB_CONN=Server=h;User Id=sa;Password=" + pw + ";ApiClientId=" + tok + "\n",
			[]string{pw, tok}, []string{"DB_CONN=Server=h;User Id=sa;Password=", ";ApiClientId="}},
	} {
		res, _ := redactFresh(t, Config{}, c.line, ProfileSecretHeavy)
		for _, s := range c.secrets {
			if strings.Contains(res.Text, s) {
				t.Errorf("%q: the secret is left: %q", c.line, res.Text)
			}
		}
		for _, k := range c.keep {
			if !strings.Contains(res.Text, k) {
				t.Errorf("%q: %q was redacted: %q; findings %s", c.line, k, res.Text, describe(res.Findings))
			}
		}
		if n := len(marker.FindAll(res.Text)); n != max(len(c.secrets), 1) {
			t.Errorf("%q: %d markers: %q", c.line, n, res.Text)
		}
	}
}

// What is not a connection string stays one marker as a whole: a value
// under a secret's name, pairs that name no place to connect to, a value
// that isn't pairs all through.
func TestSecretHeavyConnectionStringsWhole(t *testing.T) {
	pw := "Ms-Aa1" + testkit.Entropy(20, 61)
	for _, c := range []struct{ line, before, after string }{
		{"DB_CONN_SECRET=Server=db;Password=" + pw + "\n", "DB_CONN_SECRET=", "\n"},
		{"CONNECTION_TOKEN=a=b;c=" + pw + "\n", "CONNECTION_TOKEN=", "\n"},
		{"SESSION_COOKIE=sid=abcdef; Path=/; token=" + pw + "\n", "SESSION_COOKIE=", "\n"},
		{"DB_CONN=Server=db;Password=ab;cd" + pw + ";Database=x\n", "DB_CONN=", "\n"},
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
