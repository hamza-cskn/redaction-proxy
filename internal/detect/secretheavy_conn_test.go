package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// A connection string in a secret file (.env) keeps its server, database
// and options: a .NET program in the sandbox still reads where to connect,
// and only the password or key is a marker. The whole value as one marker
// left nothing usable.
func TestSecretHeavyConnectionStrings(t *testing.T) {
	pw, key := "Ms-Aa1"+testkit.Entropy(20, 61), testkit.Entropy(40, 62)+"=="
	for _, c := range []struct {
		line   string
		secret string
		keep   []string
	}{
		{"MSSQL_CONNECTION=Server=mssql.test,1433;Database=master;User Id=sa;Password=" + pw + ";TrustServerCertificate=True\n",
			pw, []string{"MSSQL_CONNECTION=Server=", ";Database=master;User Id=sa;Password=", ";TrustServerCertificate=True\n"}},
		{"ConnectionStrings__Main=\"Data Source=db;Initial Catalog=shop;Pwd='" + pw + "';\"\n",
			pw, []string{"Data Source=db;Initial Catalog=shop;Pwd='", "';\"\n"}},
		{"AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + key + ";EndpointSuffix=core.windows.net\n",
			key, []string{"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=", ";EndpointSuffix=core.windows.net\n"}},
	} {
		res, _ := redactFresh(t, Config{}, c.line, ProfileSecretHeavy)
		if strings.Contains(res.Text, c.secret) {
			t.Errorf("%q: the secret is left: %q", c.line, res.Text)
		}
		for _, k := range c.keep {
			if !strings.Contains(res.Text, k) {
				t.Errorf("%q: %q was redacted: %q; findings %s", c.line, k, res.Text, describe(res.Findings))
			}
		}
	}
	// Every secret field goes, not only the first.
	res, _ := redactFresh(t, Config{}, "DB_CONN=Server=db;Password="+pw+";Encryption Password="+key+";\n", ProfileSecretHeavy)
	if strings.Contains(res.Text, pw) || strings.Contains(res.Text, key) || !strings.Contains(res.Text, "Server=db;Password=") {
		t.Errorf("two secret fields: %q", res.Text)
	}
	// Not connection strings: a secret-named value is still one marker.
	for _, line := range []string{"DB_CONN_SECRET=" + pw + "\n", "CONNECTION_TOKEN=a=b;c=" + pw + "\n"} {
		res, _ := redactFresh(t, Config{}, line, ProfileSecretHeavy)
		if strings.Contains(res.Text, pw) || strings.Contains(res.Text, "c=") {
			t.Errorf("%q: %q", line, res.Text)
		}
	}
}

// Only a value that is a connection string through and through keeps its
// shape: every ";"-separated part a name=value pair, one of them saying
// where to connect. Anything else (a cookie, a list of settings, a
// password with an unquoted ";" in it) is judged as a whole value, as
// before connection strings were known, so a random value in it can't be
// left in clear because its name isn't a secret's.
func TestSecretHeavyConnectionStringsWholeOtherwise(t *testing.T) {
	tok, tok2 := testkit.Entropy(32, 63), testkit.Entropy(32, 64)
	for _, line := range []string{
		"SESSION_COOKIE=sid=" + tok + "; Path=/; token=abcd",
		"DB_CONN=Server=h;User Id=sa;Password=Pw0rd!xyz;ApiClientId=" + tok,
		"CONN=Server=db;Password=ab;cd" + tok + ";Database=x",
		"SQLSERVER=Server=db;User Id=sa;Password=Ab1;" + tok,
		"MY_SECRETS=a=" + tok + ";b=" + tok2 + ";apikey=x1",
		"SETTINGS=id=" + tok + ";key=abcd",
		"APP_SECRETS=" + tok + ";mode=1;key=2",
		"APP_CFG=clientid=" + tok + ";clientsecret=xyz",
		"AUTH_COOKIE=sid=" + tok + ";theme=dark;apitoken=z",
		"SIGNING_SALT=x=" + tok + ";key=v",
		"SAML_CERT=x=" + tok + ";key=ab",
		"COOKIE=sessionid=8f3a9c2b7e1d4f6a9b0c5d2e7f1a3b4c; csrftoken=" + tok,
		"SETTINGS=host=" + tok + ";key=abcd",
		"DB=Server=" + tok + ".example.com;Password=x",
	} {
		res, _ := redactFresh(t, Config{}, line+"\n", ProfileSecretHeavy)
		if strings.Contains(res.Text, tok) || strings.Contains(res.Text, tok2) {
			t.Errorf("%q: a random value is left: %q", line, res.Text)
		}
	}
	// A connection string whose endpoint is a URL is still one: the URL
	// stays, the key goes.
	for _, c := range []struct{ line, keep string }{
		{"SERVICEBUS=Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=" + tok,
			"Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey="},
		{"AZURE_STORAGE=BlobEndpoint=https://acct.blob.core.windows.net/;SharedAccessSignature=sv=2020-08-04&ss=b&sig=" + tok,
			"BlobEndpoint=https://acct.blob.core.windows.net/;SharedAccessSignature="},
	} {
		res, _ := redactFresh(t, Config{}, c.line+"\n", ProfileSecretHeavy)
		if strings.Contains(res.Text, tok) || !strings.Contains(res.Text, c.keep) {
			t.Errorf("%q: %q", c.line, res.Text)
		}
	}
	// Hosts stay.
	for _, c := range []struct{ line, host string }{
		{"DB=Server=tcp:myserver.database.windows.net,1433;Database=app;Password=x", "Server=tcp:myserver.database.windows.net,1433;"},
		{"DB=Data Source=db-prod-01.example.com\\SQLEXPRESS;Password=x", "Data Source=db-prod-01.example.com\\SQLEXPRESS;"},
	} {
		res, _ := redactFresh(t, Config{}, c.line+"\n", ProfileSecretHeavy)
		if !strings.Contains(res.Text, c.host) || strings.Contains(res.Text, "Password=x") {
			t.Errorf("%q: %q", c.line, res.Text)
		}
	}
	// In a connection string, a random value under a name that isn't a
	// secret's is redacted too.
	res, _ := redactFresh(t, Config{}, "DB=Server=db;Database=x;ApiClientId="+tok+"\n", ProfileSecretHeavy)
	if strings.Contains(res.Text, tok) || !strings.Contains(res.Text, "Server=db;Database=x;ApiClientId=") {
		t.Errorf("random value in a connection string: %q", res.Text)
	}
}
