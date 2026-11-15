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
