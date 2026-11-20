package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A connection string in a secret file (.env) keeps its server, database
// and options: a .NET program in the sandbox still reads where to connect,
// and the password, key and user name are markers. The whole value as one marker
// left nothing usable.
func TestSecretHeavyConnectionStrings(t *testing.T) {
	pw, key := "Ms-Aa1"+testkit.Entropy(20, 61), testkit.Entropy(40, 62)+"=="
	for _, c := range []struct {
		line   string
		secret string
		keep   []string
	}{
		{"MSSQL_CONNECTION=Server=mssql.test,1433;Database=master;User Id=sa;Password=" + pw + ";TrustServerCertificate=True\n",
			pw, []string{"MSSQL_CONNECTION=Server=", ";Database=master;User Id=", ";TrustServerCertificate=True\n"}},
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
			"Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName="},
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

// Inside a connection string only the values of location and option names
// stay (connKeep), and only when they read strictly as what they claim:
// every other value is redacted whatever its length, and a string that
// doesn't parse cleanly is redacted whole, as main redacted every one.
func TestSecretHeavyConnAllowlist(t *testing.T) {
	tok, t15, t12 := testkit.Entropy(32, 71), testkit.Entropy(15, 72), testkit.Entropy(12, 73)
	pw := "Pw-" + testkit.Entropy(9, 74)
	slugPath := "jnr32-jfp51-hpr07-wrq47-kmg28"
	for _, c := range []struct {
		line string
		gone []string // none of these may be left
		keep []string
	}{
		{"DB_CONN=Server=db.example.com;Uid=sa;Password=ab;cd=efghij;Database=x",
			[]string{"efghij", "Uid=sa", "Password=ab"}, []string{"Server=db.example.com;", ";Database=x"}},
		{"ODBC_CONN=Driver={ODBC Driver 18 for SQL Server};Server=db.example.com;UID=sa;PWD={Sup3r;x=" + pw + "}",
			[]string{"Sup3r", pw, "UID=sa"}, nil},
		{"CONNECTION_STRING=Server=db.example.com;User Id=sa;Password=" + pw + ";Authorization=hunter2xyz",
			[]string{"hunter2xyz", pw}, []string{"Server=db.example.com;"}},
		{"CONNECTION_STRING=Server=db.example.com;User Id=sa;Password=" + pw + ";Pin=4921", []string{"4921", pw}, nil},
		{"DB_DSN=host=db.example.com;user=app;password=" + pw + ";sslcert=" + t15, []string{t15, pw}, nil},
		{"AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + tok + ";Sas=" + t15,
			[]string{t15, tok}, []string{"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey="}},
		{"SESSION_STORE=host=cache;sid=" + t15 + ";csrf=" + tok, []string{t15, tok}, []string{"host=cache;"}},
		{`DSN=Server=db\` + tok + ";Password=" + pw, []string{tok, pw}, nil},
		{"DSN=Server=" + t15 + ";Password=" + pw, []string{t15, pw}, nil},
		{"DSN=Server=tcp:" + t15 + ",1433;Password=" + pw, []string{t15, pw}, nil},
		{"SERVICEBUS_CONN=Endpoint=sb://ns.servicebus.windows.net/" + slugPath + ";SharedAccessKey=" + tok,
			[]string{slugPath, tok}, nil},
		{"MY_SECRETS=host=db;a=hunter2xyz;apikey=x1", []string{"hunter2xyz", "apikey=x1"}, []string{"host=db;"}},
		{"ODBC=Driver={ODBCDriver18forSQLServer};Server=db.example.com;UID=sa;XYZ={" + t12 + "}",
			[]string{t12}, []string{"Driver={ODBCDriver18forSQLServer};Server=db.example.com;"}},
		{"X=Server=db.example.com;Uid=sa;Pin=hunter2xyz;Password=zz9", []string{"hunter2xyz", "zz9"}, nil},
		{"APPINSIGHTS_CONNECTION_STRING=InstrumentationKey=0f8fad5b-d9cb-469f-a165-70867728950e;IngestionEndpoint=https://westeurope-5.in.applicationinsights.azure.com/;ApplicationId=" + t15,
			[]string{t15, "0f8fad5b"}, []string{"IngestionEndpoint=https://westeurope-5.in.applicationinsights.azure.com/;"}},
		// Parse irregularities: the whole value goes.
		{`DB_CONN=Server=db.example.com;Uid=sa;Password="ab;cd"ef;Database=x`, []string{"db.example.com", "ab;cd", "ef;"}, nil},
		{"DB_CONN=Server=db.example.com;Uid=sa;Password='ab'cdefgh12;Database=x", []string{"db.example.com", "cdefgh12"}, nil},
		{"DB_CONN=Server=db.example.com;PWD={ab;cd", []string{"db.example.com", "ab;cd"}, nil},
		{"DB_CONN=Server=db.example.com;x=1;;" + tok, []string{"db.example.com", tok}, nil},
		{"DB_CONN=Server=db.example.com;" + tok + "=1", []string{"db.example.com", tok}, nil},
		{"DB_CONN=Data Source=sa/hunter2xyz@db.example.com:1521/ORCL;Pooling=true", []string{"hunter2xyz"}, []string{";Pooling=true"}},
		// What says where to connect stays when it reads as that.
		{"DB_CONN=Data Source=db.example.com:1521/ORCL;Password=" + pw, []string{pw}, []string{"Data Source=db.example.com:1521/ORCL;"}},
		{"DB=Server=tcp:myserver.database.windows.net,1433;Initial Catalog=app_db;Encrypt=True;Connection Timeout=30;Password=" + pw,
			[]string{pw}, []string{"Server=tcp:myserver.database.windows.net,1433;Initial Catalog=app_db;Encrypt=True;Connection Timeout=30;"}},
		{`DB=Data Source=db-prod-01.example.com\SQLEXPRESS;Password=` + pw, []string{pw}, []string{`Data Source=db-prod-01.example.com\SQLEXPRESS;`}},
	} {
		res, _ := redactFresh(t, Config{}, c.line+"\n", ProfileSecretHeavy)
		for _, g := range c.gone {
			if strings.Contains(res.Text, g) {
				t.Errorf("%q: %q is left: %q", c.line, g, res.Text)
			}
		}
		for _, k := range c.keep {
			if !strings.Contains(res.Text, k) {
				t.Errorf("%q: %q was redacted: %q", c.line, k, res.Text)
			}
		}
	}
	// A kept name holding a value that doesn't read as what it claims is redacted.
	for _, w := range []string{"Server", "Data Source", "Host", "Address", "AccountName", "Database", "Initial Catalog", "Endpoint", "BlobEndpoint",
		"Application Name", "AppName", "Provider", "Driver"} {
		for _, v := range []string{t15, tok, "hunter2xyz", "8f3a9c2b7e1d4f6", "aaaabbbbccccddddeeee", "kx7-qz9-mw3-pv8-rt2",
			"QW12-ER34-TY56-UI78", "abc123-def456-ghi789", "correct-horse-battery-staple", "tqoa-meix-ubzy-kaej-pofu", "tcp:" + tok, tok + ",1433", `db\` + tok, "https://x.example.com/" + tok,
			"https://u:hunter2xyz@x.example.com/", "https://x.example.com/a?sig=" + t12, "Tr0ub4dor", "Passw0rd", "Welcome123x", "::1%" + t12} {
			line := "CONN=" + w + "=" + v + ";Uid=sa;Database=app\n"
			if w == "Database" || w == "Initial Catalog" {
				line = "CONN=Server=db;" + w + "=" + v + "\n"
			}
			res, _ := redactFresh(t, Config{}, line, ProfileSecretHeavy)
			if strings.Contains(res.Text, v) {
				t.Errorf("%q: the value is left: %q", line, res.Text)
			}
		}
	}
}

// A plain word redacted in a connection string (postgres, public,
// ReadWrite) is hidden there but not matched as a known value: elsewhere
// it is an ordinary word. Its marker still restores. A random value in the
// same string is matched everywhere as before.
func TestSecretHeavyConnPlainWordsUnmatched(t *testing.T) {
	t15 := testkit.Entropy(15, 341)
	eng, st := newEngine(t, Config{})
	line := "DB_CONN=Server=db.example.com;User Id=postgres;Search Path=public;ApplicationIntent=ReadWrite;ApplicationId=" + t15 + ";Password=hunter2xyz\n"
	res, err := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"postgres", "public", "ReadWrite", t15, "hunter2xyz"} {
		if strings.Contains(res.Text, w) {
			t.Errorf("%q is left: %q", w, res.Text)
		}
	}
	restored := map[string]bool{}
	for _, m := range marker.FindAll(res.Text) {
		if e, ok := st.InScope(m.ID); ok {
			restored[e.Value] = true
		}
	}
	for _, w := range []string{"postgres", "public", "ReadWrite"} {
		if !restored[w] {
			t.Errorf("no marker restores %q: %q", w, res.Text)
		}
	}
	for _, s := range []string{"jdbc:postgresql://h/db", "public class Foo", "psql -U postgres", "mode ReadWrite"} {
		if hits := eng.KnownHits(s); len(hits) > 0 {
			t.Errorf("%q is a known hit", s)
		}
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			if r, _ := eng.Redact(s, p, store.Origin{}); r.Text != s {
				t.Errorf("%v %q changed: %q", p, s, r.Text)
			}
		}
	}
	for _, s := range []string{"id " + t15 + " here", "pw hunter2xyz"} {
		if len(eng.KnownHits(s)) == 0 {
			t.Errorf("%q: the value isn't matched elsewhere", s)
		}
	}
}
