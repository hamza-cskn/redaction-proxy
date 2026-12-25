package detect

import (
	"fmt"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

const (
	lowerDigits = "abcdefghijklmnopqrstuvwxyz0123456789"
	base64Signs = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

// providerKeys returns a key as each provider makes one, under the name that its
// documentation gives, and the part of it that nobody may see.
func providerKeys(seed uint64) []struct{ name, value, secret string } {
	e := func(n int) string { return testkit.Entropy(n, seed) }
	of := func(n int, from string) string { return digits(n, seed, from) }
	hex, b64 := "0123456789abcdef", base64Signs
	key32, key64 := of(42, b64[:62]+"-_")+"w=", of(85, b64)+"w=="
	return []struct{ name, value, secret string }{
		{"NOTION_TOKEN", "sec" + "ret_" + e(43), e(43)},
		{"MAPBOX_SECRET_TOKEN", "sk." + "eyJ1Ijoi" + e(50) + "." + of(22, base64Signs[:62]), e(50)},
		{"DOPPLER_TOKEN", "dp" + ".st.prd." + e(43), e(43)},
		{"DOPPLER_CLI_TOKEN", "dp" + ".ct." + e(43), e(43)},
		{"DISCORD_TOKEN", strings.TrimRight(encStd(of(18, "123456789")), "=") + ".G" + e(5) + "." + of(38, lowerDigits+"_-"), of(38, lowerDigits+"_-")},
		{"BRAINTREE_ACCESS_TOKEN", "access_token" + "$production$" + of(16, lowerDigits) + "$" + of(32, hex), of(32, hex)},
		{"AZURE_STORAGE_CONNECTION_STRING", "DefaultEndpointsProtocol=https;AccountName=shop;Account" + "Key=" + key64 + ";EndpointSuffix=core.windows.net", key64},
		{"AZURE_COSMOS_CONNECTION_STRING", "AccountEndpoint=https://shop.documents.azure.com:443/;Account" + "Key=" + key64 + ";", key64},
		{"AZURE_SAS_URL", "https://shop.blob.core.windows.net/c?sv=2022-11-02&ss=b&se=2027-01-01&s" + "ig=" + of(42, base64Signs[:62]) + "8%3D", of(42, base64Signs[:62])},
		{"LOGIC_APP_URL", "https://prod-1.westeurope.logic.azure.com:443/workflows/a/triggers/manual/paths/invoke?api-version=2016-10-01&sv=1.0&s" + "ig=" + e(43), e(43)},
		{"SUPABASE_SERVICE_KEY", "sb_" + "sec" + "ret_" + e(22) + "_" + of(8, lowerDigits), e(22)},
		{"FERNET_KEY", key32, key32},
		{"AIRFLOW__CORE__FERNET_KEY", key32, key32},
		{"AZURE_DEVOPS_PAT", of(52, lowerDigits), of(52, lowerDigits)}, {"GITEA_PAT", of(40, hex), of(40, hex)}, {"FORGE_PAT", e(20), e(20)},
		{"AZURE_DEVOPS_EXT_PAT", e(76) + "AZDO" + of(4, lowerDigits), e(76)},
	}
}

// The files that settings stand in, with and without quotes.
var settingFiles = []struct{ file, format string }{
	{".env", "%s=\"%s\"\n"}, {".env", "%s=%s\n"},
	{"compose.yml", "services:\n  app:\n    environment:\n      %s: %s\n"}, {"compose.yml", "services:\n  app:\n    environment:\n      - %s=%s\n"},
	{"config.json", "{\"%s\": \"%s\"}\n"}, {"settings.py", "%s = \"%s\"\n"}, {"Dockerfile", "FROM alpine\nENV %s=%s\n"}, {"Dockerfile", "FROM alpine\nENV %s %s\n"},
	{"deploy.yaml", "env:\n- name: %s\n  value: \"%s\"\n"}, {"README.md", "Set `%s=%s`.\n"}, {"run.sh", "export %s='%s'\n"}, {"template.js", "const env = `\nA=b\n%s=%s\n`;\n"},
}

// A provider's key is hidden wherever its settings stand. Some were taken for a
// name: a value with "secret" or "token" in it, or with dots between its parts.
func TestKeysOfProviders(t *testing.T) {
	for seed := range uint64(2) {
		for _, p := range providerKeys(9500 + seed) {
			for _, f := range settingFiles {
				profile := ProfileDefault
				if f.file == ".env" {
					profile = ProfileSecretHeavy
				}
				e, _ := newEngine(t, Config{})
				text := fmt.Sprintf(f.format, p.name, p.value)
				res, err := e.RedactFile(f.file, text, profile, fromFile)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(res.Text, p.secret) {
					t.Errorf("%s: %q\nbecame %q", f.file, text, res.Text)
				} else if len(e.KnownHits("x = '"+p.secret+"'")) == 0 && p.secret == p.value {
					t.Errorf("%s: %q\nleaves it unknown elsewhere", f.file, text)
				}
			}
		}
	}
}

// Those with a form of their own need no name.
func TestKeysOfProvidersWithoutAName(t *testing.T) {
	for seed := range uint64(3) {
		for _, p := range providerKeys(9510 + seed) {
			if strings.HasSuffix(p.name, "FERNET_KEY") || strings.HasSuffix(p.name, "_PAT") && !strings.Contains(p.value, "AZDO") {
				continue // 32 bytes, or letters and digits
			}
			for _, format := range []string{"log in with %s\n", "client(\"%s\")\n", "[\"%s\"]\n", "x: %s\n"} {
				e, _ := newEngine(t, Config{})
				res, err := e.Redact(fmt.Sprintf(format, p.value), ProfileDefault, fromFile)
				if err != nil || strings.Contains(res.Text, p.secret) {
					t.Errorf("%s: "+format+"became %q %v", p.name, p.value, res.Text, err)
				}
			}
		}
	}
	key := digits(42, 9520, base64Signs[:62]+"-_") + "w="
	for _, text := range []string{`f = Fernet("KEY")`, `f = Fernet(b"KEY")`, `f = Fernet(key='KEY')`} {
		e, _ := newEngine(t, Config{})
		if res, err := e.RedactFile("a.py", strings.ReplaceAll(text, "KEY", key), ProfileDefault, fromFile); err != nil || strings.Contains(res.Text, key) {
			t.Errorf("%q: %q %v", text, res.Text, err)
		}
	}
}

// Of a signed address the signature is hidden and the rest can be read. With two
// escapes in it it is an encoded run, which goes as a whole (gitea).
func TestSignatureInAnAddress(t *testing.T) {
	for i, sig := range []string{digits(42, 9523, base64Signs[:62]) + "8=", digits(20, 9524, base64Signs[:62]) + "%2F" + digits(21, 9525, base64Signs[:62]) + "8", digits(42, 9526, base64Signs[:62]) + "8%3D"} {
		before, after := "// PUT: http://localhost:3000/a/UploadArtifact?sig=", "&expires=2024-01-23&taskID=75\n"
		if text := projected(t, "a.go", before+sig+after); !strings.HasPrefix(text, before) || !strings.HasSuffix(text, after) || strings.Contains(text, sig) {
			t.Errorf("%d: %q", i, text)
		}
		if text := projected(t, "a.go", before+sig+"&expires=2024-01-23+21%3A48%3A37"+after); strings.Contains(text, sig) || !strings.HasSuffix(text, "\n") {
			t.Errorf("%d: %q", i, text)
		}
	}
}

// The key that an emulator of Azure's has built in is everybody's, and the program
// that signs with it needs it as it is (graphrag, gitea).
func TestKeyOfAnEmulator(t *testing.T) {
	var cases []inFile
	for i, begin := range emulatorKeys {
		key := begin + digits(86-len(begin), uint64(9530+i), base64Signs) + "=="
		for _, name := range []string{"AZURE_STORAGE_KEY", "accountKey"} {
			for _, f := range settingFiles {
				cases = append(cases, inFile{"", f.file, strings.TrimSuffix(fmt.Sprintf(f.format, name, key), "\n")})
			}
		}
		cases = append(cases, inFile{"", "a.py", `conn = "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=` + key + `;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"`},
			inFile{"", ".env", "AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=" + key + ";"})
	}
	expectReadable(t, cases)
}

// A name in code reads as text in each of its parts; so does a value that says
// what to put in its place. A public key, a checksum and a pattern are no key.
func TestNamesThatHoldNoKey(t *testing.T) {
	sum := digits(42, 9521, base64Signs) + "8="
	expectReadable(t, []inFile{
		{"", "a.yml", "token: user.session"}, {"", "a.yml", "token: config.auth.current"}, {"", "a.yml", "api_key: settings.providerKeyName"}, {"", "a.md", "token = session.accessToken4817"},
		{"", "a.yml", "client_secret: my-client-secret-name"}, {"", "a.yml", "auth_token: test-token-1"}, {"", "a.yml", "secret: the_secret_of_2024"}, {"", "a.yml", "api_key: your-secret-token-here"},
		{"", "a.tf", "token = var.github_token_4817"}, {"", "a.yml", "accessToken: refreshTokenProvider"},
		{"", "package-lock.json", `{"integrity": "sha256-` + sum + `"}`}, {"", "go.sum", "example.com/m v1.0.0 h1:" + sum}, {"", "a.yml", "key: linux-go-4817-cache"},
		{"", "a.py", `pat = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$"`}, {"", "a.py", `file_pat = "report-*-2024-??-*.csv"`}, {"", "a.md", "compat: es2017-node18-browser"},
		{"", "a.kt", "val pat = RegexPatternUtils"}, {"", "a.yml", "date_pat: yyyy-MM-dd_HH-mm-ss-SSS"}, {"", "a.py", `LOG_PAT = "error_in_module_line_4817"`}, {"", "a.py", `LETTER_PAT = "abcdefghijklmnopqrstuvwxyz"`},
		// The name says it again, or a constant's, in atuin, LibreChat, terraform-provider-aws and mastodon.
		{"", "pipeline.yml", "CACHIX_AUTH_TOKEN: CACHIX_AUTH_TOKEN"}, {"", "envvar.go", `FourthSecretAccessKey = "AWS_FOURTH_SECRET_ACCESS_KEY"`}, {"", "a.ts", "const LOGIN_PASSWORD = '__BOMBADIL_E2E_USER_PASSWORD__';"},
		{"", "web.spec.ts", "TAVILY_API_KEY: 'system-tavily-api-key',"}, {"", ".env.example", "FERRETDB_PG_PASSWORD=REPLACE_ME_ferretdb_password"}, {"", "a.yml", "regenerate_token: Zugriffstoken"},
		{"", "a_test.go", `"arn:aws:secretsmanager:eu-west-1:123456789012:secret:my-secret-AbCdEf",`}, {"", "a.tf", `secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/shop-x8KdZa"`},
		{"", "a.py", "key = \"primary_key_of_the_table_4817\""}, {"", "a.html", `<a href="/x?sig=short&sv=1">x</a>`}, {"", "a.md", "&sig=<signature of the request, 43 characters>"},
		// Basque for a token that confirms (PasswordPusher), a string that a test tries to break out of (mariadb-connector-nodejs),
		// what n8n shows in a secret's place, and a token's form with the digits in their order (gitleaks).
		{testkit.FalsePositive, "translation.eu.yml", "confirmation_token: Egiaztapen-tokena"}, {testkit.FalsePositive, "a.test.js", "t.equal(conn.escape(MALICIOUS), \"`secret`` = 'PWNED-BY-KEY-INJECTION', ``name`='ignored'\");"},
		{testkit.FalsePositive, "dto.test.ts", "clientSecret: '__n8n_CLIENT_SECRET_VALUE_" + digits(8, 9527, "0123456789abcdef") + "-c777-4d57-a609-" + digits(12, 9528, "0123456789abcdef") + "',"},
		{testkit.FalsePositive, "notion.go", `"ntn_` + strings.Repeat("1234567890", 5) + `",`},
	})
	// Counter-cases: the same names, and a value that has more than their words.
	random := testkit.Entropy(20, 9522)
	expectHidden(t, []inFile{
		{"", "pipeline.yml", "CACHIX_AUTH_TOKEN: CACHIX_AUTH_TOKEN_PW"}, {"", "a.ts", "const LOGIN_PASSWORD = '__E2E_PASSWORD_PW__';"}, {"", "web.spec.ts", "TAVILY_API_KEY: 'tavily-api-key-PW',"}, {"", ".env", "FERRETDB_PG_PASSWORD=ferretdb_password_PW"},
		{"", "a.yml", "regenerate_token: Zugriffstoken-PW"}, {"", "a_test.go", `"db:secret:PW",`}, {"", "a.tf", `auth_token = "@nestjs/PW"`},
	}, random)
	// Parts of four characters say nothing, also where a licence's key has only such.
	from := "ABCDEFGHJKMNPQRSTVWXYZ23456789"
	groups := digits(4, 9529, from) + "-" + digits(4, 9530, from) + "-" + digits(4, 9531, from) + "-" + digits(4, 9532, from)
	expectHidden(t, []inFile{{"", "a.yml", "license_key: PW"}, {"", "a.yml", "license_key: ACME-PW"}, {testkit.Leak, "a.yml", "license_key: SECRET-PW"}}, groups)
}
