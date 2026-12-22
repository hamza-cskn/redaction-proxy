package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Forms that a secret has in logs and lists. Most of them are from the
// tests of crush's own redaction. PW is where the secret stands.
func TestSecretInLogsAndLists(t *testing.T) {
	pw := testkit.Entropy(20, 1801)
	for _, text := range []string{
		// What grep -n prints of a settings file.
		"application.properties:5:spring.datasource.password:PW", "creds.txt:3:admin_password:PW!",
		"config.yaml:12:password: PW!", ".env:3:API_KEY=PW", "settings.ini:7:secret_key:PW",
		// A colon in the value.
		"telegram.bot.token:123456789:AAHPW", "loaded config TELEGRAM_BOT_TOKEN:123456789:AAHPW",
		"api_key:AC8f3a91:PW", "credentials:deploy:PW",
		"DB_PASSWORD=PW!;HOST=EXAMPLEHOST", "machine api.example.com login bob password PW",
	} {
		expectRedacted(t, testkit.Works, Config{}, strings.ReplaceAll(text, "PW", pw)+"\n", ProfileDefault, pw)
	}
}

// Known gap: the name of a secret and its value are two strings, and no
// sign between them says that they belong together.
func TestNameAndValueAsTwoStrings(t *testing.T) {
	pw := testkit.Entropy(20, 1802)
	for _, text := range []string{
		`os.Setenv("DB_PASSWORD", "PW")`, `monkeypatch.setenv("API_KEY", "PW")`, `config.set('api_key', 'PW')`,
		`headers.set("X-API-Key", "PW");`, `('api_key', 'PW')`, `["password", "PW"]`, `"password",PW`, `set "SECRET_TOKEN", PW`,
		`gh secret set DB_PASSWORD --body "PW"`, `<add key="DbPassword" value="PW" />`,
	} {
		t.Run(text, func(t *testing.T) {
			expectRedacted(t, testkit.Leak, Config{}, strings.ReplaceAll(text, "PW", pw)+"\n", ProfileDefault, pw)
		})
	}
	// The same form without a secret. It has to stay readable.
	for _, text := range []string{
		`os.Setenv("TOKEN_FILE", "/run/secrets/token")`, `form.append("password", password)`, `["password", "username", "email"]`,
		`t("password", "Forgot your password?")`, `parser.add_argument("--api-key", "-k", help="the key")`, `<add key="TokenPath" value="~/token.txt" />`,
	} {
		expectKept(t, testkit.Works, Config{}, text+"\n", ProfileDefault)
	}
}

// Known gap: outside of a secret file an address with a random path is one
// like any other, though its name says that it is the key to something.
func TestAddressThatIsAKey(t *testing.T) {
	pw := testkit.Entropy(24, 1803)
	for _, name := range []string{"TOKEN_URL", "WEBHOOK_URL"} {
		line := name + "=https://hooks.acme.dev/services/" + pw + "\n"
		expectRedacted(t, testkit.Leak, Config{}, line, ProfileDefault, pw)
		expectRedacted(t, testkit.Works, Config{}, line, ProfileSecretHeavy, pw)
	}
}
