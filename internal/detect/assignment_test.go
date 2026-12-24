package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A random secret under a secret-like key is caught whatever its shape. A
// random string that starts in lower case and has an upper-case letter
// before its first digit looks like a camelCase identifier; the code filter
// must not take it for one.
func TestRandomSecretsInAssignments(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	missed, limit := 0, 0
	for seed := uint64(1); seed <= 300; seed++ {
		for _, n := range []int{20, 32, 40} {
			v := testkit.Entropy(n, seed)
			for _, line := range []string{"aws_secret_access_key = " + v, "client_secret: " + v, "api_token = " + v, "[default]\naws_secret_access_key = " + v} {
				for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
					res, err := eng.Redact(line+"\n", p, store.Origin{Source: store.SourceSandbox, InSandbox: true})
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(res.Text, v) {
						continue
					}
					// Known limit (§10.4): in general text, a value that reads
					// as a camelCase identifier is taken for one.
					if p == ProfileDefault && camelIdentifier(v) {
						limit++
						continue
					}
					missed++
					if missed <= 5 {
						t.Errorf("missed %q (profile %d)", line, p)
					}
				}
			}
		}
	}
	if missed > 0 {
		t.Fatalf("%d of %d random secrets missed", missed, 300*3*4*2)
	}
	t.Logf("%d values in identifier shape kept in general text (known limit)", limit)
}

// So in a file that says by its name that nothing in it is code: what stands behind
// a colon in YAML is a string, with quotes or without. A password of letters alone,
// as many generators make them, has the shape of a name of the code's often, but
// its parts read as no text.
func TestPasswordOfLettersInSettings(t *testing.T) {
	const n = 300
	for _, c := range []struct {
		line string
		gap  testkit.Gap
	}{
		{"password: V\n", testkit.Works},
		{"password: \"V\"\n", testkit.Works},
		{"db_şifresi: V\n", testkit.Works},
	} {
		eng, _ := newEngine(t, Config{})
		shown := 0
		for seed := range uint64(n) {
			v := strings.Map(func(r rune) rune { // Entropy has digits too
				if r >= '0' && r <= '9' {
					return r - '0' + 'k'
				}
				return r
			}, testkit.Entropy(16, 73000+seed))
			res, err := eng.RedactFile("config.yml", strings.Replace(c.line, "V", v, 1), ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "config.yml"})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(res.Text, v) {
				shown++
			}
		}
		testkit.Check(t, c.gap, shown == 0, "%q: %d of %d random passwords are shown", c.line, shown, n)
	}
}

// Identifiers in code stay: they name a secret, they aren't one.
func TestIdentifiersInAssignmentsKept(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	for _, line := range []string{
		"token = authTokenValue", "apiKey = configuredApiKey", "client_secret = loadClientSecret",
		"password = userPassword", "auth = requestAuthHeader", "api_key = getKeyFromVault",
	} {
		res, err := eng.Redact(line+"\n", ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != line+"\n" {
			t.Errorf("%q redacted to %q", line, res.Text)
		}
	}
}

func TestCamelIdentifier(t *testing.T) {
	for _, v := range []string{"authTokenValue", "configuredApiKey", "opaqueValue123", "getHTTPResponse", "parseURLForUser",
		"userPassword", "loadClientSecret", "myKeyV2", "requestAuthHeader"} {
		if !camelIdentifier(v) {
			t.Errorf("%q not taken for an identifier", v)
		}
	}
	for _, v := range []string{"wNB1f2j0ZhGTbAIjXQR6", "yaC5CN60BQqpAGHWZHgfdo7s7DJ7ilGXHhyuuveC", "abNBfjZhGTbAIjXQR",
		"hunter2", "token", "aB", "aBcD", "get_value", "xQ", "value", "abc123def", "myKeyV", "aBcDeF2",
		"AuthTokenValue"} {
		if camelIdentifier(v) {
			t.Errorf("%q taken for an identifier", v)
		}
	}
}

// In secret-heavy output, YAML-style "key: value" needs the space after the
// colon, so a bare URL isn't read as "https: //…".
func TestSecretHeavyURLLine(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	in := "https://docs.example.com/getting-started-with-the-cli\n"
	res, err := eng.Redact(in, ProfileSecretHeavy, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	if err != nil || res.Text != in {
		t.Fatalf("%q -> %q (%v)", in, res.Text, err)
	}
}

// A value that says what its own name says is no secret: it is what a key or a way to
// log in is called elsewhere. Hidden, "basic-auth" was a marker in the code that asks
// for it too.
func TestValueLikeItsName(t *testing.T) {
	for _, line := range []string{
		"    BASIC_AUTH = \"basic-auth\"\n        auth_methods={\"basic-auth\", \"macaroon\"},\n", // pypi/warehouse
		"API_KEY = \"api-key\"\n", "const kApiKey = 'k_api_key';\n", "BearerToken: \"bearer_token\",\n", "SESSION_ID = 'sessionId'\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
	secret := testkit.Entropy(24, 81)
	for _, line := range []string{"BASIC_AUTH = \"basic-" + secret + "\"\n", "API_KEY = \"" + secret + "\"\n", "API_KEY = \"api-key-" + secret + "\"\n"} {
		testkit.AssertNoLeak(t, redactAll(t, ProfileDefault, line)[0], line[:9], secret)
	}
	for _, line := range []string{"DB_PASSWORD=db-password", "BASIC_AUTH=basic-auth"} { // a secret file's name says it
		if got := redactEnv(t, line); strings.Contains(got, "basic-auth") || strings.Contains(got, "db-password") {
			t.Errorf("%s is shown in a secret file: %q", line, got)
		}
	}
}

// A name that says what is done to a key has a choice for a value, one of the words that
// the program knows. As a marker it was none of them.
func TestChoiceUnderWhatIsDone(t *testing.T) {
	for _, line := range []string{
		"\tcreateCredential: 'require_approval',\n\tdeleteCredential: 'require_approval',\n", // n8n-io/n8n, packages/@n8n/api-types/src/schemas/instance-ai.schema.ts
		"rotate_api_key: \"always_ask\"\n", "  \"revokeToken\": \"needs-review\",\n", "DELETE_TOKEN = \"never_allow\"\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
	// A password is set and changed under such names too, and a key is no choice.
	secret, words := testkit.Entropy(24, 82), "granite"+"_"+"wombats"
	for _, line := range []string{
		"createCredential: '" + secret + "',\n", "use_api_key: \"" + secret + "\"\n", "getToken: '" + words + "_4817',\n",
		"resetPassword: '" + words + "',\n", "credential: '" + words + "',\n", "apiCredential: '" + words + "',\n", "getaway_token: '" + words + "',\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got == line {
			t.Errorf("%q is shown", line)
		}
	}
	if got := redactEnv(t, "USE_API_KEY="+words); strings.Contains(got, words) {
		t.Errorf("words under a key's name are shown in a secret file: %q", got)
	}
}
