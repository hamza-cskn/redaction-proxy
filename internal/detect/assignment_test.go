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
