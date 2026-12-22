package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// inEveryProfile runs text through Redact as a file of the project and as
// one of its secret files.
func inEveryProfile(t *testing.T, text string, check func(p Profile, got string)) {
	t.Helper()
	for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
		check(p, redactAll(t, p, text)[0])
	}
}

// .NET names a library by eight bytes of a hash of its public key. As a
// token one of them was a known value in all of Microsoft's libraries, and
// nuget.exe, which says it 40 times, was withheld as a whole
// (neozhu/CleanArchitectureWithBlazorServer).
func TestPublicKeyTokenIsNoToken(t *testing.T) {
	token := "b77a5c56" + "1934e089" // Microsoft's, of mscorlib
	for _, text := range []string{
		"    <value>System.Resources.ResXResourceReader, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=TOKEN</value>\n",
		"  <assembly alias=\"System.Windows.Forms\" name=\"System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=TOKEN\" />\n",
		"        <assemblyIdentity name=\"Newtonsoft.Json\" publicKeyToken=\"TOKEN\" culture=\"neutral\" />\n",
		"      <PublicKeyToken>TOKEN</PublicKeyToken>\n",
		"{\"name\": \"System.Data\", \"publicKeyToken\": \"TOKEN\"}",
	} {
		text = strings.ReplaceAll(text, "TOKEN", token)
		if got := redactAll(t, ProfileDefault, text)[0]; got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
	// Another length, another name, and the key itself.
	eight, long, key := tokHex("publisher", 16), testkit.Entropy(24, 7302), tokHex("public key", 320)
	for _, c := range []struct{ text, secret string }{
		{"PublicKeyToken=VALUE\n", long},
		{"PublicKeyToken=VALUE\n", tokHex("longer", 40)},
		{"publicKeyToken=\"VALUE\"", long},
		{"PUBLIC_KEY_TOKEN=VALUE\n", eight},
		{"ApiToken=VALUE\n", eight},
		{"accessToken=\"VALUE\"", eight},
		{"{\"token\": \"VALUE\"}", eight},
		{"[assembly: InternalsVisibleTo(\"Tests, PublicKey=VALUE\")]\n", key},
	} {
		text := strings.ReplaceAll(c.text, "VALUE", c.secret)
		inEveryProfile(t, text, func(p Profile, got string) {
			if strings.Contains(got, c.secret) {
				t.Errorf("%s: %q shows it: %q", p, text, got)
			}
		})
	}
}

// What stands in a secret and in the code of every program that makes such ones
// is no piece of it: the alphabet that an example's key counts through
// (n8n-io/n8n, danny-avila/LibreChat), and in an address that AWS signed the
// name of the way it did (redact-proxy's own code).
func TestPublicPieceOfASecret(t *testing.T) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	random := testkit.Entropy(40, 7311)
	signed := "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" +
		"AKIA" + strings.ToUpper(testkit.Entropy(16, 7312)) + "%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400" +
		"&X-Amz-SignedHeaders=host&X-Amz-Signature=" + tokHex("signature", 64)
	for _, c := range []struct {
		name, teaches, elsewhere string
		shown                    bool
	}{
		{"an alphabet", "apiKey: 'sk-ant-api03-" + alphabet + "',\n", "const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ" + alphabet + "';\n", true},
		{"the letters", "apiKey: 'sk-ant-api03-" + alphabet + "',\n", "stopwords = [\"abcdefghijklmnopqrstuvwxyz\"]\n", true},
		{"a way to sign", "url = \"" + signed + "\"\n", "\tsigV4Alg = \"AWS4-HMAC-SHA256\"\n", true},
		{"with its name", "url = \"" + signed + "\"\n", "q := \"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=\" + id\n", true},
		{"a piece of a key", "apiKey: 'sk-ant-api03-" + random + "',\n", "const part = '" + random[4:36] + "';\n", false},
		{"behind an alphabet", "apiKey: 'sk-ant-api03-" + alphabet + random + "',\n", "const part = '" + random[4:36] + "';\n", false},
		{"a signature", "url = \"" + signed + "\"\n", "sig := \"" + tokHex("signature", 64) + "\"\n", false},
	} {
		e, _ := newEngine(t, Config{})
		var got string
		for _, text := range []string{c.teaches, c.elsewhere} {
			res, err := e.Redact(text, ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			got = res.Text
		}
		if (got == c.elsewhere) != c.shown {
			t.Errorf("%s: %q became %q", c.name, c.elsewhere, got)
		}
	}
}

// The domain every cluster has by default is no machine; what stands before it
// says which one (danny-avila/LibreChat, authelia/authelia).
func TestClusterDomainIsNoHost(t *testing.T) {
	for _, text := range []string{
		"  searches:\n    - \"svc.cluster.local\"\n",
		"your cluster is configured with the default DNS domain name of `cluster.local`.\n",
		"      trustDomain: cluster.local\n",
	} {
		if got := redactAll(t, ProfileDefault, text)[0]; got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
	for _, host := range []string{"api.default.svc.cluster.local", "vault.svc.cluster.local", "db.cluster.local", "mycluster.local", "svc.mycluster.local"} {
		text := "url: http://" + host + ":8080/\n"
		inEveryProfile(t, text, func(p Profile, got string) {
			if strings.Contains(got, host) {
				t.Errorf("%s: %q shows it: %q", p, text, got)
			}
		})
	}
}

// CREDS_KEY and CREDS_IV name a secret, the key an application encrypts what its
// users entrust to it with. In a file that is no secret file nothing else does:
// a key in hex has no shape of its own (danny-avila/LibreChat's docker-smoke.yml,
// .env.test.example and service.spec.ts).
func TestCredsKey(t *testing.T) {
	key, iv := tokHex("creds key", 64), tokHex("creds iv", 32)
	for _, c := range []struct{ file, text string }{
		{"docker-smoke.yml", "            -e CREDS_KEY=<key> \\\n            -e CREDS_IV=<iv> \\\n"},
		{"docker-compose.yml", "    environment:\n      CREDS_KEY: <key>\n      CREDS_IV: \"<iv>\"\n"},
		{"iv.yml", "CREDS_IV: <iv>\n"}, // no other word for a secret in the file
		{"service.spec.ts", "process.env.CREDS_KEY = '<key>';\nprocess.env.CREDS_IV = '<iv>';\n"},
		{"crypto.ts", "const config = { credsKey: '<key>', credsIv: '<iv>' };\n"},
		{"env_test.go", "func init() {\n\tos.Setenv(\"CREDS_KEY\", \"<key>\")\n\tos.Setenv(\"CREDS_IV\", \"<iv>\")\n}\n"},
	} {
		text := strings.NewReplacer("<key>", key, "<iv>", iv).Replace(c.text)
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile(c.file, text, ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		testkit.AssertNoLeak(t, res.Text, text, iv)
		if strings.Contains(text, key) {
			testkit.AssertNoLeak(t, res.Text, text, key)
		}
	}
	// What the same names stand before in the code of danny-avila/LibreChat, and
	// what else ends in such a word (tortoise/tortoise-orm, n8n-io/n8n, golang.org/x/sys).
	for _, c := range []struct{ file, text string }{
		{"credentials.ts", "interface Keys {\n  CREDS_KEY: string;\n  CREDS_IV: string;\n}\nconst keys = { CREDS_KEY: second, CREDS_IV: next };\n"},
		{"credentials.spec.ts", "process.env.CREDS_KEY = 'a'.repeat(64);\nprocess.env.CREDS_IV = originalCredsIv;\n"},
		{"workflow.ts", "export const NODE_WITH_NO_CRED = '0133467b-df4a-473d-9295-fdd9d01fa45a';\n"},
		{"constants.ts", "export const UNKNOWN_ERROR_MESSAGE_CRED = 'UNKNOWN ERROR';\n"},
		{"zerrors_freebsd_386.go", "const (\n\tLOCAL_CREDS = 0x2\n\tSCM_CREDS = 0x3\n)\n"},
		{"test_connection.py", "options = {\"cred_key\": \"some_val\", \"connection_name\": alias}\n"},
	} {
		e, _ := newEngine(t, Config{})
		if res, err := e.RedactFile(c.file, c.text, ProfileDefault, fromFile); err != nil || res.Text != c.text {
			t.Errorf("%s: %q became %q (%v)", c.file, c.text, res.Text, err)
		}
	}
	// Known gap: the word that ends a here-document counts as the last line of a
	// value of words above it, whatever the setting is called. The script in the
	// sandbox has no end of the document then (danny-avila/LibreChat's
	// credentials_render_test.sh).
	script := "cat > values.yaml <<'YAML'\nenv:\n  CREDS_IV: fixture-iv\nYAML\nhelm template .\n"
	e, _ := newEngine(t, Config{})
	res, err := e.RedactFile("credentials_render_test.sh", script, ProfileDefault, fromFile)
	testkit.Check(t, testkit.Wrong, err == nil && strings.Contains(res.Text, "\nYAML\nhelm"), "the end of the document is hidden: %q", res.Text)
	// By its name alone a value under X_CREDS is none: in 226 projects 15 stand
	// there, IDs of nodes, names and texts, and no secret.
	pw := testkit.Entropy(12, 9441)
	text := "    environment:\n      REGISTRY_CREDS: deploy:" + pw + "\n"
	got := redactAll(t, ProfileDefault, text)[0]
	testkit.Check(t, testkit.Leak, !strings.Contains(got, pw), "REGISTRY_CREDS is in clear: %s", got)
	got = redactAll(t, ProfileSecretHeavy, "REGISTRY_CREDS=deploy:"+pw+"\n")[0]
	testkit.AssertNoLeak(t, got, text, pw)
}
