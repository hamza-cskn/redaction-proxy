package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// What everybody has, or nobody can have, is no secret. Each line stood in a project whose
// own tests failed in the sandbox for a marker in its place.
func TestNobodysSecret(t *testing.T) {
	for _, c := range []struct{ name, text string }{
		{".environment", "export PASSWORD_CHARACTERS=\"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789\"\n"}, // DjangoGirls/djangogirls
		{"settings.py", "PASSWORD_CHARACTERS = os.environ.get(\"PASSWORD_CHARACTERS\", \"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789\")\n"},
		{"test-hostProtection.js", "const HOST_PASS = '550e8400-e29b-41d4-a716-446655440000';\n"}, // miroslavpejic85/mirotalk
		{"config_test.go", "\ttoken: \"glpat-tooshort\",\n"},                                      // git-bug/git-bug
		{"shfmt_test.go", "\te := \"POSTGRES_SQL://user:password@host:port/AUTHORS\"\n"},          // sqlc-dev/sqlc
		// A pattern for a token (gothinkster/golang-gin-realworld-example-app), and one for a
		// URL's password (Yelp/detect-secrets).
		{"unit_test.go", "\t`{\"user\":{\"username\":\"user1\",\"token\":\"([a-zA-Z0-9-_.]{115})\"}}`,\n"},
		{"a.js", "expect(res.body).toMatchObject({ token: \"^[0-9a-f]{32,64}$\", session_token: '[^.]+' });\n"},
		{"basic_auth.py", "re.compile(r'://[^{}\\s]+:([^{}\\s]+)@'.format(chars))\n"},
		// Where GNU make's children ask for a place (ninja-build/ninja).
		{"jobserver_test.cc", "  Jobserver::ParseMakeFlagsValue(\"--jobserver-auth=semaphore_name\", &config, &error);\n"},
		// The name of a browser in a call (miroslavpejic85/mirotalk).
		{"test-iceCandidateAddress.js", "display('candidate:1 1 udp 2122260223 0f1e2d3c-aaaa-bbbb.local 50000 typ host')\n"},
		{"a.sdp", "a=candidate:1 1 udp 2122260223 0f1e2d3c-1234-4abc-8def-0123456789ab.local 50000 typ host\n"},
	} {
		if got := shownFile(t, c.name, c.text); got != c.text {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
	// What is nearly one of them is hidden.
	some := testkit.Entropy(16, 9921)
	for _, c := range []struct{ name, text, secret string }{
		{".env", "PASSWORD=abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789\n", "abcdefgh"},
		{"a.js", "const HOST_PASS = '550e8400-e29b-41d4-a716-446655440001';\n", "550e8400"},
		{"a.go", "\ttoken: \"glpat-Zq7kP2mWv9\",\n", "Zq7kP2mW"},
		{"a.go", "\te := \"postgres://user:Zq7kP2mWv9@host:port/app\"\n", "Zq7kP2mW"},
		{"a.go", "\ttoken := \"[" + some + "]{40}\"\n", some},
		{"a.go", "\ttoken := \"[a-z]{4}" + some + "\"\n", some},
		{"a.py", "url = 'https://app:[" + some + "]+@db.example.com/x'\n", some},
		{"a.sh", "run --server-auth=" + some + " --jobserver-auth=3,4\n", some},
		{"a.js", "connect('jane-0f1e2d3c.local')\n", "jane"},
		{"a.js", "connect('0f1e2d3c-aaaa-bbbb.internal')\n", "0f1e2d3c"},
	} {
		if got := shownFile(t, c.name, c.text); strings.Contains(got, c.secret) {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
}

// A password that is a piece of the alphabet is one wherever it stands by itself, and in an
// alphabet it is none (gothinkster/golang-gin-realworld-example-app).
func TestKnownPieceOfAnAlphabet(t *testing.T) {
	got := shownFile(t, "unit_test.go", "body := `{\"password\": \"0123456789\"}`\nvar letters = []rune(\"abcXYZ0123456789\")\nok := json.Password == \"0123456789\"\n")
	if want := "body := `{\"password\": \"<password>\"}`\nvar letters = []rune(\"abcXYZ0123456789\")\nok := json.Password == \"<password>\"\n"; got != want {
		t.Errorf("shown as %q", got)
	}
	// So is one over two kinds of its characters (hexpm/hexpm; tailwind has the alphabet).
	got = shownFile(t, "a_test.exs", "password: \"123456789abcdefgh\"\nletters = \"0123456789abcdefghijk\"\n")
	if want := "password: \"<password>\"\nletters = \"0123456789abcdefghijk\"\n"; got != want {
		t.Errorf("shown as %q", got)
	}
	// Any other value is matched wherever its bytes are.
	for _, v := range []string{testkit.Entropy(10, 9922), "0123456798", "012345678x", "123456789bcdefgh"} {
		if got := shownFile(t, "a.go", "x := `{\"password\": \""+v+"\"}`\ny := \"abcXYZ"+v+"\"\n"); strings.Contains(got, v) {
			t.Errorf("%q is shown in %q", v, got)
		}
	}
}

// How a PASETO of version 4 begins is no host's name. From a comment on the version it was
// one, known everywhere: the program's own constant for it became a stand-in, and the program
// refused each token that its library made.
func TestPasetoVersionIsNoHost(t *testing.T) {
	data := testkit.Entropy(60, 9931)
	for i, text := range redactAll(t, ProfileDefault,
		"    # Atuin uses only v4.local, so it never calls curve code.\n", // atuinsh/atuin, deny.toml
		"    const TOKEN_PREFIX: &str = \"v4.local.\";\n",                 // and crates/atuin-common/src/encryption/paseto_v4.rs
		"{\"data\": \"v4.local."+data+"\"}\n",
	) {
		if strings.Contains(text, "redacted") {
			t.Errorf("text %d has a marker: %q", i, text)
		}
	}
	for _, host := range []string{"v4-db.local", "v4.internal", "v40.local", "v4.corp.local", "db.v4.local", "k4.local"} {
		got := redactAll(t, ProfileDefault, "ssh deploy@"+host+"\n", "connect "+host+"\n")
		if strings.Contains(got[0], host) || strings.Contains(got[1], host) {
			t.Errorf("%s is shown: %q", host, got)
		}
	}
}
