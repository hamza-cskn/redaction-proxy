package detect

import (
	"strings"
	"testing"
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
	} {
		if got := shownFile(t, c.name, c.text); got != c.text {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
	// What is nearly one of them is hidden.
	for _, c := range []struct{ name, text, secret string }{
		{".env", "PASSWORD=abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789\n", "abcdefgh"},
		{"a.js", "const HOST_PASS = '550e8400-e29b-41d4-a716-446655440001';\n", "550e8400"},
		{"a.go", "\ttoken: \"glpat-Zq7kP2mWv9\",\n", "Zq7kP2mW"},
		{"a.go", "\te := \"postgres://user:Zq7kP2mWv9@host:port/app\"\n", "Zq7kP2mW"},
	} {
		if got := shownFile(t, c.name, c.text); strings.Contains(got, c.secret) {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
}
