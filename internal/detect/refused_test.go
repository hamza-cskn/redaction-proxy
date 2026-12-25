package detect

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/testkit"
)

// A marker has a form of its own, and some programs look at the form of a setting
// before they use it. Each case is the line that stops a public project in the sandbox,
// with the check that its program makes: the real value passes it, a marker doesn't. So
// a key has a stand-in of its own form there (standinkey.go). A password keeps its marker
// (docs/open-decisions.md).
func TestMarkerThatAProgramRefuses(t *testing.T) {
	inBase64 := func(shown, _ string) bool {
		_, err := base64.StdEncoding.DecodeString(shown)
		return err == nil
	}
	// ASP.NET Core Identity's rules for a password, as they are unless a program sets
	// others: a capital, a small letter, a digit and a sign.
	identity := func(shown, _ string) bool {
		sign := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
		return len(shown) >= 6 && strings.ContainsFunc(shown, unicode.IsUpper) && strings.ContainsFunc(shown, unicode.IsLower) &&
			strings.ContainsFunc(shown, unicode.IsDigit) && strings.ContainsFunc(shown, sign)
	}
	key := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(66, 9101)))
	short := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(36, 9102)))
	for _, c := range []struct {
		repo, file, before, value, after string
		accepts                          func(shown, line string) bool
		gap                              testkit.Gap // none: a key, which has a stand-in of its form
	}{
		{"elunez/eladmin", "application-dev.yml", "jwt:\n  header: Authorization\n  base64-secret: ${JWT_BASE64_SECRET:", key, "}\n", inBase64, testkit.Works},
		{"alexey-lapin/realworld-backend-micronaut", "application.yml", "signatures:\n  secret:\n    generator:\n      secret: ", short, "\n      base64: true\n", inBase64, testkit.Works},
		{"jasontaylordev/CleanArchitecture", "Web.http", "@Password=", "Administrator" + "1!", "\n", identity, testkit.Wrong},
		{"NimblePros/eShopOnWeb", "AuthorizationConstants.cs", "    public const string DEFAULT_PASSWORD = \"", "Pass" + "@word1", "\";\n", identity, testkit.Wrong},
		{"mirego/elixir-boilerplate", ".env.dev.local", "TELEMETRY_UI_SHARE_KEY=", testkit.Entropy(15, 9103), "\n", func(shown, _ string) bool { return len(shown) < 16 }, testkit.Works},
		{"semantic-release/semantic-release", "errors.test.js", "      repositoryUrl: \"https://x-access-token:", "secret" + "-token", "@github.com/owner/repo.git\",\n",
			func(_, line string) bool { return utf8.RuneCountInString(line) <= 120 }, testkit.Wrong}, // prettier --check
	} {
		line := func(text string) string {
			from := strings.LastIndex(text[:min(len(text), len(c.before))], "\n") + 1
			l, _, _ := strings.Cut(text[from:], "\n")
			return l
		}
		text := c.before + c.value + c.after
		if !c.accepts(c.value, line(text)) {
			t.Fatalf("%s: the program refuses %q itself", c.repo, c.value)
		}
		got := redactNamed(t, c.file, text)
		testkit.AssertNoLeak(t, got, c.repo, c.value)
		shown, ok := strings.CutPrefix(got, c.before)
		if shown, ok = strings.CutSuffix(shown, c.after); !ok || shown == "" {
			t.Errorf("%s: more than the value changed: %q", c.repo, got)
			continue
		}
		testkit.Check(t, c.gap, c.accepts(shown, line(got)), "%s: its program refuses %q", c.repo, shown)
	}
}
