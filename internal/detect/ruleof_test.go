package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// The shape of a whole value says whose it is, wherever it was found; a part
// of one, or a value of no shape, says nothing.
func TestRuleOf(t *testing.T) {
	e := testkit.Entropy
	for value, want := range map[string]string{
		testkit.GitHub(1):                   "github-token",
		"github_pat_" + e(30, 2):            "github-token",
		"glpat-" + e(20, 3):                 "gitlab-token",
		"xoxb-" + e(30, 4):                  "slack-token",
		"sk_live_" + e(24, 5):               "stripe-key",
		"sk-ant-api03-" + e(40, 6):          "anthropic-key",
		"sk-proj-" + e(40, 7):               "openai-key",
		"AIza" + e(35, 8):                   "google-api-key",
		"hf_" + e(34, 9):                    "huggingface-token",
		"npm_" + e(36, 10):                  "npm-token",
		"pypi-" + e(100, 11):                "pypi-token",
		"SG." + e(22, 12) + "." + e(43, 13): "sendgrid-key",
		"AKIA" + strings.ToUpper(strings.ReplaceAll(e(16, 14), "_", "A")): "aws-access-key-id",
		"":                                 "",
		e(32, 15):                          "",
		"see sk_live_" + e(24, 16):         "",
		"sk_live_" + e(24, 17) + " (old)":  "",
		"postgres://a:" + e(20, 18) + "@h": "",
		"your-api-key":                     "",
	} {
		if got := RuleOf(value); got != want {
			t.Errorf("%.12s…: %q, want %q", value, got, want)
		}
	}
}
