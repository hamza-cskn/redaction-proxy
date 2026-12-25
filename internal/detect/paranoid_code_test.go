package detect

import (
	"strings"
	"testing"
)

// besides is a text that stays as it is in paranoid mode, but for the secrets in it.
type besides struct {
	file, text string   // %s is where a secret stands
	secrets    []string // hidden, each in its place
}

// checkBesides checks that of each text nothing is hidden but its secrets, and of each all.
func checkBesides(t *testing.T, cs []besides) {
	t.Helper()
	for _, c := range cs {
		text := c.text
		for _, s := range c.secrets {
			text = strings.Replace(text, "%s", s, 1)
		}
		e, _ := newEngine(t, Config{Paranoid: true})
		got := shownIn(t, e, c.file, text)
		for _, s := range c.secrets {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q is shown: %q", c.file, s, got)
			}
		}
		rest := got
		for i, piece := range strings.Split(c.text, "%s") {
			n := strings.Index(rest, piece)
			if n < 0 || i == 0 && n > 0 {
				t.Errorf("%s: %q is not left as it is: %q", c.file, piece, got)
				break
			}
			rest = rest[n+len(piece):]
		}
	}
}

// A value that says by its form where something is, how long, or which zone, is none
// under a name that isn't a secret's. A guess of one that looks like no key is known
// nowhere else.
func TestParanoidLeavesPlainSettings(t *testing.T) {
	checkBesides(t, []besides{
		{".env", "TZ=Europe/Amsterdam\nDATABASE_URL=\"file:./data.db?connection_limit=1\"\nDB_DATA_PATH=\"migrations/data.py\"\nRESET_PASSWORD_WITHIN=6.hours\nNEXTAUTH_URL=http://localhost:3000\n" +
			"GITHUB_CLIENT_ID=MOCK_GITHUB_CLIENT_ID\nORIGINS=[\"http://localhost:3006\",\"http://localhost:8000\"]\nDB_PASSWORD=%s\nAUTH_X=%s\nSIGNING=%s\n",
			[]string{"6.hours.or.less", "http://sommer9", "file:./" + "xk7Qz9vBn2LmRt4W"}},
	})
	for v, known := range map[string]bool{"Strict": false, "6.hours": false, "Europe/Amsterdam": false, "file:./data.db?connection_limit=1": false, "Tiger" + "2024": true} {
		if got := strings.Join(ParanoidSecrets("AUTH_COOKIE_MODE", v), " "); (got != "") != known {
			t.Errorf("%q under a setting's name: %q is known everywhere", v, got)
		}
		if got := ParanoidSecrets("DB_PASSWORD", v); len(got) != 1 {
			t.Errorf("%q as a password: %q", v, got)
		}
	}
}

// A line of a list that is a text in quotes sets nothing.
func TestParanoidLeavesQuotedTexts(t *testing.T) {
	checkBesides(t, []besides{
		{"pyproject.toml", "[tool.pytest.ini_options]\nmarkers = [\n  \"auth: marks tests related to authentication\",\n  \"token: tests of the tokens alone\",\n]\n\n[tool.app]\npassword = \"%s\"\n", []string{"sommerzeit"}},
		{"config.yml", "notes:\n  - \"auth: tests of the login\"\n  - \"password: %s\"\n", []string{"Sommer im Garten"}},
	})
}
