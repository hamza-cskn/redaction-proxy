package detect

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func hexOf(n int, seed uint64) string {
	return hex.EncodeToString([]byte(testkit.Entropy(n, seed)))[:n]
}

// keyShown redacts a file with one value in it, which the launcher found under name if
// there is one, and returns what stands in its place.
func keyShown(t *testing.T, e *Engine, st *store.Store, file, name, before, value, after string) string {
	t.Helper()
	if name != "" {
		if _, err := st.Register(value, marker.Declared, store.Origin{Source: store.SourceFile, Ref: file, Rule: "discover", Key: name}); err != nil {
			t.Fatal(err)
		}
	}
	p := ProfileDefault
	if strings.Contains(file, ".env") {
		p = ProfileSecretHeavy
	}
	res, err := e.RedactFile(file, before+value+after, p, store.Origin{Source: store.SourceFile, InFile: true})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := strings.CutPrefix(res.Text, before)
	if got, ok = strings.CutSuffix(got, after); !ok {
		t.Fatalf("%s: more than the value changed: %q", file, res.Text)
	}
	testkit.AssertNoLeak(t, got, file, value)
	return got
}

// The forms that public projects ask of their keys when they start, each with the line
// that has the key, in either mode.
func TestKeysOfProjects(t *testing.T) {
	const words = "a phrase that is no key at all but stands there for one until then"
	for _, c := range []struct{ repo, file, name, before, value, after, form string }{
		{"rust-lang/crates.io", ".env", "TOKEN_ENCRYPTION_KEY", "export TOKEN_ENCRYPTION_KEY=", hexOf(64, 1), "\n", `^[0-9a-f]{64}$`},
		{"outline/outline", ".env", "UTILS_SECRET", "UTILS_SECRET=", hexOf(64, 2), "\n", `^[0-9a-f]{64}$`},
		{"thechangelog/changelog.com", ".env", "SECRET_KEY_BASE", "SECRET_KEY_BASE=", testkit.Entropy(64, 3), "\n", `^[A-Za-z0-9]{64}$`},
		{"school_house", "config.exs", "", "config :school_house, W,\n  secret_key_base: \"", testkit.Entropy(30, 4) + "+" + testkit.Entropy(33, 5), "\",\n  server: false\n", `^[A-Za-z0-9]{64}$`},
		{"mirego/elixir-boilerplate", ".env.dev.local", "SESSION_SIGNING_SALT", "SESSION_SIGNING_SALT=", testkit.Entropy(64, 6), "\n", `^[A-Za-z0-9]{64}$`},
		{"mirego/elixir-boilerplate", ".env.dev.local", "TELEMETRY_UI_SHARE_KEY", "TELEMETRY_UI_SHARE_KEY=", testkit.Entropy(15, 7), "\n", `^[A-Za-z0-9]{15}$`},
		{"goravel/goravel", ".env", "APP_KEY", "APP_KEY=", testkit.Entropy(32, 8), "\n", `^[A-Za-z0-9]{32}$`},
		{"techschool/simplebank", "app.env", "TOKEN_SYMMETRIC_KEY", "TOKEN_SYMMETRIC_KEY=", testkit.Entropy(32, 9), "\n", `^[A-Za-z0-9]{32}$`},
		{"techschool/simplebank", "app.env", "TOKEN_SYMMETRIC_KEY", "TOKEN_SYMMETRIC_KEY=", strings.Repeat("1234567890", 4)[:32], "\n", `^[0-9a-f]{32}$`},
		{"Kareadita/Kavita", "appsettings.json", "TokenKey", "{\n  \"TokenKey\": \"", words, "\",\n  \"Port\": 5000\n}\n", `^[a-z]{66}$`},
		{"python-discord/site", ".env", "DEFAULT_BOT_API_KEY", "DEFAULT_BOT_API_KEY=", hexOf(40, 10), "\n", `^[0-9a-f]{40}$`},
	} {
		if c.value == words && len(words) != 66 {
			t.Fatalf("%d characters", len(words))
		}
		for _, paranoid := range []bool{false, true} {
			e, st := newEngine(t, Config{Paranoid: paranoid})
			got := keyShown(t, e, st, c.file, c.name, c.before, c.value, c.after)
			if !regexp.MustCompile(c.form).MatchString(got) || !strings.HasPrefix(got, standin.KeyHead) {
				t.Errorf("%s (paranoid %v): %s has %q, want %s", c.repo, paranoid, c.name, got, c.form)
			}
		}
	}
}

// Passwords, tokens, and what reads as words keep a marker, which nobody takes for a value.
func TestWhatKeepsItsMarker(t *testing.T) {
	_, pkcs8, _, _ := derFixtures(t)
	for _, c := range []struct{ name, value string }{
		{"ADMIN_PASSWORD", testkit.Entropy(32, 1)},
		{"DB_PASS", hexOf(64, 2)},
		{"GITHUB_TOKEN", testkit.GitHub(3)},
		{"GITHUB_API_KEY", testkit.GitHub(4)},
		{"ACCESS_TOKEN", testkit.Entropy(40, 5)},
		{"STRIPE_SECRET_KEY", "sk_live_" + testkit.Entropy(24, 6)},
		{"WEBHOOK_SECRET", "whsec_" + testkit.Entropy(32, 7)},
		{"SHARE_KEY", testkit.Entropy(standin.KeyMin-1, 8)},
		{"SHARE_KEY", hexOf(standin.KeyMinHex-1, 9)},
		{"SECRET_KEY", "correct-horse-battery-staple"},
		{"SECRET_KEY", "MySuperSecretKeyForDevelopment1"},
		{"SECRET_KEY", "Sunshine" + "2024!"},
		{"SERVICE_ACCOUNT_KEY", `{"type":"service_account","private_key_id":"` + hexOf(40, 10) + `"}`},
		{"STORAGE_KEY", "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + testkit.Entropy(44, 11) + "==;EndpointSuffix=core.windows.net"},
		{"ANON_KEY", testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"role":"anon","iss":"base","exp":1983812996}`, testkit.Entropy(43, 12))},
		{"MAPS_API_KEY", "AIza" + testkit.Entropy(35, 13)},
		{"MODEL_API_KEY", "sk-proj-" + testkit.Entropy(80, 14)},
		{"JWT_PRIVATE_KEY", base64.StdEncoding.EncodeToString([]byte(testkit.PrivateKey("", testkit.Entropy(64, 15)) + "\n"))},
		{"JWT_PRIVATE_KEY", base64.StdEncoding.EncodeToString(pkcs8)},
	} {
		e, st := newEngine(t, Config{})
		mk, err := st.Register(c.value, marker.Declared, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover", Key: c.name})
		if err != nil {
			t.Fatal(err)
		}
		if got := e.shown(mk, c.value, store.Origin{}); got != mk {
			t.Errorf("%s=%s has %q", c.name, c.value, got)
		}
	}
}

// A stand-in in what the sandbox writes is no new secret: whole, changed or cut short, in
// any place that says "secret", and in base64.
func TestKeyStandinIsNoSecret(t *testing.T) {
	for _, paranoid := range []bool{false, true} {
		for seed := range uint64(12) {
			e, st := newEngine(t, Config{Paranoid: paranoid})
			value := []string{testkit.Entropy(64, 100+seed), hexOf(64, 200+seed), testkit.Entropy(32, 300+seed), base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(32, 400+seed)))}[seed%4]
			a := keyShown(t, e, st, ".env", "APP_SECRET_KEY", "APP_SECRET_KEY=", value, "\n")
			n := len(st.Entries())
			for _, text := range []string{
				"APP_SECRET_KEY=" + a + "\n", "api_key: \"" + a + "\"\n", "const secret = '" + a + "';\n", `{"password":"` + a + `"}`,
				"SECRET_KEY=" + strings.ToUpper(a) + "\n", "SECRET_KEY=" + strings.ToLower(a) + "\n",
				"data:\n  key: " + base64.StdEncoding.EncodeToString([]byte(a)) + "\n",
				"SECRET_KEY=" + a[:len(a)-8] + "\n", "secret=" + a[:20] + "...\n",
				"Authorization: Bearer " + a + "\n",
			} {
				for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
					res, err := e.Redact(text, p, store.Origin{Source: store.SourceSandbox})
					if err != nil || res.Text != text || len(st.Entries()) != n {
						t.Errorf("%s, paranoid %v: %q became %q (%v), %d values more", p, paranoid, text, res.Text, err, len(st.Entries())-n)
						n = len(st.Entries())
					}
				}
			}
			// The key itself is hidden there, by the same stand-in.
			res, err := e.Redact("log: "+value+"\n", ProfileDefault, store.Origin{Source: store.SourceSandbox})
			if err != nil || res.Text != "log: "+a+"\n" {
				t.Errorf("the key in a log: %q %v", res.Text, err)
			}
			// A secret beside a cut one is one still.
			pw := testkit.GitHub(500 + seed)
			res, err = e.Redact(a[:20]+" "+pw+"\n", ProfileDefault, store.Origin{Source: store.SourceSandbox})
			if err != nil {
				t.Fatal(err)
			}
			testkit.AssertNoLeak(t, res.Text, "beside a cut stand-in", pw)
		}
	}
}

// Only the sandbox's word that a token is a key makes it none.
func TestTokenCalledAKeyByTheSandbox(t *testing.T) {
	v := testkit.Entropy(40, 1)
	for _, foreign := range []bool{false, true} {
		en := store.Entry{Type: marker.Token, Value: v, Key: "MY_KEY", Foreign: foreign}
		if isKey(en) == foreign {
			t.Errorf("foreign %v: key %v", foreign, isKey(en))
		}
	}
}
