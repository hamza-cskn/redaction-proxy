package detect

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"testing"

	"redactproxy/internal/marker"
)

// randBytes are n bytes that look random and are the same on every run.
func randBytes(n int, seed int64) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

// scanBoth fails unless value is a finding of text in both profiles.
func scanBoth(t *testing.T, e *Engine, text, value string) {
	t.Helper()
	for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
		fs := e.Scan(text, p)
		found := false
		for _, f := range fs {
			found = found || f.Value == value
		}
		if !found {
			t.Errorf("%q (%s): %q is not found: %s", text, p, value, describe(fs))
		}
	}
}

// Laravel's application key is "base64:" and 32 random bytes (16 with
// AES-128): what encrypts the sessions and the cookies. The whole value is
// the secret, the prefix too, under any name and with none.
func TestLaravelAppKey(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for seed := int64(1); seed <= 25; seed++ {
		for _, n := range []int{32, 16} {
			key := "base64:" + base64.StdEncoding.EncodeToString(randBytes(n, seed))
			for _, text := range []string{
				"APP_KEY=" + key + "\n",
				"APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=" + key + "\nAPP_DEBUG=true\n",
				"APP_KEY=\"" + key + "\"\n",
				"APP_KEY='" + key + "'\n",
				"export APP_KEY=" + key + "\n",
				"SOMETHING_KEY=" + key + "\n",
				"secret: " + key + "\n",
				"  app:\n    secret: \"" + key + "\"\n",
				"      APP_KEY: " + key + "\n",
				"    'key' => '" + key + "',\n",
				"$ php artisan key:generate --show\n" + key + "\n",
			} {
				scanBoth(t, e, text, key)
			}
		}
	}
	// One finding, an API key, in either profile.
	key := "base64:" + base64.StdEncoding.EncodeToString(randBytes(32, 99))
	for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
		fs := e.Scan("APP_KEY="+key+"\n", p)
		if len(fs) != 1 || fs[0].Value != key || fs[0].Type != marker.APIKey {
			t.Errorf("%s: %s", p, describe(fs))
		}
	}
}

// What stands where the key would: the file that reads it, an empty or a
// placeholder value, a longer base64 value that is no key.
func TestLaravelAppKeyPlaceholders(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for _, text := range []string{
		"    'key' => env('APP_KEY'),\n",
		"    'cipher' => 'AES-256-CBC',\n",
		"APP_KEY=\n",
		"APP_KEY=base64:\n",
		"APP_KEY=${APP_KEY}\n",
		"APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"APP_KEY=base64:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\n",
		"php artisan key:generate\n",
		"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk\n",
	} {
		if fs := e.Scan(text, ProfileDefault); len(fs) != 0 {
			t.Errorf("%q: %s", text, describe(fs))
		}
	}
}

// The secrets other frameworks keep under their own names: Rails' and
// Phoenix's secret_key_base, Rails' master key, Django's SECRET_KEY,
// Symfony's APP_SECRET.
func TestFrameworkSecrets(t *testing.T) {
	e, _ := newEngine(t, Config{})
	hex16, hex64 := hex.EncodeToString(randBytes(16, 7)), hex.EncodeToString(randBytes(64, 8))
	django := "django-insecure-" + base64.RawURLEncoding.EncodeToString(randBytes(38, 9))[:50]
	phoenix := base64.StdEncoding.EncodeToString(randBytes(48, 10))
	for _, c := range []struct{ name, text, value string }{
		{"rails secrets.yml", "development:\n  secret_key_base: " + hex64 + "\n", hex64},
		{"rails env", "SECRET_KEY_BASE=" + hex64 + "\n", hex64},
		{"rails compose", "    environment:\n      SECRET_KEY_BASE: \"" + hex64 + "\"\n", hex64},
		{"rails master key env", "RAILS_MASTER_KEY=" + hex16 + "\n", hex16},
		{"django settings.py", "SECRET_KEY = '" + django + "'\n", django},
		{"django env", "SECRET_KEY=" + django + "\n", django},
		{"django env quoted", "DJANGO_SECRET_KEY=\"" + django + "\"\n", django},
		{"symfony", "APP_ENV=dev\nAPP_SECRET=" + hex16 + "\n", hex16},
		{"phoenix env", "SECRET_KEY_BASE=" + phoenix + "\n", phoenix},
	} {
		t.Run(c.name, func(t *testing.T) { scanBoth(t, e, c.text, c.value) })
	}
	// Elixir's syntax is no secret file's: the default profile reads it.
	exs := "config :app, AppWeb.Endpoint,\n  secret_key_base: \"" + phoenix + "\",\n  watchers: []\n"
	if fs := e.Scan(exs, ProfileDefault); len(fs) != 1 || fs[0].Value != phoenix {
		t.Errorf("phoenix dev.exs: %s", describe(fs))
	}
	// What reads the secret is none.
	for _, text := range []string{
		"  secret_key_base: <%= ENV[\"SECRET_KEY_BASE\"] %>\n",
		"  secret_key_base: System.get_env(\"SECRET_KEY_BASE\")\n",
		"SECRET_KEY = os.environ['SECRET_KEY']\n",
		"SECRET_KEY = env('DJANGO_SECRET_KEY')\n",
		"    secret: '%env(APP_SECRET)%'\n",
	} {
		if fs := e.Scan(text, ProfileDefault); len(fs) != 0 {
			t.Errorf("%q: %s", text, describe(fs))
		}
	}
}

// Rails' master key is 32 hex characters and nothing else, in a file whose
// name says it is a key: a secret file's whole content. A hash is longer,
// and in other text nothing says what the number is.
func TestRailsMasterKeyFile(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for seed := int64(1); seed <= 25; seed++ {
		key := hex.EncodeToString(randBytes(16, seed))
		for _, text := range []string{key, key + "\n", key + "\r\n"} {
			fs := e.Scan(text, ProfileSecretHeavy)
			if len(fs) != 1 || fs[0].Value != key || fs[0].Type != marker.APIKey {
				t.Errorf("%q: %s", text, describe(fs))
			}
		}
		if fs := e.Scan(key+"\n", ProfileDefault); len(fs) != 0 {
			t.Errorf("default: %s", describe(fs))
		}
	}
	for _, text := range []string{
		hex.EncodeToString(randBytes(20, 1)) + "\n", hex.EncodeToString(randBytes(32, 1)) + "\n",
		"00000000000000000000000000000000\n", "commit " + hex.EncodeToString(randBytes(16, 1)) + "\n",
	} {
		if fs := e.Scan(text, ProfileSecretHeavy); len(fs) != 0 {
			t.Errorf("%q: %s", text, describe(fs))
		}
	}
}
