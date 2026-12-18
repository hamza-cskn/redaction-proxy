package detect

import (
	"encoding/base64"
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
