package fsproj

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// A Laravel project as the sandbox sees it: the application key is a
// marker, "base64:" and all, in .env and in the cached configuration; what
// reads the key and the example's empty line are as they were. The key is
// back on the real disk when the sandbox writes the file.
func TestLaravelAppKeyIsAMarker(t *testing.T) {
	b := make([]byte, 32)
	rand.New(rand.NewSource(11)).Read(b)
	key := "base64:" + base64.StdEncoding.EncodeToString(b)
	const app = "<?php\nreturn [\n    'key' => env('APP_KEY'),\n    'cipher' => 'AES-256-CBC',\n];\n"
	const example = "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=\nAPP_DEBUG=true\n"
	env := "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=" + key + "\nAPP_DEBUG=true\n"
	r := newRig(t, false, map[string]string{
		".env": env, ".env.example": example, "config/app.php": app,
		"api/.env":                   "APP_KEY=\"" + key + "\"\n",
		"bootstrap/cache/config.php": "<?php return ['app' => ['key' => '" + key + "']];\n",
		"docker-compose.yml":         "services:\n  app:\n    environment:\n      APP_KEY: " + key + "\n",
	})
	m := r.marker(key)
	for f, want := range map[string]string{
		".env": "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=" + m + "\nAPP_DEBUG=true\n", ".env.example": example, "config/app.php": app,
		"api/.env":                   "APP_KEY=\"" + m + "\"\n",
		"bootstrap/cache/config.php": "<?php return ['app' => ['key' => '" + m + "']];\n",
		"docker-compose.yml":         "services:\n  app:\n    environment:\n      APP_KEY: " + m + "\n",
	} {
		if got := r.readProj(f); got != want {
			t.Errorf("%s as the sandbox sees it: %q", f, got)
		}
	}
	r.sandboxWrite(".env", strings.Replace(r.readProj(".env"), "APP_DEBUG=true", "APP_DEBUG=false", 1))
	if got, want := r.readReal(".env"), strings.Replace(env, "APP_DEBUG=true", "APP_DEBUG=false", 1); got != want {
		t.Errorf(".env on the real disk: %q", got)
	}
}

// Rails' master key is a file of 32 hex characters and nothing else: no
// name stands before it, the file's own name says what it is.
func TestRailsMasterKeyIsAMarker(t *testing.T) {
	b := make([]byte, 16)
	rand.New(rand.NewSource(12)).Read(b)
	key := hex.EncodeToString(b)
	r := newRig(t, false, map[string]string{"config/master.key": key, "config/credentials/production.key": key + "\n"})
	for _, f := range []string{"config/master.key", "config/credentials/production.key"} {
		got := r.readProj(f)
		testkit.AssertNoLeak(t, got, f, key)
		if len(marker.FindAll(got)) != 1 {
			t.Errorf("%s as the sandbox sees it: %q", f, got)
		}
	}
}
