package fsproj

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A Laravel project as the sandbox sees it: the application key is a
// stand-in Laravel can encrypt with ("base64:" and as many bytes as the
// real key has, 32 or 16), the same one in .env, in a compose file and in
// the cached configuration; what reads the key and the example's empty line
// are as they were. The real key is back on the real disk when the sandbox
// writes a file that held it or a secret file, and the stand-in is no new
// secret when the sandbox writes it anywhere.
func TestLaravelAppKeyIsAStandin(t *testing.T) {
	for _, n := range []int{32, 16} {
		b := make([]byte, n)
		rand.New(rand.NewSource(11)).Read(b)
		key := "base64:" + base64.StdEncoding.EncodeToString(b)
		const app = "<?php\nreturn [\n    'key' => env('APP_KEY'),\n    'cipher' => 'AES-256-CBC',\n];\n"
		const example = "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=\nAPP_DEBUG=true\n"
		files := func(k string) map[string]string {
			return map[string]string{
				".env": "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=" + k + "\nAPP_DEBUG=true\n", ".env.example": example, "config/app.php": app,
				"api/.env":                   "APP_KEY=\"" + k + "\"\n",
				"bootstrap/cache/config.php": "<?php return ['app' => ['key' => '" + k + "']];\n",
				"docker-compose.yml":         "services:\n  app:\n    environment:\n      APP_KEY: " + k + "\n",
			}
		}
		r := newRig(t, false, files(key))
		env := r.readProj(".env")
		_, s, _ := strings.Cut(env, "APP_KEY=")
		s, _, _ = strings.Cut(s, "\n")
		got, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "base64:"))
		if !strings.HasPrefix(s, "base64:") || err != nil || len(got) != n {
			t.Fatalf("APP_KEY in the sandbox is %q: want base64: and %d bytes (%v)", s, n, err)
		}
		// Both begin with base64:, and one more letter is the same now and then.
		testkit.AssertNoLeak(t, s, "the stand-in", key[7:], key[7:19])
		for f, want := range files(s) {
			if got := r.readProj(f); got != want {
				t.Errorf("%s as the sandbox sees it: %q", f, got)
			}
		}
		entries := len(r.st.Entries())
		// Edits around the stand-in, and the stand-in moved: the real key
		// stays in the files that held it.
		r.sandboxWrite(".env", strings.Replace(env, "APP_DEBUG=true", "APP_DEBUG=false", 1))
		r.sandboxWrite("docker-compose.yml", "services:\n  web:\n    environment:\n      - APP_KEY="+s+"\n      - APP_ENV=local\n")
		r.sandboxWrite("bootstrap/cache/config.php", "<?php return ['app' => ['cipher' => 'AES-256-CBC', 'key' => '"+s+"']];\n")
		// A new secret file gets the real key too.
		r.sandboxWrite(".env.testing", "APP_ENV=testing\nAPP_KEY="+s+"\n")
		for f, want := range map[string]string{
			".env":                       strings.Replace(files(key)[".env"], "APP_DEBUG=true", "APP_DEBUG=false", 1),
			"api/.env":                   files(key)["api/.env"],
			"docker-compose.yml":         "services:\n  web:\n    environment:\n      - APP_KEY=" + key + "\n      - APP_ENV=local\n",
			"bootstrap/cache/config.php": "<?php return ['app' => ['cipher' => 'AES-256-CBC', 'key' => '" + key + "']];\n",
			".env.testing":               "APP_ENV=testing\nAPP_KEY=" + key + "\n",
		} {
			if got := r.readReal(f); got != want {
				t.Errorf("%s on the real disk: %q", f, got)
			}
		}
		// In a file that never held the key the stand-in is no value of
		// the real disk's, and no secret of its own.
		r.sandboxWrite("notes.txt", "key: "+s+"\n")
		if got := r.readReal("notes.txt"); strings.Contains(got, key[7:]) {
			t.Errorf("notes.txt on the real disk holds the key: %q", got)
		}
		if ev := r.events(alarm.Notice); len(ev) == 0 || !strings.Contains(ev[len(ev)-1].Kind+ev[len(ev)-1].Detail, "stays a stand-in") {
			t.Errorf("no notice that notes.txt has a stand-in, not the key: %+v", ev)
		}
		if got := r.readProj("notes.txt"); got != "key: "+s+"\n" {
			t.Errorf("notes.txt in the sandbox: %q", got)
		}
		if n := len(r.st.Entries()); n != entries {
			t.Errorf("the store has %d entries, %d before the sandbox wrote the stand-in", n, entries)
		}
	}
}

// Rails' master key is a file of 32 hex characters and nothing else: no
// name stands before it, the file's own name says what it is. Rails asks for as many.
func TestRailsMasterKeyIsAStandin(t *testing.T) {
	b := make([]byte, 16)
	rand.New(rand.NewSource(12)).Read(b)
	key := hex.EncodeToString(b)
	r := newRig(t, false, map[string]string{"config/master.key": key, "config/credentials/production.key": key + "\n"})
	for _, f := range []string{"config/master.key", "config/credentials/production.key"} {
		got := r.readProj(f)
		testkit.AssertNoLeak(t, got, f, key)
		if ms := standin.FindAll(r.st, got); len(ms) != 1 || !standin.IsKey(got, ms[0]) || len(strings.TrimSpace(got)) != len(key) {
			t.Errorf("%s as the sandbox sees it: %q", f, got)
		}
	}
}

// A key in the sandbox is a stand-in of its form, the same one in every file, and the real
// key is what the user's files have, whatever the sandbox does around it.
func TestKeyIsAStandin(t *testing.T) {
	for _, key := range []string{hex.EncodeToString([]byte(testkit.Entropy(32, 41))), testkit.Entropy(32, 42), base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(32, 43)))} {
		files := func(k string) map[string]string {
			return map[string]string{
				".env": "PORT=80\nJWT_SECRET=" + k + "\n", "config/dev.exs": "config :app,\n  secret_key_base: \"" + k + "\"\n",
				"docker-compose.yml": "services:\n  app:\n    environment:\n      JWT_SECRET: " + k + "\n",
			}
		}
		r := newRig(t, false, files(key))
		_, s, _ := strings.Cut(strings.TrimSpace(r.readProj(".env")), "JWT_SECRET=")
		if len(s) != len(key) || !strings.HasPrefix(s, standin.KeyHead) {
			t.Fatalf("the sandbox has %q", s)
		}
		for f, want := range files(s) {
			if got := r.readProj(f); got != want {
				t.Errorf("%s in the sandbox: %q", f, got)
			}
		}
		entries := len(r.st.Entries())
		for f, text := range map[string]string{
			".env":               "JWT_SECRET=%\nDEBUG=1\nJWT_OLD=\"%\"\n",
			".env.testing":       "JWT_SECRET=%\n",
			"config/dev.exs":     "config :app,\n  secret_key_base: \"%\", port: 4000\n",
			"docker-compose.yml": "services:\n  web:\n    environment:\n      - JWT_SECRET=%\n",
		} {
			r.sandboxWrite(f, strings.ReplaceAll(text, "%", s))
			if got, want := r.readReal(f), strings.ReplaceAll(text, "%", key); got != want {
				t.Errorf("%s on the real disk: %q, want %q", f, got, want)
			}
			if got, want := r.readProj(f), strings.ReplaceAll(text, "%", s); got != want {
				t.Errorf("%s in the sandbox: %q, want %q", f, got, want)
			}
		}
		// In a file that never held it the key isn't put, and the user is told.
		r.sandboxWrite("notes.txt", "key: "+s+"\n")
		testkit.AssertNoLeak(t, r.readReal("notes.txt"), "notes.txt", key)
		if ev := r.events(alarm.Notice); len(ev) == 0 || !strings.Contains(ev[len(ev)-1].Kind+ev[len(ev)-1].Detail, "stays a stand-in") {
			t.Errorf("no notice of notes.txt: %+v", ev)
		}
		if n := len(r.st.Entries()); n != entries {
			t.Errorf("%d entries, %d before", n, entries)
		}
	}
}

// The state of a version that gave keys markers: the sandbox gets the stand-in, and a
// marker that it still has, in a file it kept or one it could not write before, is the
// key on the user's disk.
func TestKeyWithMarkerFromBefore(t *testing.T) {
	key := testkit.Entropy(32, 51)
	env := "PORT=80\nJWT_SECRET=" + key + "\n"
	r := newRig(t, false, map[string]string{"a": "a\n"})
	mk, err := r.st.Register(key, marker.APIKey, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "secret-heavy-env"})
	r.must(err)
	r.relaunch(func(*store.Store) { r.writeReal(".env", env) })
	got := r.readProj(".env")
	if !strings.Contains(got, "JWT_SECRET="+standin.KeyHead) {
		t.Fatalf("the sandbox has %q", got)
	}
	_, s, _ := strings.Cut(strings.TrimSpace(got), "JWT_SECRET=")
	r.sandboxWrite(".env", "PORT=81\nJWT_SECRET="+mk+"\n")
	r.sandboxWrite(".env.local", "JWT_SECRET="+mk+"\nJWT_NEXT="+s+"\n")
	want := map[string]string{".env": strings.Replace(env, "80", "81", 1), ".env.local": "JWT_SECRET=" + key + "\nJWT_NEXT=" + key + "\n"}
	for range 2 {
		for f, text := range want {
			if got := r.readReal(f); got != text {
				t.Errorf("%s on the real disk: %q, want %q", f, got, text)
			}
		}
		r.relaunch(nil) // and stays so
	}
	if got := r.readProj(".env"); got != "PORT=81\nJWT_SECRET="+s+"\n" {
		t.Errorf("after another launch the sandbox has %q", got)
	}
}
