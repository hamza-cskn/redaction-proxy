package detect

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

var paranoid = Config{Paranoid: true}

// unmatched reports whether the store holds v registered Unmatched.
func unmatched(t *testing.T, st *store.Store, v string) bool {
	t.Helper()
	en, ok := st.Find(v)
	if !ok {
		t.Fatalf("%q is not in the store", v)
	}
	return en.Unmatched
}

// A word of prose or code after a password-like key is hidden there and
// is no known value: the user's own source stays as it is. In paranoid
// mode it is matched everywhere, as before.
func TestPlainWordHiddenInPlaceOnly(t *testing.T) {
	for _, c := range []struct{ line, word, elsewhere string }{
		{"\t// First pass: assign addresses to the symbols", "assign", "func assign(x int) int { return x }"},
		{"\t\tt.Errorf(\"unexpected PWD: want %s, got %s\", dir, pwd)", "want", "if got != want {"},
		{"\tt.Fatalf(\"newFromPassword: should not accept %q\", pw)", "should", "// callers should check the error"},
	} {
		e, st := newEngine(t, Config{})
		res, err := e.Redact(c.line, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Text, c.word) || testkit.Markers(res.Text) != 1 {
			t.Errorf("%s where it was found: %q", c.word, res.Text)
		}
		if !unmatched(t, st, c.word) {
			t.Errorf("%s is registered matched", c.word)
		}
		if everyPath(t, e, c.elsewhere) {
			t.Errorf("%s is matched in %q", c.word, c.elsewhere)
		}

		e, st = newEngine(t, paranoid)
		if _, err := e.Redact(c.line, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
			t.Fatal(err)
		}
		if unmatched(t, st, c.word) || !everyPath(t, e, c.elsewhere) {
			t.Errorf("paranoid: %s is not matched in %q", c.word, c.elsewhere)
		}
	}
}

// Every rule that goes by the key's name alone takes a plain word the
// same way: in YAML, quoted, in JSON, in XML and in a name/value pair.
func TestPlainWordByEveryKeyRule(t *testing.T) {
	for _, text := range []string{
		"password: sunshine",
		`password = "sunshine"`,
		`{"db": {"password": "sunshine"}}`,
		"<password>sunshine</password>",
		"- name: DB_PASSWORD\n  value: sunshine",
	} {
		e, st := newEngine(t, Config{})
		res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Text, "sunshine") || !unmatched(t, st, "sunshine") {
			t.Errorf("%q: got %q", text, res.Text)
		}
		if everyPath(t, e, "a day of sunshine") {
			t.Errorf("%q: sunshine is matched elsewhere", text)
		}
	}
}

// A password with a digit or a sign in it is no plain word, nor are
// letters that can't be words, nor a token or a key of letters; a word as
// the password of a URL has the URL's shape for it, and one a JSON
// document marks as sensitive has the document's word. All are matched
// everywhere in normal mode too.
func TestNotPlainWords(t *testing.T) {
	for _, c := range []struct{ text, value string }{
		{"password: kedi12", "kedi12"},
		{"password: hunter2", "hunter2"},
		{"password: correct-horse", "correct-horse"},
		{"password: foo_bar", "foo_bar"},
		{"password: qkzjvhrmxwpt", "qkzjvhrmxwpt"},
		{`{"db_login": {"value": "sunshine", "sensitive": true}}`, "sunshine"},
		{"api_key: qWzKpLmNrTvXbGhJdYcF", "qWzKpLmNrTvXbGhJdYcF"},
		{"see postgres://app:sunshine@db.example.com/app", "sunshine"},
		{"requirepass sunshine", "sunshine"},
	} {
		e, st := newEngine(t, Config{})
		if _, err := e.Redact(c.text, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
			t.Fatal(err)
		}
		if unmatched(t, st, c.value) || !everyPath(t, e, "it said "+c.value+" there") {
			t.Errorf("%q: %s is not matched elsewhere", c.text, c.value)
		}
	}
}

// A word from a secret file is matched everywhere in both modes, and wins
// over the same word found in other text, whichever came first.
func TestSecretFileWordMatchedEverywhere(t *testing.T) {
	const env, yaml, elsewhere = "DB_PASSWORD=sunshine\n", "db:\n  password: sunshine\n", "a day of sunshine"
	redact := func(e *Engine, text string, p Profile) {
		t.Helper()
		if _, err := e.Redact(text, p, store.Origin{Source: store.SourceFile}); err != nil {
			t.Fatal(err)
		}
	}
	for _, cfg := range []Config{{}, paranoid} {
		e, st := newEngine(t, cfg)
		redact(e, env, ProfileSecretHeavy)
		if unmatched(t, st, "sunshine") || !everyPath(t, e, elsewhere) {
			t.Errorf("paranoid %v: a word of a secret file is not matched", cfg.Paranoid)
		}
		redact(e, yaml, ProfileDefault)
		if unmatched(t, st, "sunshine") || !everyPath(t, e, elsewhere) {
			t.Errorf("paranoid %v: found again in other text, the word is matched no more", cfg.Paranoid)
		}
	}
	e, st := newEngine(t, Config{})
	redact(e, yaml, ProfileDefault)
	if !unmatched(t, st, "sunshine") || everyPath(t, e, elsewhere) {
		t.Fatal("the word is matched before the secret file was read")
	}
	redact(e, env, ProfileSecretHeavy)
	if unmatched(t, st, "sunshine") || !everyPath(t, e, elsewhere) {
		t.Error("the secret file didn't win over the earlier finding")
	}
}

// A declared word, and one found as a URL's password, stay matched when
// a key rule finds them as a plain word afterwards.
func TestPlainWordLeavesMatchedValueMatched(t *testing.T) {
	e, st := newEngine(t, Config{})
	if _, err := st.Register("sunshine", marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Redact("see postgres://app:moonlight@db.example.com/app", ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"sunshine", "moonlight"} {
		if _, err := e.Redact("password: "+w, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
			t.Fatal(err)
		}
		if unmatched(t, st, w) || !everyPath(t, e, "a night of "+w) {
			t.Errorf("%s is matched no more", w)
		}
	}
}

// A store written by one run is read by the next: a plain word stays
// hidden in place only, and one a secret file made matched stays matched.
func TestPlainWordAcrossRestart(t *testing.T) {
	path, key := filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{3}, 32)
	open := func() (*Engine, *store.Store) {
		t.Helper()
		st, err := store.Open(path, key, "test")
		if err != nil {
			t.Fatal(err)
		}
		return New(st, Config{}), st
	}
	e, st := open()
	for _, w := range []string{"sunshine", "moonlight"} {
		if _, err := e.Redact("password: "+w, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}

	e, st = open()
	if !unmatched(t, st, "sunshine") || everyPath(t, e, "a day of sunshine") {
		t.Error("after a restart the plain word is matched")
	}
	res, err := e.Redact("password: sunshine", ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil || strings.Contains(res.Text, "sunshine") || !unmatched(t, st, "sunshine") {
		t.Errorf("after a restart, where it was found: %q %v", res.Text, err)
	}
	if _, err := e.Redact("DB_PASSWORD=moonlight\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}

	e, st = open()
	if unmatched(t, st, "moonlight") || !everyPath(t, e, "a night of moonlight") {
		t.Error("after a restart the secret file's word is matched no more")
	}
	if _, err := e.Redact("password: moonlight", ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	if unmatched(t, st, "moonlight") {
		t.Error("found again as a plain word, the secret file's word is matched no more")
	}
}

// The text stream registers a plain word as Redact does, wherever the
// text is cut, and a secret file's stream registers it matched.
func TestPlainWordInTextStream(t *testing.T) {
	const text = "db:\n  user: app\n  password: sunshine\n  port: 5432\n" +
		"# the lines after it are long enough for the stream to pass the value on before the text ends\n"
	stream := func(e *Engine, p Profile, cut int) string {
		t.Helper()
		ts := e.NewTextStream(p, store.Origin{Source: store.SourceSandbox})
		a, err := writeNow(ts, text[:cut])
		if err != nil {
			t.Fatal(err)
		}
		b, _ := writeNow(ts, text[cut:])
		c, _ := ts.Close()
		return a + b + c
	}
	for cut := 0; cut <= len(text); cut++ {
		e, st := newEngine(t, Config{})
		got := stream(e, ProfileDefault, cut)
		if strings.Contains(got, "sunshine") || testkit.Markers(got) != 1 {
			t.Fatalf("cut at %d: %q", cut, got)
		}
		if !unmatched(t, st, "sunshine") || len(e.KnownHits("a day of sunshine")) != 0 {
			t.Fatalf("cut at %d: the stream registered the plain word matched", cut)
		}
	}
	e, st := newEngine(t, paranoid)
	stream(e, ProfileDefault, len(text)/2)
	if unmatched(t, st, "sunshine") {
		t.Error("paranoid: the stream registered the word Unmatched")
	}
	e, st = newEngine(t, Config{})
	stream(e, ProfileSecretHeavy, len(text)/2)
	if unmatched(t, st, "sunshine") {
		t.Error("a secret file's stream registered the word Unmatched")
	}
}

// A program compares a password with the one that is given a second time: both are
// hidden, and the same way. A word was hidden under the first name only, and Rails
// said "Password confirmation doesn't match Password".
func TestPasswordGivenTwice(t *testing.T) {
	for _, text := range []string{
		"    password: '%',\n    password_confirmation: '%',\n    confirmed_at: Time.now.utc,\n", // mastodon/mastodon, db/seeds/04_admin.rb
		"User.create!(password: \"%\", password_confirmation: \"%\")\n",
		"await register({ password: '%', passwordConfirm: '%' })\n",
		"await register({ password: '%', passwordConfirmation: '%' })\n",
		"data = {'password1': '%', 'password2': '%'}\n", // Django's form
		"{\"password\": \"%\", \"password_repeat\": \"%\"}",
		"{\"newPassword\": \"%\", \"confirmNewPassword\": \"%\"}",
	} {
		for _, pw := range []string{"mastodonadmin", testkit.Entropy(16, 5)} {
			line := strings.ReplaceAll(text, "%", pw)
			got := redactAll(t, ProfileDefault, line)[0]
			ms := marker.Pattern.FindAllString(got, -1)
			if strings.Contains(got, pw) || len(ms) != 2 || ms[0] != ms[1] {
				t.Errorf("%q became %q", line, got)
			}
		}
	}
	// No password's second name.
	for _, line := range []string{
		"pass2: 'inline-functions'\n", "bypass1 = \"vacuum\"\n", "confirmation: 'mastodonadmin'\n", "confirm: \"mastodonadmin\"\n",
		"password_confirmation: params[:password_confirmation]\n", "passwordConfirm: values.password,\n", "password2: string;\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
}

// What a form says under a password's confirmation is no password (danny-avila/LibreChat,
// client/src/locales, pglombardo/PasswordPusher, config/locales).
func TestLabelOfAPasswordsConfirmation(t *testing.T) {
	for _, text := range []string{
		"{\n  \"com_auth_password_confirm\": \"Confirmer le mot de passe\",\n}\n",
		"        password_confirmation: Confirm password\n        name: x\n",
		"      new_password_confirmation: Confirmaci\u00f3 de la nova contrasenya",
		"        'password_confirmation' => '\u0baa\u0bbe\u0bb8\u0bcd \u0b89\u0bb1\u0bc1\u0ba4\u0bbf',\n",
	} {
		if got := redactAll(t, ProfileDefault, text)[0]; got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
	eng, _ := newEngine(t, Config{})
	file := "{\n  \"com_auth_password_confirm\": \"Confirmer le mot de passe\"\n}\n"
	if res, err := eng.RedactFile("translation.json", file, ProfileDefault, store.Origin{Source: store.SourceFile, InFile: true}); err != nil || res.Text != file {
		t.Errorf("a file of translations became %q, %v", res.Text, err)
	}
	phrase := strings.Join([]string{"granite", "wombats", "sing", "loudly"}, " ")
	random := testkit.Entropy(16, 9961)
	for _, c := range [][2]string{
		{"password: '" + phrase + "',\npassword_confirmation: '" + phrase + "',\n", phrase},
		{"{\"password\": \"" + phrase + "\", \"password_confirmation\": \"" + phrase + "\"}\n", phrase},
		{"connect(\"app\", DB_PASSWORD_2=\"" + phrase + "\")\n", phrase},
		{"password_confirmation: '" + random + "',\n", random},
		{"password_confirmation: '" + random + " " + random + "',\n", random},
		{"password_confirmation: " + random + "\n", random},
		{"password_confirmation: 'sunshine',\n", "sunshine"},
		{"password_confirmation: 'granite wombats 4817',\n", "wombats"},
	} {
		if got := redactAll(t, ProfileDefault, c[0])[0]; strings.Contains(got, c[1]) {
			t.Errorf("%q shows it: %q", c[0], got)
		}
	}
	if got := redactEnv(t, "PASSWORD_CONFIRMATION='"+phrase+"'"); strings.Contains(got, "wombats") {
		t.Errorf("a secret file shows it: %q", got)
	}
}
