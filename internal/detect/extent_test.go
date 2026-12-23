package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Lines of real projects whose marker took a sign that is no part of the
// value: the file was no longer valid, or the value with the sign was
// replaced in every file that has both. PW is where a secret stands, the
// name ends in the repository the line is from.
func TestValueEndsWhereItEnds(t *testing.T) {
	pw := testkit.Entropy(20, 1739)
	for _, tc := range []struct {
		name, text, want string
		gap              testkit.Gap
	}{
		{"a dictionary's end in Python (aider)", `    headers = {"X-API-Key": api_key}`, `    headers = {"X-API-Key": api_key}`, ""},
		{"the same with a call around it", `r = requests.get(API_URL, headers={"x-api-key": self.api_key})`, `r = requests.get(API_URL, headers={"x-api-key": self.api_key})`, ""},
		{"an escaped quote in PHP (packagist)", `            $this->usesPackagistToken ? 'the Packagist token' : 'a maintainer\'s token',`,
			`            $this->usesPackagistToken ? 'the Packagist token' : 'a maintainer\'s token',`, ""},
		{"an escaped quote in a translation (firefly-iii)", `    'profile_oauth_clients_external_auth'                 => 'Please note that if you\'re using an external authentication provider like Authelia, OAuth Clients will not work.',`,
			`    'profile_oauth_clients_external_auth'                 => '<token>',`, ""},
		{"the string around a command (etherpad-lite)", `          --health-cmd="mysqladmin ping -h 127.0.0.1 -uroot -ppassword"`, `          --health-cmd="mysqladmin ping -h 127.0.0.1 -uroot -ppassword"`, ""},
		{"the same with a password", `          --health-cmd "mysqladmin ping -h 127.0.0.1 -uroot -pPW"`, `          --health-cmd "mysqladmin ping -h 127.0.0.1 -uroot -p<password>"`, ""},
		{"a raw string in Go (gitleaks)", "\t\t`password: PW`, // Placeholder", "\t\t`password: <password>`, // Placeholder", ""},
		{"a cookie from a template (probot)", "            cookie: `probot_setup_token=${SETUP_TOKEN}`,", "            cookie: `probot_setup_token=${SETUP_TOKEN}`,", ""},
		{"a cookie from templates (outline)", "        cookie: `a=${first}; b=${encodeURIComponent(second)}; Path=/; HttpOnly; SameSite=Lax` },", "        cookie: `a=${first}; b=${encodeURIComponent(second)}; Path=/; HttpOnly; SameSite=Lax` },", ""},
		{"a header in a sentence (etherpad-lite)", "Send it as `Authorization: Bearer PW`, or not.", "Send it as `Authorization: Bearer <token>`, or not.", ""},
		{"a header in HTML (PasswordPusher)", `<pre class="p-3"><code>Authorization: Bearer PW</code></pre>`, `<pre class="p-3"><code>Authorization: Bearer <token></code></pre>`, ""},
		{"a header in a template literal", "  'X-API-Key': `PW`,", "  'X-API-Key': `<apikey>`,", ""},
		{"a password in backquotes", "Log in with password: `PW`.", "Log in with password: `<password>`.", ""},
		{"nothing in backquotes (etherpad-lite)", "- A user with password: `null` is not created.", "- A user with password: `null` is not created.", ""},
		{"the line break of a string (atuin)", `    ("+API_KEY=PW\n", "+API_KEY=****\n"),`, `    ("+API_KEY=<apikey>\n", "+API_KEY=****\n"),`, ""},
		{"a line break and more of the string (atuin)", `    "password: ****\n  host: db", "password: PW\n  host: db"`, `    "password: ****\n  host: db", "password: <password>\n  host: db"`, ""},
		{"an escaped line break", `"body": "{\"log\": \"password=PW\\n\"}"`, `"body": "{\"log\": \"password=<password>\\n\"}"`, ""},
		{"a key in brackets", "It is there (X-API-Key: PW).", "It is there (X-API-Key: <apikey>).", ""},
		{"an escaped string around a header (gitleaks)", `input: "curl -H \"X-Nomad-Token: PW\" https://x.example"`, `input: "curl -H \"X-Nomad-Token: <token>\" https://x.example"`, ""},
		{"a list in Tcl (redis)", `start_server {tags {"auth"} overrides {requirepass PW}} {`, `start_server {tags {"auth"} overrides {requirepass <password>}} {`, ""},
		{"spaces around a value in quotes", `password: "  PW "`, `password: "  <password> "`, ""},
		{"two lines in one string (n8n)", `env := "API_KEY=PW\nLOG_LEVEL=debug\n"`, `env := "API_KEY=<apikey>\nLOG_LEVEL=debug\n"`, ""},
		{"two documents in one string (sops)", `input: "secret: PW\n---\nsops: {}\n"`, `input: "secret: <apikey>\n---\nsops: {}\n"`, ""},

		// Known gaps. The value takes the next line of the string along: it is
		// not known without that line.
		{"a mask and the next line (atuin)", `r#"{"patchText":"*** Begin Patch\n+password: ****\n*** End Patch"}"#`, `r#"{"patchText":"*** Begin Patch\n+password: ****\n*** End Patch"}"#`, testkit.FalsePositive},
		// So it does in a diff, whose + is one of base64's signs.
		{"a password taken out, in a diff", "-DB_PASSWORD=PW\n+DB_PASSWORD=", "-DB_PASSWORD=<password>\n+DB_PASSWORD=", testkit.FalsePositive},
		// What is open is read in the last 4 KiB before the value.
		{"a string in a minified file", `x="` + strings.Repeat("y=1;", 2000) + `mysql -uroot -pPW"`, `x="` + strings.Repeat("y=1;", 2000) + `mysql -uroot -p<password>"`, testkit.Wrong},
		// No secret at all.
		{"a header's syntax (packagist)", "  `Authorization: Bearer username:apiToken` (takes precedence)", "  `Authorization: Bearer username:apiToken` (takes precedence)", testkit.FalsePositive},
		{"a header's placeholder (etherpad-lite)", "i.e. `Authorization: Bearer YOUR_TOKEN`.", "i.e. `Authorization: Bearer YOUR_TOKEN`.", testkit.FalsePositive},
		{"a cookie's placeholder (etherpad-lite)", "   `Set-Cookie: <prefix>token=t.<…>; HttpOnly; SameSite=Lax`,", "   `Set-Cookie: <prefix>token=t.<…>; HttpOnly; SameSite=Lax`,", testkit.FalsePositive},
		{"a cookie from a call over lines (outline)", "        Cookie: `sessions=${encodeURIComponent(", "        Cookie: `sessions=${encodeURIComponent(", testkit.FalsePositive},
		// A value that repeats its key can be a lazy password, too.
		{"an error message that repeats its key (authelia)", `"error deleting the WebAuthn credentials: credentials\n" +`, `"error deleting the WebAuthn credentials: credentials\n" +`, testkit.FalsePositive},
		{"an option after the word pass (crush)", "// shell will pass: `--ext\\-diff` reads as the denied flag", "// shell will pass: `--ext\\-diff` reads as the denied flag", testkit.FalsePositive},
		// The string ends behind the key: what follows is code.
		{"a sum of strings in Python (detect-secrets)", `        + 'Credential=' + access_key + '/' + credential_scope + ', '`, `        + 'Credential=' + access_key + '/' + credential_scope + ', '`, testkit.FalsePositive},
		{"a sum of strings in PHP (firefly-iii)", `Route::middleware(['web', null !== $guard ? 'auth:'.$guard : 'auth'])`, `Route::middleware(['web', null !== $guard ? 'auth:'.$guard : 'auth'])`, testkit.FalsePositive},
		{"a prompt in minified code (es-toolkit's yarn)", `message:n?"Token:":"Password:",required:!0,onCancel:()=>process.exit(130),stdin:s,stdout:a}]);return r.sep(),c}var x="`,
			`message:n?"Token:":"Password:",required:!0,onCancel:()=>process.exit(130),stdin:s,stdout:a}]);return r.sep(),c}var x="`, testkit.FalsePositive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, _ := redactFresh(t, Config{}, strings.ReplaceAll(tc.text, "PW", pw)+"\n", ProfileDefault)
			got := marker.Pattern.ReplaceAllString(res.Text, "<$1>")
			testkit.Check(t, tc.gap, got == tc.want+"\n", "got  %.200swant %.200s", got, tc.want)
		})
	}
}

// A value learned with a space or a sign around it is found where neither
// is, and one found with a space leaves the space.
func TestOuterSpaceIsNotTheValue(t *testing.T) {
	pw := testkit.Entropy(20, 1740)
	for _, text := range []string{`{"password": " ` + pw + ` "}`, `password: ' ` + pw + `'`, `password = "` + pw + ` "`} {
		e, _ := newEngine(t, Config{})
		if _, err := e.Redact(text, ProfileDefault, store.Origin{}); err != nil {
			t.Fatal(err)
		}
		res, err := e.Redact("note: "+pw+" is it\n", ProfileDefault, store.Origin{})
		if err != nil {
			t.Fatal(err)
		}
		if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); got != "note: <password> is it\n" {
			t.Errorf("after %s: got %s", text, got)
		}
	}
}

// The places of the known gaps above, with a secret in them: whoever closes
// one must keep these hidden.
func TestSecretWhereOnlySyntaxStood(t *testing.T) {
	pw := testkit.Entropy(20, 1744)
	for _, tc := range []struct {
		text string
		gap  testkit.Gap
	}{
		{"`Authorization: Bearer username:PW` (takes precedence)", ""},
		{"i.e. `Authorization: Bearer YOUR_PW`.", ""},
		{"`Set-Cookie: <prefix>token=t.PW; HttpOnly; SameSite=Lax`,", ""},
		{"Cookie: `sessions=PW${encodeURIComponent(", ""},
		{"// shell will pass: `PW` reads as the denied flag", ""},
		{"// shell will pass: `--PW` reads as the denied flag", ""},
		{`+ 'Credential=PW' + access_key + '/' + credential_scope + ', '`, ""},
		{`Route::middleware(['web', null !== $guard ? 'auth:PW'.$guard : 'auth'])`, ""},
		{`message:n?"Token:":"Password:PW",required:!0,stdin:s}`, ""},
		{`r#"{"patchText":"*** Begin Patch\n+password: PW\n*** End Patch"}"#`, ""},
		{`env := "API_KEY=PW\nLOG_LEVEL=debug\n"`, ""},
		{`"error deleting the WebAuthn credentials: PW\n" +`, ""},
		{`x="` + strings.Repeat("y=1;", 2000) + `mysql -uroot -pPW"`, ""},
		{"    reset_password: PW 재설정", ""},
	} {
		t.Run(tc.text[:min(len(tc.text), 60)], func(t *testing.T) {
			expectRedacted(t, tc.gap, Config{}, strings.ReplaceAll(tc.text, "PW", pw)+"\n", ProfileDefault, pw)
		})
	}
}

// A value learned with a sign behind it took that sign in other files too,
// and they no longer compiled.
func TestSignBehindTheValueIsNotLearned(t *testing.T) {
	pw := testkit.Entropy(20, 1743)
	for _, tc := range []struct{ name, from, other, want string }{
		{"a quote (etherpad-lite)", `--health-cmd="mysqladmin ping -uroot -pPW"`, `type={passwordVisible?"text":"PW"}`, `type={passwordVisible?"text":"<password>"}`},
		{"the word password (etherpad-lite)", `--health-cmd="mysqladmin ping -uroot -ppassword"`, `type={passwordVisible?"text":"password"}`, `type={passwordVisible?"text":"password"}`},
		{"a brace (graphile/starter)", `$ psql "postgres://$DATABASE_OWNER:$DATABASE_OWNER_PASSWORD@localhost:6543/$DATABASE_NAME"`,
			"`CREATE ROLE ${DATABASE_OWNER} WITH LOGIN PASSWORD '${DATABASE_OWNER_PASSWORD}' SUPERUSER;`", "`CREATE ROLE ${DATABASE_OWNER} WITH LOGIN PASSWORD '${DATABASE_OWNER_PASSWORD}' SUPERUSER;`"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newEngine(t, Config{})
			shown(t, e, strings.ReplaceAll(tc.from, "PW", pw)+"\n")
			got := marker.Pattern.ReplaceAllString(shown(t, e, strings.ReplaceAll(tc.other, "PW", pw)+"\n"), "<$1>")
			if got != tc.want+"\n" {
				t.Errorf("got  %swant %s", got, tc.want)
			}
		})
	}
}

// Whatever a value ends in, no part of a real one is left: a sign is the
// value's own unless what it closes is open in front of the value.
func TestSignsOfTheValueStayHidden(t *testing.T) {
	pw := testkit.Entropy(20, 1741)
	for _, text := range []string{
		// The sign is the password's: nothing is open in front of it.
		"password: PW`", "requirepass PW)", "requirepass PW`", `mysql -u root -pPW) db`, "sshpass -p PW] ssh host",
		"machine example.com login bob password PW)", "X-API-Key: PW)", "Authorization: Bearer PW)",
		// Brackets and quotes inside.
		"(X-API-Key: PW(x))", "(Authorization: Bearer PW[x])", "run(`mysql -pPW(x) db`)", `sh -c "mysql -pPW'x db"`,
		`password = "PW\"x"`, `password = 'PW\'x'`, `password = "x\\PW"`, `'password' => 'x\'PW',`,
		// A backslash is no escape in these: the value ends in one.
		`password: 'PW\'`, `password: 'PW\' # it's fine`,
		// A value next to a template, a literal cookie among templates.
		"cookie: `a=${first}; b=PW`", "cookie: `a=${first}; b=x${y}PW; Path=/`", "Cookie: a=PW; Path=/", "`Set-Cookie: a=PW; HttpOnly`,",
		`{"X-API-Key": PW}`, `headers={"X-API-Key": PW})`,
		// It is no name in code, though it is written like one.
		`"X-API-Key": live_LETTERSPW`, `"X-API-Key": aLETTERS.LETTERSPW`,
		// A quote in the value, with another one open in front of it.
		"don't run mysql -u root -px'PW db", "it's here: requirepass x'!PW", `sh -c "sshpass -p x\"#PW ssh host"`, "it's here: requirepass x'PW", "X-API-Key: `PW`PW`",
		// A cookie without a name, beside a template.
		"cookie: `a=${first}; PW`",
	} {
		in := strings.ReplaceAll(strings.ReplaceAll(text, "PW", pw), "LETTERS", letters(6, 1741))
		res, _ := redactFresh(t, Config{}, in+"\n", ProfileDefault)
		out := marker.Pattern.ReplaceAllString(res.Text, "<$1>")
		if _, leaked := testkit.FindLeak(res.Text, pw); leaked {
			t.Errorf("%s: got %s", text, out)
		}
		// The sign behind it goes with it, where it is the password's.
		for _, sign := range []string{"PW)", "PW`", "PW>", "PW]"} {
			if !strings.ContainsAny(text[:strings.Index(text, "PW")], "(`[<\"") && strings.Contains(text, sign) && strings.Contains(out, ">"+sign[2:]) {
				t.Errorf("%s: %q is left: %s", text, sign[2:], out)
			}
		}
	}
}

// Known gaps: secrets that no rule takes where they stand.
func TestSignsThatLeak(t *testing.T) {
	pw := testkit.Entropy(20, 1742)
	for _, text := range []string{
		// Without quotes, a bracket in or behind the value reads as code.
		"password: PW)", "password: PW>", "{password: PW(x)}", "(password=PW(x))",
		// A cookie has a name. This one is the token alone.
		"Cookie: PW",
	} {
		t.Run(text, func(t *testing.T) {
			expectRedacted(t, testkit.Leak, Config{}, strings.ReplaceAll(text, "PW", pw)+"\n", ProfileDefault, pw)
		})
	}
}

// A value known with a space in front leaves that space where it is found:
// YAML needs it behind the colon (chatwoot, whose translations were no
// longer read).
func TestKnownValueLeavesTheSpaceYAMLNeeds(t *testing.T) {
	e := knowing(t, " 비밀번호 재설정 요청", marker.Password)
	got := marker.Pattern.ReplaceAllString(shown(t, e, "  ko:\n    reset: 비밀번호 재설정 요청이 처리되었습니다.\n"), "<$1>")
	if want := "  ko:\n    reset: <password>이 처리되었습니다.\n"; got != want {
		t.Errorf("got  %swant %s", got, want)
	}
}
