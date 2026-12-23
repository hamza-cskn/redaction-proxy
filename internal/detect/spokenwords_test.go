package detect

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// teach lets a fresh engine read text, the content of the file name, and
// returns what it shows of it, and whether it finds elsewhere in another one.
func teach(t *testing.T, name, text, elsewhere string) (shown string, known bool) {
	t.Helper()
	e, _ := newEngine(t, Config{})
	res, err := e.RedactFile(name, text, ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	return res.Text, everyPath(t, e, elsewhere)
}

// Words that a key's name takes for a secret are hidden where they stand and
// known nowhere else, when the place says that they are text. In the first
// projection already a value learned late acts everywhere, so what one line
// teaches is replaced in every file that has the word. The lines are the
// projects', and elsewhere is what broke.
func TestTextUnderAKeyTeachesNothing(t *testing.T) {
	for _, c := range []struct{ name, file, text, elsewhere string }{
		// What the word password is in the languages of a page, and the
		// sentences around it (monicahq/monica, authelia/authelia).
		{"French", "lang/fr_FR/validation.php", "<?php\n\nreturn [\n    'current_password' => 'mot de passe actuel',\n];\n", "supprimer votre mot de passe actuel"},
		{"Vietnamese", "lang/vi_VN/validation.php", "<?php\n\nreturn [\n    'password' => 'mật khẩu',\n];\n", "Nhập mật khẩu của bạn"},
		{"Hindi, with vowel signs", "lang/hi_IN.json", `{"Password": "पासवर्ड"}`, "अपना पासवर्ड बदलें"},
		{"Thai", "lang/th_TH.json", `{"Password": "รหัสผ่าน"}`, "เปลี่ยนรหัสผ่านของคุณ"},
		{"Afrikaans", "locales/af-ZA/portal.json", `{"New password": "Nuwe wagwoord"}`, "Voer jou Nuwe wagwoord in"},
		{"a question", "locales/af-ZA/portal.json", `{"Reset password": "Reset wagwoord?"}`, "Reset wagwoord?"},
		{"a sentence with an apostrophe", "locales/af-ZA/portal.json", `{"Wrong password": "Daar was 'n probleem met die herinstelling van die wagwoord"}`, "Daar was 'n probleem met die taal"},
		{"a piece of a sentence", "lang/pl_PL.json", `{"Forgot your password?": "Hasło możesz zmienić w ustawieniach swojego konta"}`, "Zmień to w ustawieniach swojego konta"},
		{"a sentence with a slot", "src/i18n/de.json", `{"Choose a password": "Das Passwort braucht mindestens {{min}} Zeichen"}`, "Der Name braucht mindestens {{min}} Zeichen"},
		{"a sentence with a number", "src/i18n/de.json", `{"Choose a password": "Das Passwort braucht mindestens 8 Zeichen"}`, "Der Name braucht mindestens 8 Zeichen"},
		{"four plain words", "config/locales/en.yml", "en:\n  reset_password: \"write down four plain words\"\n", "Then write down four plain words here"},
		{"in TypeScript", "src/i18n/locales/nl.ts", "export default {\n  newPassword: 'Nieuw wachtwoord',\n};\n", "Kies een Nieuw wachtwoord"},
		{"a word with a hyphen", "lang/pt_PT.json", `{"Password": "Palavra-passe"}`, "A sua Palavra-passe"},
		{"a key in Hungarian", "lang/hu_HU.json", `{"API key": "API-kulcs"}`, "Hozzon létre egy API-kulcsot"},
		{"a key in Chinese", "lang/zh_CN.json", `{"API key": "API 密钥"}`, "创建 API 密钥"},
		{"a key in Bengali", "lang/bn_BD.json", `{"API key": "API কী"}`, "নতুন API কী তৈরি করুন"},
		{"a key in Dutch", "client/src/locales/nl/translation.json", `{"com_ui_api_key": "API-sleutel"}`, "Maak een API-sleutel"},
		{"a token in Welsh", "locales/cy.json", `{"Revoked token": "Diddymwyd y Tocyn yn llwyddiannus"}`, "yn llwyddiannus: Diddymwyd y Tocyn"},
		// The sentence goes on behind a colon (pypi/warehouse, monicahq/monica).
		{"Czech, in a sentence", "warehouse/locale/cs/LC_MESSAGES/messages.po", `msgstr "Expirovaný token: požádejte o novou adresu pro reset hesla"` + "\n", "požádejte o novou pozvánku"},
		{"a hyphen in a sentence", "docs/portal/tl_PH/your-account-and-security/3-sign-in-with-a-link.md", "Mag-sign in nang walang password: ini-email sa iyo ang link.\n", "ang ini-email sa iyo"},
		// The key is in the language of the text (danny-avila/LibreChat, monicahq/monica).
		{"a sentence in Dutch", "client/src/locales/nl/translation.json", `{"com_ui_keys": "Behandel ze als een wachtwoord: iedereen die er een heeft"}`, "iedereen kan het lezen"},
		{"a sentence in Danish", "docs/portal/da_DK/10-your-account-and-security/3-sign-in-with-a-link.md", "Log ind uden adgangskode: Monica sender dig et link\n", "Monica er et program"},
		{"a sentence in Turkish", "config/locales/tr.yml", "tr:\n  yardim: \"Şifreniz: harflerden ve rakamlardan oluşur\"\n", "harflerden bir kelime"},
		// An example's password before a host that can't be (redact-proxy's tests).
		{"a word before no host", "url_test.go", "var dsn = \"postgres://alice:first@one.example/app\"\n", "the first of them"},
		{"the same before a port", "url.test.ts", "const url = 'https://app:port@db.invalid:5432/app';\n", "port: 8080"},
		// The address of a template: host is no host's name.
		{"a word before the host's place", "url_test.go", "var urls = []string{\"http://alice:port@host/path\", \"-\"}\n", "fs.Func(\"port\", \"a port\")"},
		{"one in capitals", "README.md", "DATABASE_URL=mysql://USER:SECRETS@HOST:PORT/NAME\n", "SECRETS"},
	} {
		shown, known := teach(t, c.file, c.text, c.elsewhere)
		if known {
			t.Errorf("%s: %q makes known what stands in %q", c.name, c.text, c.elsewhere)
		}
		// Hidden in place all the same: it could be a password.
		if shown == c.text {
			t.Errorf("%s: %q is shown", c.name, c.text)
		}
	}
}

// review is a table of verdicts, each with its reason (monicahq/monica's
// specs/119-api-page-end/plan.md). VALUE starts one.
const review = "| Rule | Verdict |\n|---|---|\n" +
	"| II. Simplicity | Pass: one component, three methods on an existing view model |\n" +
	"| III. Tested before merged | Pass: view model unit tests, one controller render test |\n" +
	"| XI. Short record | Pass: VALUE omitted, the plan carries it |\n"

// In a table of verdicts the word behind Pass: starts a sentence. One that was
// taken for a password renamed 109 files of monicahq/monica, each called
// data-model.md, and replaced it in 754 lines.
func TestVerdictTeachesNothing(t *testing.T) {
	short := strings.Join(strings.Split(review, "\n")[3:], "\n") // two of them
	table := strings.ReplaceAll(review, "VALUE", "data-model")
	for _, c := range []struct {
		text, value, elsewhere string
		known                  bool
	}{
		{review, "data-model", "See data-model.md.", false},
		{review, "contracts/api.md", "- [the API](contracts/api.md)", false},
		// By itself, or beside one other, it may be a note of a password.
		{short, "data-model", "See data-model.md.", true},
		{"The staging box, user: deploy, pass: VALUE and then the menu.\n", "source-" + "owner", "x = 'source-" + "owner'", true},
		{strings.ReplaceAll(review, "Pass:", "Password:"), "source-" + "owner", "x = 'source-" + "owner'", true},
		{strings.ReplaceAll(review, "VALUE omitted, the plan carries it", "VALUE"), "source-" + "owner", "x = 'source-" + "owner'", true},
		// The table says nothing about a line below it, nor about a cell far away.
		{table + "\nDB_PASS: VALUE is what the box asks for\n", "source-" + "owner", "x = 'source-" + "owner'", true},
		{table + "\npass: VALUE is what the box asks for\n", "source-" + "owner", "x = 'source-" + "owner'", true},
		{table + "\nUser: deploy, pass: VALUE is what the box asks for\n", "source-" + "owner", "x = 'source-" + "owner'", true},
		{table + strings.Repeat("The plan in more words.\n", 100) + "\n| Box | Pass: VALUE is what it asks for |\n", "source-" + "owner", "x = 'source-" + "owner'", true},
		// What goes on with a name is no sentence.
		{"| Pass: Winter Palace |\n| Pass: Summer House |\n| Pass: VALUE is what it asks for |\n", "source-" + "owner", "x = 'source-" + "owner'", true},
		{review, "source-" + "owner7", "x = 'source-" + "owner7'", true},
		{review, testkit.Entropy(9, 9403), "x = '" + testkit.Entropy(9, 9403) + "'", true},
		{review, testkit.Entropy(20, 9402), "x = '" + testkit.Entropy(20, 9402) + "'", true},
	} {
		text := strings.ReplaceAll(c.text, "VALUE", c.value)
		shown, known := teach(t, "specs/119-api-page-end/plan.md", text, c.elsewhere)
		if known != c.known {
			t.Errorf("%q: %s known: %v", text, c.value, known)
		}
		testkit.AssertNoLeak(t, shown, text, c.value) // hidden in place all the same
	}
}

// What stands around a word or a number is looked at close by: a file of nothing
// but such lines takes time in proportion to its size. One of 234 KB had taken
// 155 seconds.
func TestPlaceIsFoundInTime(t *testing.T) {
	const filler = "a line of a text without anything in it\n"
	for name, c := range map[string]struct{ before, line string }{
		"a sentence behind a password": {"", "db_pass: controllers are nice\n"},
		"verdicts below a long text":   {filler, "| Pass: controllers are nice |\n"},
		"two verdicts, then a text":    {"", "| Pass: controllers are nice |\n| Pass: controllers are nice |\n" + strings.Repeat(filler, 250)},
		"headings of four numbers":     {"", "## 1.2.3.4\n"},
	} {
		by := testkit.Growth(64<<10, testkit.MostGrowth, func(size int) func() {
			text := strings.Repeat(c.line, size/len(c.line)+1)
			if c.before != "" {
				text = strings.Repeat(c.before, size/len(c.before)) + text
			}
			e, _ := newEngine(t, Config{})
			return func() { e.Scan(text, ProfileDefault) }
		})
		if by >= testkit.MostGrowth {
			t.Errorf("%s: four times as much takes %.0f times as long", name, by)
		}
	}
}

// The counter-test: anywhere else what reads as text is a secret, and known
// everywhere (D-79). People choose such passwords, and an app's password is 16
// letters, some of which can be said.
func TestSecretWhereTextStands(t *testing.T) {
	r := rand.New(rand.NewSource(9401))
	lower := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('a' + r.Intn(26))
		}
		return string(b)
	}
	groups := func(n int) string {
		s := make([]string, n)
		for i := range s {
			s[i] = lower(4)
		}
		return strings.Join(s, " ")
	}
	random, strong := testkit.Entropy(20, 9402), testkit.Entropy(9, 9403)
	for _, c := range []struct{ file, text, secret string }{
		// In a language file, what is no word, or has one that is none.
		{"lang/af_ZA.json", `{"New password": "VALUE"}`, random},
		{"lang/af_ZA.json", `{"New password": "VALUE"}`, "hunter2" + "xyz"},
		{"lang/af_ZA.json", `{"New password": "Nuwe wagwoord VALUE"}`, random},
		{"lang/af_ZA.json", `{"New password": "VALUE"}`, "Nuwe wagwoord: " + strong},
		{"lang/vi_VN/validation.php", "<?php\n\nreturn [\n    'password' => 'mật khẩu VALUE',\n];\n", random},
		{"lang/hu_HU.json", `{"API key": "API-VALUE"}`, random},
		{"locale/cs/LC_MESSAGES/messages.po", `msgstr "Expirovaný token: VALUE o novou adresu"` + "\n", random},
		{"config/locales/en.yml", "en:\n  demo_password: VALUE\n", "a1b2c3" + "d4e5f6"},
		// A phrase, in a configuration, in code and in a document.
		{"config/app.yml", "smtp:\n  user: mailer\n  password: \"VALUE\"\n", "nova " + "lozinka"},
		{"config/app.json", `{"smtp": {"user": "mailer", "password": "VALUE"}}`, "nova " + "lozinka"},
		{"config/app.json", `{"password": "VALUE"}`, "मेरा " + "पासवर्ड"},
		{"config/database.php", "<?php\n\nreturn ['password' => 'VALUE'];\n", "bears beets " + "battlestar"},
		{"src/client.ts", "const login = { user: 'ada', password: 'VALUE' };\n", "something " + "else"},
		{"README.md", "Password: \"VALUE\"\n", "something " + "else"},
		{"config/app.json", `{"passphrase": "VALUE"}`, "correct horse battery " + "staple"},
		{"config/app.json", `{"password": "VALUE"}`, "window candle 42 river " + "monkey"},
		{"config/app.json", `{"password": "VALUE"}`, groups(4)}, // an app's password as Google shows it
		{"config/app.json", `{"secret": "VALUE"}`, groups(8)},
		{"config/app.yml", "password: 'VALUE'\n", "correct-horse-battery-" + "staple"},
		{"config/app.yml", "    password: 'VALUE',\n", "source-" + "owner"},
		// Words for a secret, joined, and values that count.
		{"config/app.yml", "db:\n  password: VALUE\n", "test-" + "key"},
		{"src/client.ts", "const url = 'https://user:VALUE@github.com/org/repo.git';\n", "test-" + "pw"},
		{"config/app.yml", "db:\n  password: VALUE\n", "abcd" + "1234"},
		{"src/client.ts", "const login = { user: 'ada', password: 'VALUE' };\n", "abcd" + "1234"},
		{"src/client.ts", "const login = { user: 'ada', token: 'VALUE' };\n", "a1b2c3" + "d4e5f6"},
		{"config/app.json", `{"apiKey": "VALUE"}`, "a1b2c3d4-e5f6-7890-" + "abcd-ef1234567890"},
		// Letters only: words as a token (monicahq/monica), an app's password.
		{"tests/SessionTest.php", "<?php\n\n$user = User::factory()->create(['account_id' => $account->id, 'remember_token' => 'VALUE']);\n", "dunder" + "mifflin"},
		{"tests/OAuthTest.php", "<?php\n\nnew RenewConnection(\n    refreshToken: 'VALUE',\n);\n", "dundie-" + "award"},
		{"config/mail.yml", "smtp:\n  app_password: VALUE\n", "wabudofi" + "jozekumy"},
		{"src/client.ts", "const mail = { token: 'VALUE' };\n", "wabudofi" + "jozekumy"},
		{"src/client.ts", "const mail = { token: 'VALUE' };\n", "qkzjvhrmxwptbcdf"},
		{"config/app.yml", "db:\n  password: VALUE\n", "kodyloves" + "you"},       // epicweb-dev/epic-stack
		{"config/app.yml", "db:\n  password: VALUE\n", "Zaphod" + "BeeblebroxPW"}, // hashicorp/terraform-provider-aws
		// One of two outcomes, and what stands in a sentence.
		{"src/client.ts", "const pw = prod ? 'prod-pass' : 'VALUE';\n", strong},
		{"src/client.ts", "const pw = prod ? 'prod-pass' : 'VALUE';\n", "kedi" + "12xyz"},
		{"src/client.ts", "const auth = { user: 'mail@corp-tools.io', pass: 'VALUE' };\n", "correct-" + "horse"},
		{"README.md", "Log in with the password: VALUE and wait.\n", "hunter2" + "xyz"},
		{"README.md", "Log in with the password: VALUE and wait.\n", "source-" + "owner"},
		// In a URL.
		{"clone.ts", "const url = 'https://user:VALUE@github.com/org/repo.git';\n", "secret-" + "owl"},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@one.example/app\"\n", random},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@host:5432/app\"\n", random},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@host/app\"\n", "hunter2" + "xyz"},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@host1:5432/app\"\n", "sunshine"},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@host.corp-tools.io/app\"\n", "sunshine"},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@one.example/app\"\n", "hunter2" + "xyz"},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@one.example.com/app\"\n", "sunshine"},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@db.test/app\"\n", "sunshine"},
		{"url_test.go", "var dsn = \"postgres://alice:VALUE@one.example.corp-tools.io/app\"\n", "sunshine"},
	} {
		text := strings.ReplaceAll(c.text, "VALUE", c.secret)
		shown, known := teach(t, c.file, text, "x = '"+c.secret+"'")
		testkit.AssertNoLeak(t, shown, text, c.secret)
		if !known {
			t.Errorf("%s, %q: %s is no known value", c.file, text, c.secret)
		}
	}
}

// The price of it, left open on purpose: outside a table of verdicts or a
// language file nothing tells these words from a password, so each is replaced
// in the files that merely have it as well. A rule that knew them by their form
// would open the passwords above.
func TestWordsThatStayKnown(t *testing.T) {
	for _, c := range []struct{ name, file, text, elsewhere string }{
		{"one of two outcomes (n8n)", "report.ts", "const cls = j.score === 1 ? 'judge-pass' : 'judge-fail';\n", ".judge-fail { color: red; }"},
		{"an outcome's icon (Stirling-PDF)", "Panel.tsx", "const ICON = {\n  pass: \"circle-check\",\n  fail: \"circle-x\",\n};\n", "<Icon name=\"circle-check\" />"},
		{"an icon that is a file's name (n8n)", "Avatar.vue", "const icons = {\n\tpass: 'bot-pass',\n\tfail: 'bot-fail',\n};\n", "import BotPass from './custom/bot-pass.svg';"},
		{"a remark (Stirling-PDF)", "ResetPasswordModal.tsx", "/** Admin reset of a member's password: auto-generate (with copy) or set manually. */\n", "auto-generate (recommended)"},
		{"a verdict of its own (LibreChat)", "render_test.sh", "console.log('PASS: librechat-rag-api serviceAccount renders standalone');\n", "helm/librechat-rag-api/values.yaml"},
		// In place only they left one side of a comparison in clear in 16 test files.
		{"words for a test's key (n8n)", "Shop.node.test.ts", "const data = { fields: { shopSubdomain: 'test-shop', password: 'test-key' } };\n", "fixture('loopback-test-key.pem')"},
		{"words for a token (n8n)", "clone.test.ts", "const url = 'https://user:secret-token@github.com/org/repo.git';\n", "headers['x-telegram-bot-api-secret-token']"},
		{"a token that counts (n8n)", "FileMaker.node.test.ts", "const r = { response: { token: 'a1b2c3" + "d4e5f6' } };\n", "id: 'a1b2c3" + "d4e5f6-1'"},
		{"a name in one word as a token (monica)", "SessionTest.php", "<?php\n\n$user = create(['remember_token' => 'dunder" + "mifflin']);\n", "'company' => 'dunder" + "mifflin'"},
	} {
		shown, known := teach(t, c.file, c.text, c.elsewhere)
		testkit.Check(t, testkit.FalsePositive, !known, "%s: %q is replaced in %q", c.name, c.text, c.elsewhere)
		if shown == c.text {
			t.Errorf("%s: %q is shown", c.name, c.text)
		}
	}
	// And one the other way: a configuration that is called after a stage and a
	// country reads as a language's. None of 279,184 files in 226 projects is.
	const phrase = "nova " + "lozinka"
	text := "smtp:\n  user: mailer\n  password: \"" + phrase + "\"\n"
	shown, known := teach(t, "deploy/qa_US.yml", text, "x = '"+phrase+"'")
	testkit.AssertNoLeak(t, shown, text, phrase)
	testkit.Check(t, testkit.Leak, known, "%s is known nowhere else", phrase)
}

// A password of letters only is a word when it reads as one, not when it can
// merely be said: an app's password is 16 random letters, and more than a third
// of those have no six consonants in a row.
func TestRandomLettersAreNoWord(t *testing.T) {
	e, _ := newEngine(t, Config{})
	r := rand.New(rand.NewSource(9407))
	for _, c := range []struct {
		key           string
		letters, most int // of 1000
	}{
		{"app_password", 16, 10}, {"app_password", 12, 10}, {"app_password", 8, 60}, {"api_token", 16, 10},
	} {
		words := 0
		for range 1000 {
			b := make([]byte, c.letters)
			for i := range b {
				b[i] = byte('a' + r.Intn(26))
			}
			for _, f := range e.Scan(c.key+": "+string(b)+"\n", ProfileDefault) {
				if f.plain {
					words++
				}
			}
		}
		if words > c.most {
			t.Errorf("%s: %d of 1000 random strings of %d letters are words", c.key, words, c.letters)
		}
	}
	// Words of eight letters or more stay words, in whatever language.
	for _, v := range strings.Fields("sunshine TestScalar controllers constrained Registration petclinic пароль Authentifizierung") {
		for _, f := range e.Scan("password: "+v+"\n", ProfileDefault) {
			if !f.plain {
				t.Errorf("%s is no word", v)
			}
		}
	}
}

// Git shows a line without its file. What a language file has as text is text in
// the output too, else a look at a change of it would make every file with the
// words change. A setting with the same words makes a secret of them, before the
// language file is read or after it.
func TestTextInOutputStaysText(t *testing.T) {
	const words = "nova " + "lozinka"
	texts := []string{"lang/sr_RS.json", `{"New password": "` + words + `"}`}
	setting := []string{"config/app.yml", "smtp:\n  user: mailer\n  password: \"" + words + "\"\n"}
	diff := []string{"", "diff --git a/lang/sr_RS.json b/lang/sr_RS.json\n--- a/lang/sr_RS.json\n+++ b/lang/sr_RS.json\n@@ -1 +1 @@\n+  \"New password\": \"" + words + "\",\n"}
	for _, c := range []struct {
		name  string
		seen  [][]string
		known bool
	}{
		{"the output", [][]string{texts, diff}, false},
		{"the output twice", [][]string{texts, diff, diff}, false},
		{"a setting too", [][]string{texts, setting}, true},
		{"a setting first", [][]string{setting, texts, diff}, true},
		{"a setting after the output", [][]string{texts, diff, setting}, true},
		{"nothing but an output", [][]string{diff}, true},
	} {
		e, _ := newEngine(t, Config{})
		for _, f := range c.seen {
			res, err := Result{}, error(nil)
			if f[0] == "" {
				res, err = e.Redact(f[1], ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "git diff"})
			} else {
				res, err = e.RedactFile(f[0], f[1], ProfileDefault, fromFile)
			}
			if err != nil {
				t.Fatal(err)
			}
			testkit.AssertNoLeak(t, res.Text, f[1], words) // hidden in place all the same
		}
		if known := everyPath(t, e, "x = '"+words+"'"); known != c.known {
			t.Errorf("%s: known: %v", c.name, known)
		}
	}
}

// What a file is called says whether it holds what a program says in a
// language. A language alone does not: ca.json may be an authority's.
func TestLanguageFile(t *testing.T) {
	for name, want := range map[string]bool{
		// monicahq/monica, danny-avila/LibreChat, n8n-io/n8n, mastodon/mastodon,
		// Stirling-Tools/Stirling-PDF, gotson/komga, pypi/warehouse,
		// neozhu/CleanArchitectureWithBlazorServer, starship/starship.
		"lang/de_DE/validation.php": true, "lang/de_DE.json": true, "client/src/locales/de/translation.json": true,
		"packages/frontend/@n8n/i18n/src/locales/en.json": true, "config/locales/simple_form.de.yml": true,
		"frontend/public/locales/de-DE/translation.toml": true, "src/main/resources/messages_pt_BR.properties": true,
		"warehouse/locale/cs/LC_MESSAGES/messages.po": true, "src/Resources/Login.de-DE.resx": true, "docs/zh-Hans/README.md": true,
		"app/src/main/res/values-de/strings.xml": true, "App/de.lproj/Localizable.strings": true, "Core/Localization/de.json": true,

		"ca.json": false, "config/ca.yml": false, "ci.yml": false, "src/language/server.ts": false, "messages/send.ts": false,
		"config/app.yml": false, "docker-compose.yml": false, "src/slang/config.json": false, "locale.yml": false, "README.md": false,
		"docs/to-do/plan.md": false, "config/app-EU.yml": false, "deploy/prod_US.env.yml": false, "my-db/config.yml": false, "AB_CD.json": false, "lib/id_RSA.txt": false, "values/config.yaml": false,
	} {
		if got := languageFile(name); got != want {
			t.Errorf("languageFile(%s) = %v", name, got)
		}
	}
}

// A test compares what it wrote in one place with what it wrote in another. Both
// are hidden or none is, else the comparison fails in the sandbox and holds
// outside of it.
func TestComparedPasswordIsHiddenOnBothSides(t *testing.T) {
	for _, c := range []struct {
		value string
		gap   testkit.Gap
	}{
		{value: "abcd" + "1234"},
		{value: "a1b2c3" + "d4e5f6"},
		{value: "something " + "else"},
		{value: "source-" + "owner"},
		{value: testkit.Entropy(20, 9402)},
		{value: "test-key"},
		// One word: everywhere it would be replaced in the code too, so what it is
		// compared with stays in clear.
		{value: "sunshine", gap: testkit.Wrong},
	} {
		e, _ := newEngine(t, Config{})
		const mark = "§"
		given, err := e.RedactFile("user.ts", "export const user = { name: 'ada', password: \""+c.value+"\" };\n", ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		_, hidden, _ := strings.Cut(given.Text, "password: \"")
		hidden, _, _ = strings.Cut(hidden, "\"")
		used := "await login(\"" + mark + "\");\nexpect(form.typed).toBe(\"" + mark + "\");\n"
		got, err := e.RedactFile("login.test.ts", strings.ReplaceAll(used, mark, c.value), ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		if hidden == c.value {
			t.Errorf("%s is shown: %s", c.value, given.Text)
		}
		want := strings.ReplaceAll(used, mark, hidden)
		testkit.Check(t, c.gap, got.Text == want, "%s: compared with %q, want %q", c.value, got.Text, want)
	}
}

// In a secret file, and in paranoid mode, the words are known values as
// before: a passphrase stands there more likely than a sentence.
func TestSecretFileTeachesWords(t *testing.T) {
	for _, c := range []struct{ text, value string }{
		{"DB_PASSWORD=\"nova lozinka\"\n", "nova lozinka"},
		{"DB_PASSWORD=test-key\n", "test-key"},
		{"API_KEY=a1b2c3d4e5f6a7b8\n", "a1b2c3d4e5f6a7b8"},
	} {
		e, _ := newEngine(t, Config{})
		if _, err := e.Redact(c.text, ProfileSecretHeavy, fromFile); err != nil {
			t.Fatal(err)
		}
		if !everyPath(t, e, "x = '"+c.value+"'") {
			t.Errorf("%q: %s is no known value", c.text, c.value)
		}
		e, _ = newEngine(t, Config{Paranoid: true})
		if _, err := e.Redact(c.text, ProfileDefault, fromFile); err != nil {
			t.Fatal(err)
		}
		if !everyPath(t, e, "x = '"+c.value+"'") {
			t.Errorf("paranoid, %q: %s is no known value", c.text, c.value)
		}
	}
}

// What is no value at all stays as it stands: a word for "removed" where a
// secret was, an outcome, an attribute behind one that names a field, an
// expression, a file's name, and what stands on the next line of a list.
func TestNoValueUnderAKey(t *testing.T) {
	for _, text := range []string{
		// valkey-io/valkey, n8n-io/n8n, monicahq/monica, redact-proxy's own tests.
		"        assert_equal {config set requirepass (redacted)} [lindex $resp 6]\n",
		"			password: '[REDACTED]',\n",
		"			password: '[REDACTED:secret]',\n",
		`{"api_key": "[REDACTED:email]"}`,
		"            '{\"password\":\"[masked]\"}',\n",
		"password: [FILTERED]\n",
		"PASSWORD=REDACTED_PASSWORD\n",
		"password: '***REMOVED***'\n",
		// n8n-io/n8n.
		"// so the eval scorer receives toolCalls=[] and pass=false.\n",
		"Return a JSON object: {\"pass\": true/false, \"reason\": \"...\"}\n",
		"pass: true|false\n",
		"				'x-api-key': '={{$credentials.apiKey}}',\n",
		"				data: { apiKey: '={{ $env.LOCAL }}' },\n", // a variable's field, no machine
		"				pass: \"={{ $responseItem.name.includes('embedding') }}\",\n",
		// Stirling-Tools/Stirling-PDF.
		"const RESULT_COLOR = {\n  pass: \"var(--c-success)\",\n  fail: \"var(--c-danger)\",\n};\n",
		// monicahq/monica.
		"        <x-label for=\"password\" :value=\"__('Password')\" optional />\n",
		"        <x-checkbox id=\"removes_password\" :checked=\"old('removes_password') === 'yes'\" />\n",
		"        <input name=\"token\" :class='{ wide: open }'>\n",
		// authelia/authelia, bchavez/Bogus, valkey-io/valkey.
		"go run ./cmd/authelia crypto certificate rsa generate --file.ca-private-key='ca.rsa.1024.pem'\n",
		"PRIVATE_KEY=server.key\n",
		"        \"mime\": \"application/vnd.dtg.local\",\n",
		"\"Language-Team: LANGUAGE <LL@li.org>\\n\"\n", // netbox-community/netbox, searxng/searxng
		"<input type=\"password\" placeholder=\"••••••••\">\nPassword: ••••••••\n",
		"repl\nrequirepass\nrescan\nresync\n",
		// In a URL (composer/packagist, atuinsh/atuin, amacneil/dbmate, redact-proxy).
		"  \"Failed to clone https://alice:***@github.com/acme/app.git\"\n",
		"mysql://root:********@127.0.0.1:3306/app\n",
		"in a URL (`postgres://app:…@db.dev.example.com/app`, `redis://:...@cache`)\n",
		"http://alice:REDACTED_PASSWORD@example.com/path http://alice:[REDACTED]@example.com/path\n",
	} {
		if shown, _ := teach(t, "notes.txt", text, "nothing"); shown != text {
			t.Errorf("%q\nbecame %q", text, shown)
		}
	}
	random, strong := testkit.Entropy(20, 9411), testkit.Entropy(9, 9412)
	for _, c := range []struct{ text, secret string }{
		{"password: '[VALUE]'\n", random},
		// By itself hidden is a word like others in a URL, and somebody's password.
		{"postgres://app:hidden@db.corp-tools.io/app\n", "hidden"},
		{"http://alice:redacted-VALUE@db.corp-tools.io/path\n", random},
		{"http://alice:***VALUE@db.corp-tools.io/path\n", random},
		{"http://alice:VALUE@db.corp-tools.io/path\n", "****" + "1"},
		{"password: '(sunshine)'\n", "sunshine"},
		{"password: 'hidden-valley'\n", "hidden-valley"},
		{"password: 'redacted-VALUE'\n", random},
		{"password: '[REDACTED] VALUE'\n", random},
		{"password: 'true/VALUE'\n", random},
		{"pass=VALUE.\n", strong},
		{"pass: sunshine|false\n", "sunshine"},
		{"password: string|null\n", "string|null"}, // TestCodeStaysCode of fsproj
		{"  requirepass (sunshine)\n", "sunshine"},
		{"requirepass \"VALUE\"\n", random},
		{"<x-label password=\"VALUE\" :value=\"1\" />\n", random},
		{"{'password' :value=VALUE}\n", random},
		{"{\"password\":VALUE==}\n", random},
		{"'token': VALUE='\n", random},
		{"PRIVATE_KEY=VALUE\n", random},
		{"API_KEY='VALUE.key'\n", random},
		{"password: 'sunshine.pem'\n", "sunshine.pem"},
		{"  url: '={{ \"http://env.LOCAL/\" }}'\n", "env.LOCAL"},
		{"  host: env.LOCAL\n", "env.LOCAL"},
		{"  mime: application/pdf\n  host: vnd.dtg.local\n", "vnd.dtg.local"},
		{"  url: http://build.dtg.local/vnd\n", "build.dtg.local"},
		{"  url: http://vnd.dtg.local/build\n", "vnd.dtg.local"},
		{"\"Last-Translator: Ada <ada@li.org>\\n\"\n", "ada@li.org"},
		{"Password: ••••VALUE\n", random},
	} {
		text := strings.ReplaceAll(c.text, "VALUE", c.secret)
		shown, _ := teach(t, "notes.txt", text, "nothing")
		testkit.AssertNoLeak(t, shown, text, c.secret)
	}
}

// A credential's type is a name in the code, and in the file of the
// credentials too: 25 of them, each with capitals and a digit, were taken
// for base64 data, and 795 lines of n8n-io/n8n lost them.
func TestTypeNamesInASecretFile(t *testing.T) {
	const names = "microsoftTeamsOAuth2Api salesforceOAuth2Api microsoftExcelOAuth2Api googleDriveOAuth2Api quickBooksOAuth2Api " +
		"googleCalendarOAuth2Api stravaOAuth2Api googleSheetsTriggerOAuth2Api microsoftOutlookOAuth2Api"
	for _, name := range strings.Fields(names) {
		text := `[{"id": "1", "name": "Account", "type": "` + name + `"}]`
		e, _ := newEngine(t, Config{})
		if got := shownAs(t, e, text, ProfileSecretHeavy); got != text {
			t.Errorf("%s is hidden: %s", name, got)
		}
	}
	// What reads as words only when it is decoded, and a random one.
	var values []string
	for _, text := range []string{"admin of the shop", "shop:" + testkit.Entropy(12, 9430), "the key of the old shop"} {
		values = append(values, base64.StdEncoding.EncodeToString([]byte(text)))
	}
	for i, n := range []int{12, 18, 24, 48} {
		values = append(values, testkit.Entropy(n+4, uint64(9420+i)))
	}
	for _, v := range values {
		text := `[{"id": "1", "name": "Account", "data": "` + v + `"}]`
		e, _ := newEngine(t, Config{})
		testkit.AssertNoLeak(t, shownAs(t, e, text, ProfileSecretHeavy), text, v)
	}
}

// A machine's name is no secret made of words, whatever it is called: the
// words for a test and for "here" are what most of them have.
func TestMachineOfWordsStaysKnown(t *testing.T) {
	for _, host := range []string{"test.local", "app.local", "server.internal", "my-app.local", "demo-server.corp"} {
		shown, known := teach(t, "notes.txt", "Open http://"+host+":8080/ then.\n", "x = '"+host+"'")
		if strings.Contains(shown, host) || !known {
			t.Errorf("%s: shown as %q, a known value: %v", host, shown, known)
		}
	}
	mail := "test.user" + "@" + "corp-tools.io"
	if shown, known := teach(t, "notes.txt", "Write to "+mail+".\n", "x = '"+mail+"'"); strings.Contains(shown, mail) || !known {
		t.Errorf("shown as %q, a known value: %v", shown, known)
	}
}

func shownAs(t *testing.T, e *Engine, text string, p Profile) string {
	t.Helper()
	res, err := e.Redact(text, p, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}
