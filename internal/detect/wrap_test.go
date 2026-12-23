package detect

import (
	"fmt"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// wrappedKeys are values that read as a name in code to who doesn't know that
// they stand in quotes: keys of Mapbox and Doppler, and passwords of letters
// with a dot between them or a capital in the middle.
func wrappedKeys(seed uint64) map[string]string {
	letters := func(n int, seed uint64) string { return digits(n, seed, "abcdefghijklmnopqrstuvwxyz") }
	return map[string]string{
		"random":              testkit.Entropy(24, seed),
		"Mapbox":              "sk." + "eyJ1Ijoi" + testkit.Entropy(40, seed) + "." + testkit.Entropy(22, seed+1000),
		"Doppler":             "dp." + "st." + "prd." + testkit.Entropy(43, seed),
		"letters and a dot":   "T" + letters(5, seed) + "." + letters(6, seed+1000),
		"letters, a capital":  letters(5, seed) + "K" + letters(6, seed+1000),
		"signs of code in it": "aB3$" + testkit.Entropy(4, seed) + "%" + testkit.Entropy(4, seed+1000),
	}
}

// codeQuoteRE ends in what a mark-up puts in front of code.
var codeQuoteRE = re("(?:`|<(?:code|kbd)[^<>]*>)$")

// What stands around a value is no part of it: it stays, and the value alone is
// hidden wherever else it stands. Before, a backquote was cut off and the rest
// judged as text without quotes, where a name in code is no secret; the other
// signs were taken for a part of the value, or for code.
func TestValueInsideOfAWrap(t *testing.T) {
	for _, c := range []struct{ file, text string }{
		// Markdown's quotes, a template literal, a raw string of Go.
		{"README.md", "Password: `VALUE`\n"}, {"README.md", "- password: `VALUE` (change it)\n"}, {"README.md", "Password: ``VALUE``.\n"},
		{"a.js", "const password = `VALUE`;\n"}, {"a.ts", "const c = { password: `VALUE` };\n"}, {"a.go", "password := `VALUE`\n"},
		{"a.js", "p = `Log in, password: \\`VALUE\\`.`\n"},
		// Stress, and the tags of a page.
		{"README.md", "Password: **VALUE**\n"}, {"README.md", "Password: *VALUE*, then\n"}, {"README.md", "Password: **`VALUE`**\n"}, {"README.md", "Password: ~~VALUE~~\n"},
		{"page.html", "<p>Password: <code>VALUE</code></p>\n"}, {"Login.cshtml", "    Password: <b>VALUE</b>\n"}, // dotnet-architecture/eShopOnWeb
		{"page.html", "<p>password=<b>VALUE</b></p>\n"}, {"README.md", "Password: <kbd class=\"key\">VALUE</kbd>\n"},
		{"page.html", "<p>Password: <STRONG>VALUE</STRONG></p>\n"}, {"page.html", "<li>Password: <b><code>VALUE</code></b></li>\n"},
		// The quotes of a text.
		{"README.md", "password: “VALUE”\n"}, {"README.md", "password: „VALUE“\n"}, {"README.md", "password: ‘VALUE’\n"}, {"README.md", "password: « VALUE »\n"},
		{"README.md", "password: »VALUE«\n"}, {"README.md", "password: 「VALUE」\n"},
		// Those of a string in another one.
		{"run.sh", `curl -d "{\"user\": \"x\", \"password\": \"VALUE\"}" https://example.com` + "\n"}, {"a.go", `const body = "{\"password\":\"VALUE\"}"` + "\n"},
		{"tests.yml", `        run: "sed -e 's/x/\"users\":{\"admin\":{\"password\":\"VALUE\",\"is_admin\":true}}/' a.json"` + "\n"}, // ether/etherpad-lite
		{"A.java", `String body = "{\"password\":\"VALUE\"}";` + "\n"}, {"a.py", `body = "{\"password\": \"VALUE\"}"` + "\n"}, {"a.js", `const body = '{\'password\': \'VALUE\'}'` + "\n"},
		{"run.sh", `echo "password: \"VALUE\"" >> a.yml` + "\n"}, {"run.sh", `ssh x "export DB_PASSWORD=\"VALUE\"; run"` + "\n"}, {"ci.yml", `  run: "echo password=\"VALUE\" > x"` + "\n"},
		{"run.sh", `ssh x "curl -d \"{\\\"password\\\": \\\"VALUE\\\"}\" y"` + "\n"}, {"Dockerfile", `RUN echo "password = \"VALUE\"" > /root/.x` + "\n"},
		// Those of an attribute, and of TOML and Python.
		{"page.html", "<pre>password = &quot;VALUE&quot;</pre>\n"}, {"page.html", "<div data-app=\"{&quot;password&quot;:&quot;VALUE&quot;}\">\n"},
		{"web.xml", `<add connectionString="Server=db;Password=&quot;VALUE&quot;;User=x"/>` + "\n"},
		{"a.toml", "password = \"\"\"VALUE\"\"\"\n"}, {"a.toml", "password = '''VALUE'''\n"}, {"a.py", "password = '''VALUE'''\n"}, {"README.md", "password: `\"VALUE\"`\n"},
	} {
		for kind, v := range wrappedKeys(9340) {
			text := strings.ReplaceAll(c.text, "VALUE", v)
			t.Run(c.file+"/"+c.text+"/"+kind, func(t *testing.T) {
				e, _ := newEngine(t, Config{})
				res, err := e.RedactFile(c.file, text, ProfileDefault, fromFile)
				if err != nil {
					t.Fatal(err)
				}
				before, after, _ := strings.Cut(c.text, "VALUE")
				if len(res.Findings) != 1 || res.Findings[0].Value != v ||
					!strings.HasPrefix(res.Text, before) || !strings.HasSuffix(res.Text, after) {
					t.Fatalf("%q\nbecame %q", text, res.Text)
				}
				if strings.HasPrefix(kind, "letters") && codeQuoteRE.MatchString(before) {
					return // hidden in its place only: TestBehaviorWordShownElsewhere
				}
				if !everyPath(t, e, "x = '"+v+"'") {
					t.Errorf("%q\nleaves it unknown elsewhere", text)
				}
			})
		}
	}
}

// Around a whole setting they are cut off as well. A sign of code is one there,
// and the value may go on behind the sign.
func TestSettingInsideOfAWrap(t *testing.T) {
	for _, text := range []string{
		"Use `DB_PASSWORD=VALUE` for this.\n", "Start it with `-e ADMIN_PASSWORD=VALUE`.\n", "p = `Start it with \\`-e ADMIN_PASSWORD=VALUE\\`.`\n",
		"const env = `USER=x\nDB_PASSWORD=VALUE`;\n", "var env = `DB_PASSWORD=VALUE`\n",
	} {
		for kind, v := range wrappedKeys(9341) {
			gap := testkit.Works
			if kind == "signs of code in it" {
				gap = testkit.Leak
			}
			e, _ := newEngine(t, Config{})
			res, err := e.Redact(strings.ReplaceAll(text, "VALUE", v), ProfileDefault, fromFile)
			testkit.Check(t, gap, err == nil && !strings.Contains(res.Text, v), "%s: %q %v", kind, res.Text, err)
		}
	}
}

// Of any such key, not of one in ten. (Letters alone are a password only.)
func TestKeysInBackquotes(t *testing.T) {
	shown := map[string]int{}
	for seed := range uint64(100) {
		for kind, v := range wrappedKeys(9400 + seed) {
			for _, text := range []string{"Set `API_TOKEN=%s`.\n", "API_TOKEN: `%s`\n", "DB_PASSWORD: `%s`\n", "const token = `%s`\n"} {
				e, _ := newEngine(t, Config{})
				res, err := e.Redact(fmt.Sprintf(text, v), ProfileDefault, fromFile)
				known := kind == "signs of code in it" && strings.Contains(text, "=%") || strings.HasPrefix(kind, "letters") && !strings.Contains(text, "PASSWORD")
				if err != nil || strings.Contains(res.Text, v) && !known {
					shown[kind+" in "+text]++
				}
			}
		}
	}
	for what, n := range shown {
		t.Errorf("%d of 100 shown: %s", n, what)
	}
}

// Code and sentences stand in the same signs, and stay.
func TestWrapWithoutAValue(t *testing.T) {
	expectReadable(t, []inFile{
		{"", "README.md", "password: `null`"}, {"", "README.md", "PASSWORD=`cat /run/pw`"}, {"", "README.md", "token: `getToken4817()`"},
		{"", "README.md", "password: `fetchCreds4817()`"}, {"", "README.md", "password: `env[PW_4817]`"}, {"", "README.md", "password: `<choose one>`"}, {"", "README.md", "password: **<choose one>**"},
		{testkit.FalsePositive, "README.md", "password: **must have 12 characters**"}, {"", "README.md", "password: *at least 12 characters*"}, {"", "README.md", "password: ***REMOVED***"}, {"", "README.md", "password: **"},
		{"", "page.html", "<p>password: <b>must have 12 characters</b></p>"}, {"", "page.html", "<p>password: <b>{{ user.pw4817 }}</b></p>"}, {"", "page.html", "<p>password: <b>${pw4817}</b></p>"},
		{"", "page.html", "<p>password: <b></b></p>"}, {"", "page.html", "<p>password: <code>null</code></p>"},
		// In code what stands between two strings is no value.
		{"", "a.js", `x = "password: <b>" + pw4817 + "</b>";`}, {"", "a.js", `x = "password: <b>"+pw4817+"</b>";`}, {"", "a.py", `x = "password: “" + pw4817 + "”"`}, {"", "a.py", "x = 'password: `' + pw4817 + '`'"},
		{"", "a.go", `x := "{\"password\": \"" + pw4817 + "\"}"`}, {"", "a.go", `x := "{\"password\":\""+pw4817+"\"}"`}, {"", "a.go", `x := fmt.Sprintf("{\"password\": \"%s\"}", pw4817)`},
		{"", "a.js", "const password = `${user}4817`;"}, {"", "run.sh", `curl -d "{\"password\": \"$PW4817\"}" https://example.com`}, {"", "run.sh", `curl -d "{\"password\": \"${PW4817}\"}" https://example.com`},
		{"", "run.sh", `curl -d "{\"password\": \"\"}" https://example.com/4817`},
		{"", "cloudant_test.py", `x = 'cloudant_password=\'{cl_pw4817}\''.format(cl_pw4817=pw)`},                                                // Yelp/detect-secrets
		{"", "secrets.rs", `x = "AWS_SECRET_ACCESS_KEY=\"abc4817\nexport OTHER=\"y\"\nls";`},                                                    // atuinsh/atuin
		{"", "reply.go", "timeToken = `\\b\\d{1,2}[:.]\\d{2}\\b` // HH:MM"}, {"", "crypto.go", "PEMBlockTypeRSAPrivateKey = `RSA PRIVATE KEY`"}, // go-gitea/gitea, hashicorp/terraform-provider-aws
		{"", "standalone.js", "x={password:`a hint to UIs to mask the input`,base64:`base64-encoded characters`}"}, // ether/etherpad-lite
		{"", "secret_test.go", "x := regexache.MustCompile(`secret:`+regexp.QuoteMeta(name)+`-[[:alnum:]]+`)"},     // hashicorp/terraform-provider-aws
		// A namespace of PHP ends in a backslash (illuminate/auth).
		{"", "composer.json", `{"autoload": {"psr-4": {"Illuminate\\Auth\\": "auth-backend4817/"}}}`}, {"", "a.php", `$x = ["Illuminate\\Auth\\" => "auth-backend4817/"];`},
	})
}

// Several words in the quotes of code are a passphrase, all of it; what has a
// sign of a command is one, and so is what a shell assigns.
func TestPassphraseInBackquotes(t *testing.T) {
	phrase := strings.Join([]string{"walnut", "harbor", "violet", "seven"}, " ")
	for _, text := range []string{"Password: `%s`\n", "- password: `%s` (change it)\n", "<p>Password: <code>%s</code></p>\n", "password: “%s”\n", `x = "{\"password\": \"%s\"}"` + "\n"} {
		e, _ := newEngine(t, Config{})
		res, err := e.Redact(fmt.Sprintf(text, phrase), ProfileDefault, fromFile)
		if err != nil || len(res.Findings) != 1 || res.Findings[0].Value != phrase {
			t.Errorf(text+"became %q %v", phrase, res.Text, err)
		}
	}
}

// Known gaps: what else stands around a value, or between its name and it.
func TestOtherWraps(t *testing.T) {
	expectHidden(t, []inFile{
		{testkit.Leak, "README.md", "Log in as admin (password: PW)."}, {testkit.Leak, "a.log", "Config(user=x, password=PW)"}, {testkit.Leak, "a.log", "password=[PW]"},
		{testkit.Leak, "README.md", "Set `DB_PASSWORD` to `PW`."}, {testkit.Leak, "README.md", "The password is PW."},
		{testkit.Leak, "a.log", "password: \x1b[33mPW\x1b[0m"}, {"", "a.log", "GET /?q=%7B%22password%22%3A%22PW%22%7D"},
		{testkit.Leak, "run.sh", `aws ecs run-task --overrides "{\"environment\": [{\"name\": \"DB_PASSWORD\", \"value\": \"PW\"}]}"`},
		{testkit.Leak, "a.py", "password = \"\"\"\nPW\n\"\"\""},
	}, testkit.Entropy(24, 9345))
}
