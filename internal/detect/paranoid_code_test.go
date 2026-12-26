package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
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
		{".env", "TZ=Europe/Amsterdam\nDATABASE_URL=\"file:./data.db?connection_limit=1\"\nDB_DATA_PATH=\"migrations/data.py\"\nRESET_PASSWORD_WITHIN=6.hours\nNEXTAUTH_URL=http://localhost:3000\nAUTH_COOKIE_SAMESITE=\"Strict\"\nSESSION_SAME_SITE=lax\n" +
			"GITHUB_CLIENT_ID=MOCK_GITHUB_CLIENT_ID\nORIGINS=[\"http://localhost:3006\",\"http://localhost:8000\"]\nDB_PASSWORD=%s\nAUTH_X=%s\nSIGNING=%s\nCOOKIE_SAMESITE=%s\nCOOKIE_PASSWORD=%s\n",
			[]string{"6.hours.or.less", "http://sommer9", "file:./" + "xk7Qz9vBn2LmRt4W", "sommerzeit", "strict"}},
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

// What a name is called with is no value of it, and the function's name is none.
func TestParanoidLeavesCalls(t *testing.T) {
	checkBesides(t, []besides{
		{"Users.sq", "UPDATE users SET\n    email = COALESCE(:email, email),\n    hashed_password = COALESCE(:hashed_password, hashed_password),\n    password = %s(1),\n    old_password = %s (old_password)\n", []string{"Sommer", "Tiger"}},
	})
}

// An address in a program's routes that ends in a secret's name is no name of what answers there.
func TestParanoidLeavesRoutes(t *testing.T) {
	checkBesides(t, []besides{
		{"routes.rb", "match \"/users/:user_id/web_requests/:agent_id/:secret\" => \"web_requests#handle_request\", :as => :web_requests\nget \"/a/:secret\" => \"%s\"\nget \"/b/:token\" => \"%s\"\nx = {:secret => \"%s\", \"/db/password\" => \"%s\"}\n",
			[]string{testkit.Entropy(20, 9621), "sunshine" + "4817", "correct-horse-battery", "sommerzeit"}},
	})
}

// A label's value is the one of its own element, not the next one that has no blank in it.
func TestParanoidLeavesTheNextLabel(t *testing.T) {
	checkBesides(t, []besides{
		{"Users.en.resx", "<data name=\"Set Password\" xml:space=\"preserve\">\n  <value>Set Password</value>\n</data>\n<data name=\"Site\" xml:space=\"preserve\">\n  <value>Site</value>\n</data>\n<data name=\"Password\" xml:space=\"preserve\">\n  <value>%s</value>\n</data>\n", []string{"Sommer"}},
		{"login.html", "<label name=\"password\">Password</label> <input value=\"%s\">\n", []string{"sommerzeit"}},
	})
}

// A line of a list that is a text in quotes sets nothing.
func TestParanoidLeavesQuotedTexts(t *testing.T) {
	checkBesides(t, []besides{
		{"pyproject.toml", "[tool.pytest.ini_options]\nmarkers = [\n  \"auth: marks tests related to authentication\",\n  \"token: tests of the tokens alone\",\n]\n\n[tool.app]\npassword = \"%s\"\n", []string{"sommerzeit"}},
		{"config.yml", "notes:\n  - \"auth: tests of the login\"\n  - \"password: %s\"\n", []string{"Sommer im Garten"}},
	})
}

// The name of a migration behind its app's is no value of it.
func TestParanoidLeavesMigrations(t *testing.T) {
	checkBesides(t, []besides{
		{"0001_initial.py", "class Migration:\n    dependencies = [\n        (\"auth\", \"0008_alter_user_username_max_length\"),\n        ('auth', '0011_update_proxy_permissions'),\n        ('oauth', '0002_auto_20200919_1900'),\n    ]\n", nil},
		{"0002_users.py", "deps = [('auth', '0012_alter_user_first_name_max_length')]\nPAIRS = [(\"password\", \"%s\"), ('auth_token', '%s')]\nput(\"password\", \"%s\")\n",
			[]string{"2024_sommer", "1234_" + "xk7Qz9vBn2LmRt4W", "0001_tiger"}},
	})
}

// What stands in a list behind a secret's name, or far behind it, is no value of it. What
// stands for a value that isn't set is one, and what a call gives a name.
func TestParanoidLeavesLists(t *testing.T) {
	checkBesides(t, []besides{
		{"users.ts", "const u = await knex('users').select('id', 'username', 'password', 'email')\nconst pw = process.env.DB_PASSWORD || '%s'\n", []string{"sommerzeit"}},
		{"routes.py", "@bp.route('/reset_password/<token>', methods=['GET', 'POST'])\ndef f():\n    return os.environ.get('SECRET_KEY') or '%s'\n", []string{"nobody-will-guess"}},
		{"Request.php", "<?php\n$rules = ['password' => ['required', 'confirmed', 'min:8'], 'terms' => ['accepted']];\n$pw = env('DB_PASSWORD', '%s');\n", []string{"sommerzeit"}},
		{"create.ts", "await q.query(`CREATE TABLE \"user\" (\"password\" character varying, \"provider\" character varying, \"socialId\" character varying)`);\nawait q.set(\"password\", \"%s\");\n", []string{"sommerzeit"}},
		{"User.php", "<?php\nprotected $hidden = ['password', 'remember_token'];\nlogin('anna', 'password', '%s');\n$a = ['password', '%s'];\n", []string{"Sommer2024", "sommer9!"}},
		{"relations.jsonl", "{\"columns\":[{\"name\":\"password\",\"type\":\"text\"}],\"password\":\"%s\"}\n", []string{"Sommer2024"}},
		{"spec.rb", "expect(token).to be_nil\nget '/token', {}, 'HTTP_ACCEPT' => 'application/json'\npassword = ENV['PASSWORD'] || x || '%s'\n", []string{"sommerzeit"}},
	})
}

// A list of names, one a line, is no value folded over its lines: a word in it that is
// known as a value is hidden alone. What is folded is hidden whole.
func TestParanoidLeavesWordLists(t *testing.T) {
	e, _ := newEngine(t, Config{Paranoid: true})
	if got := shownIn(t, e, "policy.py", "rule = Sequence(\"PASSWORD\", \"EXPIRE\")\n"); strings.Contains(got, "EXPIRE") {
		t.Fatalf("the word is not known: %q", got)
	}
	list := "ABORT\nALTER\nBIT_LENGTH\nCOLUMN\nDELETE\nEXPIRE\nLIMIT\nREGR_R2\nVARCHAR2\nVIEW\nVOLUME\n"
	got := shownIn(t, e, "keywords.py", "reserved = \"\"\""+list+"\"\"\"\n")
	for _, line := range strings.Fields(list) {
		if strings.Contains(got, line) != (line != "EXPIRE") {
			t.Errorf("%s in the list: %q", line, got)
		}
	}
	if n := strings.Count(got, "\n"); n != strings.Count(list, "\n")+1 {
		t.Errorf("%d lines are left: %q", n, got)
	}
	folded := testkit.Entropy(60, 9612) + "\n" + testkit.Entropy(60, 9613) + "\nEXPIRE\n" + testkit.Entropy(60, 9614) + "\n"
	got = shownIn(t, e, "notes.txt", folded)
	for _, line := range strings.Fields(folded) {
		if strings.Contains(got, line) {
			t.Errorf("a line of a folded value is shown: %q", got)
		}
	}
}

// The strings that a program compares a token with, and has as names itself.
func TestParanoidLeavesNamesOfTheFile(t *testing.T) {
	checkBesides(t, []besides{
		{"config.cpp", "if (token == \"file_stat_matches\") {\n  return Sloppy::file_stat_matches;\n}\nif (password == \"%s\") { open(); }\nif (token == \"%s\") { open(); }\n", []string{"sommer_im_garten", "tiger_lion_bear"}},
		{"keywords.py", "WORDS = \"\"\"\nACCESS_TOKEN_VALIDITY_SECONDS_MAX\nVIEW\nVOLUME\n\n%s\n\"\"\"\n", []string{testkit.GitHub(9611) + "\nSommer"}},
		{"app.resx", "<value>System.Drawing, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089</value>\n<data name=\"Password\"><value>%s</value></data>\n", []string{"Sommer"}},
	})
}

// A version in a manifest or a lock file is none of the package's secrets, though its
// name says auth, token or password, and a version of four numbers is no address.
func TestParanoidLeavesVersions(t *testing.T) {
	checkBesides(t, []besides{
		{"package.json", "{\"dependencies\": {\"next-auth\": \"5.0.0-beta.25\", \"jsonwebtoken\": \"9\", \"my-auth\": \"workspace:*\", \"pbkdf2-password\": \"1.2.1\"}, \"config\": {\"password\": \"%s\"}}\n", []string{"Sommer2024"}},
		{"Cargo.toml", "[package]\nname = \"a\"\n\n[dependencies]\njsonwebtoken = \"10\"\nauth-token = \"^2.1\"\n\n[package.metadata]\ntoken = \"%s\"\n", []string{"sommerzeit9"}},
		{"pnpm-lock.yaml", "importers:\n  .:\n    dependencies:\n      next-auth:\n        specifier: ^4.22.1\n        version: 4.22.1(next@13.3.2)\npackages:\n  /a@1.0.0:\n    dependencies:\n      next-auth: 4.22.1(next@13.3.2-canary.13)(react@18.2.0)\n    peerDependencies:\n      next-auth: ^4\npassword: %s\n", []string{"sommerzeit"}},
		{"build.gradle", "dependencies {\n  implementation 'io.jsonwebtoken:jjwt-api:0.11.2'\n  runtimeOnly 'org.xerial:sqlite-jdbc:3.36.0.3'\n}\next.password = '%s'\next.host = '%s'\n", []string{"sommerzeit", "10.4.7.19"}},
		{"libs.versions.toml", "[versions]\narrow = \"2.3.0.1\"\n\n[other]\nhost = \"%s\"\n", []string{"34.120.5.6"}},
		{"requirements.txt", "detect-secrets==0.971\nmypy==0.971\nclick-plugins==1.1.1.2\n--extra-index-url https://ci:%s@pypi.acme.com/simple\n", []string{"sommerzeit"}},
		{"Dockerfile", "ARG JAVA_VERSION=17.0.21.1-ms\nARG DB_HOST=%s\nENV DB_PASSWORD=%s\n", []string{"34.120.5.6", "sommerzeit"}},
	})
}
