package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// showing returns an engine that shows the tests as they are, and what the user approved.
func showing(t *testing.T, approved ...string) (*Engine, *store.Store) {
	t.Helper()
	u, err := NewUnredacted(approved)
	if err != nil {
		t.Fatal(err)
	}
	return newEngine(t, Config{Unredacted: u})
}

func fileOrigin(name string) store.Origin {
	return store.Origin{Source: store.SourceFile, Ref: name}
}

// The names of tests in the ten ecosystems, each with a neighbour that is none.
func TestTestFileNames(t *testing.T) {
	yes := []string{
		// Go
		"internal/auth/login_test.go", "pkg/x/testdata/users.json", "test/e2e/setup.sh",
		// Python
		"tests/test_login.py", "app/tests.py", "app/users/tests/factories.py", "src/app/test_models.py", "conftest.py", "pkg/models_test.py",
		// JavaScript and TypeScript
		"src/login.test.ts", "src/cart.spec.tsx", "src/__tests__/a.js", "src/__mocks__/api.js", "src/__snapshots__/a.js.snap",
		"e2e/login.cy.ts", "cypress/e2e/users.json", "packages/api/test/fixtures/user.json", "src/a.test.mjs", "src/x/__fixtures__/a.json",
		// Ruby
		"spec/models/user_spec.rb", "test/models/user_test.rb", "spec/fixtures/users.yml", "config/environments/test.rb", "lib/x/test_helper.rb",
		// PHP
		"tests/Unit/JWTTest.php", "phpunit.xml", "phpunit.xml.dist", "tests/phpt/a.phpt", "module/x/a.phpt",
		// Java and Kotlin
		"src/test/java/com/x/UserServiceTest.java", "src/test/resources/application.yml", "app/src/androidTest/java/A.kt",
		"src/main/java/com/x/OrderIT.java", "lib/src/testFixtures/kotlin/Users.kt", "src/x/TestUsers.kt", "src/x/UserTests.kt", "src/integrationTest/resources/db.properties",
		// .NET
		"Shop.Tests/appsettings.json", "Shop.UnitTests/UserTests.cs", "src/Shop.IntegrationTests/Data/users.json", "test/Shop.Web.Tests/A.cs",
		// Rust
		"tests/it.rs", "src/auth/tests.rs", "crates/x/src/login_test.rs",
		// Elixir
		"test/app_web/controllers/user_test.exs", "config/test.exs", "test/support/fixtures.ex",
		// C and C++
		"src/unittest/a.c", "tests/unit/acl.tcl", "src/net/url_unittest.cc", "lib/test_util.c", "src/x_test.cpp", "unittests/a.cpp",
		// at any depth, in any case, with Windows' slashes
		"a/b/c/Tests/d/e.txt", "SRC/LOGIN_TEST.GO", `tests\data\a.json`, "deploy/smoke-tests/run.yml", "integration-tests/data/key.pem",
	}
	no := []string{
		"internal/auth/login.go", "config/database.yml", "src/latest.go", "src/contest.py", "src/attestation/a.go", "lib/protest.rb",
		// a place where the program runs
		"src/main/resources/application-test.yml", "appsettings.Test.json", "config/test.json", "config/settings.test.yaml", "inventories/test/group_vars/all.yml",
		"k8s/overlays/test/secret.yaml", "deploy/testing/values.yaml", "environments/test/main.tf", "helm/charts/api/test/values.yaml", "docker-compose.test.yml",
		"terraform/envs/test/terraform.tfvars", ".github/workflows/tests.yml", ".github/actions/test/action.yml", "test.env", "group_vars/test.yml",
		// data of anything
		"fixtures/users.json", "db/seeds/users.rb", "examples/login.py", "mocks/server.js", "docs/testing.md", "samples/a.json", "cypress/support/commands.js",
		"benchmarks/a.go", "demo/users.sql",
		// words that only hold one
		"lib/ab_testing.rb", "src/testing.go", "api/openapi-spec.yaml", "src/KeySpec.java", "src/inspect.ts", "src/Audit.java", "src/IT.java", "specs.md", "src/Greatest.java",
	}
	for _, name := range yes {
		if !TestFile(name) {
			t.Errorf("%s is no test file", name)
		}
	}
	for _, name := range no {
		if TestFile(name) {
			t.Errorf("%s is a test file", name)
		}
	}
}

// A project that is nothing but tests, and one that stands below a folder called test on the
// user's disk: names count from the workspace's root.
func TestTestFileNamesFromTheRoot(t *testing.T) {
	for name, want := range map[string]bool{"config.yml": false, "data/users.json": false, "/config.yml": false, "./a/../config.yml": false, "../tests/config.yml": true} {
		if TestFile(name) != want {
			t.Errorf("%s: a test file %v, want %v", name, !want, want)
		}
	}
}

func TestShownPaths(t *testing.T) {
	for _, p := range []string{"testing/data/", "e2e/seeds/users.sql", "e2e/*/seeds/*.sql", "fixtures/", "a b/c.json", "packages/*/fixtures/", "*.sql", "Demo/Users.SQL"} {
		if err := CheckShownPath(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// What another tool's list has, and what would name all or reach outside.
	for _, p := range []string{"", "*", "*/", "*/*", "**", "**/fixtures/", "/etc/passwd", "../other/", "a/../b", "./a", "a//b", "!keep.txt", "# secrets", "*.{sql,json}", "a?.sql", "[ab].sql",
		`a\b`, "C:/x", "a\nb", strings.Repeat("a", 201), "a/./b"} {
		if err := CheckShownPath(p); err == nil {
			t.Errorf("%q passes", p)
		}
	}
	for _, c := range []struct {
		p, name string
		want    bool
	}{
		{"testing/data/", "testing/data/a.json", true}, {"testing/data/", "testing/data/x/y/a.json", true}, {"testing/data/", "testing/data", false},
		{"testing/data/", "testing/database.yml", false}, {"testing/data/", "x/testing/data/a.json", false}, {"fixtures/", "Fixtures/a.json", true},
		{"e2e/seeds/users.sql", "e2e/seeds/users.sql", true}, {"e2e/seeds/users.sql", "e2e/seeds/users.sql.bak", false}, {"e2e/seeds/users.sql", "e2e/seeds/users.sql/x", false},
		{"e2e/*/seeds/*.sql", "e2e/eu/seeds/a.sql", true}, {"e2e/*/seeds/*.sql", "e2e/eu/west/seeds/a.sql", false}, {"e2e/*/seeds/*.sql", "e2e/eu/seeds/a.json", false},
		{"*.sql", "a.sql", true}, {"*.sql", "db/a.sql", false}, {"packages/*/fixtures/", "packages/api/fixtures/x/a.json", true}, {"fixtures/", `fixtures\a.json`, true},
		{"**", "a", false},
	} {
		if got := ShownBy(c.p, c.name); got != c.want {
			t.Errorf("ShownBy(%q, %q) = %v", c.p, c.name, got)
		}
	}
	if _, err := NewUnredacted(make([]string, MaxShownPaths+1)); err == nil {
		t.Error("more paths than the most pass")
	}
	if _, err := NewUnredacted([]string{"fixtures/", ".cursorignore-style"}); err != nil {
		t.Error(err)
	}
	if _, err := NewUnredacted([]string{"fixtures/", "!node_modules"}); err == nil {
		t.Error("a list with a line of another tool's passes")
	}
}

const (
	testPassword = "Xk9mQ2pLw7Zt"
	testMail     = "jo@corp-mail.io"
)

// testIssued is a token whose form names its issuer, put together so that no scanner of
// the repository takes it for one.
var testIssued = "gh" + "p_" + "16C7e42F292c6912E7710c838347Ae178B4a"

func testText() string {
	return "password = \"" + testPassword + "\"\nmail = \"" + testMail + "\"\ntoken = \"" + testIssued + "\"\naddr = \"10.20.30.44\"\n"
}

// A test file is read as it stands, but for an issuer's token; the same lines in another
// file are hidden as before, and with no setting nothing changes anywhere.
func TestTestFileIsLeft(t *testing.T) {
	e, st := showing(t)
	text := testText()
	res, err := e.RedactFile("tests/login_test.py", text, ProfileDefault, fileOrigin("tests/login_test.py"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(text, testIssued, "", 1); strings.Contains(res.Text, testIssued) || len(res.Text) < len(want) ||
		!strings.Contains(res.Text, testPassword) || !strings.Contains(res.Text, testMail) || !strings.Contains(res.Text, "10.20.30.44") {
		t.Errorf("the test file reads %q", res.Text)
	}
	for _, v := range []string{testPassword, testMail, "10.20.30.44"} {
		if _, ok := st.Find(v); ok {
			t.Errorf("%s is in the store", v)
		}
	}
	// The same lines in a file of the program's.
	res, err = e.RedactFile("app/settings.py", text, ProfileDefault, fileOrigin("app/settings.py"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{testPassword, testMail, testIssued, "10.20.30.44"} {
		if strings.Contains(res.Text, v) {
			t.Errorf("app/settings.py shows %s", v)
		}
	}

	off, _ := newEngine(t, Config{})
	if res, err = off.RedactFile("tests/login_test.py", text, ProfileDefault, fileOrigin("tests/login_test.py")); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{testPassword, testMail, testIssued, "10.20.30.44"} {
		if strings.Contains(res.Text, v) {
			t.Errorf("with no setting the test file shows %s", v)
		}
	}
	u, _ := NewUnredacted(nil)
	wary, _ := newEngine(t, Config{Unredacted: u, Paranoid: true})
	if res, err = wary.RedactFile("tests/login_test.py", text, ProfileDefault, fileOrigin("tests/login_test.py")); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{testPassword, testMail, testIssued, "10.20.30.44"} {
		if strings.Contains(res.Text, v) {
			t.Errorf("in paranoid mode the test file shows %s", v)
		}
	}
}

// What a settings file has is hidden in a test file too, whichever is read first, and
// from the moment the settings file has it.
func TestTestFileAndSetting(t *testing.T) {
	test, text := "tests/login_test.py", testText()
	settings := "DB_PASSWORD=" + testPassword + "\n"
	read := func(e *Engine, name, text string) string {
		t.Helper()
		res, err := e.RedactFile(name, text, ProfileDefault, fileOrigin(name))
		if err != nil {
			t.Fatal(err)
		}
		return res.Text
	}
	t.Run("the settings first", func(t *testing.T) {
		e, _ := showing(t)
		read(e, "config/app.env", settings)
		if got := read(e, test, text); strings.Contains(got, testPassword) || !strings.Contains(got, testMail) {
			t.Errorf("the test file reads %q", got)
		}
	})
	t.Run("the test first", func(t *testing.T) {
		e, st := showing(t)
		if got := read(e, test, text); !strings.Contains(got, testPassword) {
			t.Fatalf("the test file reads %q", got)
		}
		if !st.Left(testPassword) {
			t.Error("the password isn't noted as left")
		}
		read(e, "config/app.env", settings)
		if got := read(e, test, text); strings.Contains(got, testPassword) || !strings.Contains(got, testMail) {
			t.Errorf("after the settings the test file reads %q", got)
		}
		if st.Left(testPassword) {
			t.Error("a known value is still noted as left")
		}
	})
	t.Run("declared", func(t *testing.T) {
		e, st := showing(t)
		if _, err := st.Register(testPassword, "declared", store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
			t.Fatal(err)
		}
		if got := read(e, test, text); strings.Contains(got, testPassword) {
			t.Errorf("the test file reads %q", got)
		}
	})
	// A URL that only a rule finds is left, and a known password inside it is not.
	t.Run("inside what is left", func(t *testing.T) {
		e, _ := showing(t)
		read(e, "config/app.env", settings)
		url := "DSN = \"postgres://app:" + testPassword + "@db.internal:5432/shop\"\nother = \"postgres://app:Rr8wQ1zzKp4v@db.internal:5432/shop\"\n"
		got := read(e, test, url)
		if strings.Contains(got, testPassword) || !strings.Contains(got, "Rr8wQ1zzKp4v") || !strings.Contains(got, "db.internal") {
			t.Errorf("the test file reads %q", got)
		}
	})
}

// A value that a file shows is the same value in what git prints as text, in an answer and
// in what the user types: no rule makes it a known one there, and the file stays as it is.
func TestLeftValueInOtherText(t *testing.T) {
	e, st := showing(t)
	test, text := "tests/login_test.py", testText()
	if _, err := e.RedactFile(test, text, ProfileDefault, fileOrigin(test)); err != nil {
		t.Fatal(err)
	}
	for _, o := range []store.Origin{{Source: store.SourceSandbox, Ref: "git diff"}, {Source: store.SourceUser}, {Source: store.SourceResponse, Ref: "api.example.org"}} {
		res, err := e.Redact("+password = \""+testPassword+"\"\n+mail = \""+testMail+"\"\n+secret = \"Rr8wQ1zzKp4v\"\n", ProfileDefault, o)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.Text, testPassword) || !strings.Contains(res.Text, testMail) {
			t.Errorf("%s: the text reads %q", o.Source, res.Text)
		}
		if strings.Contains(res.Text, "Rr8wQ1zzKp4v") {
			t.Errorf("%s: a password that no test file has is shown: %q", o.Source, res.Text)
		}
		res, err = e.RedactField("password", testPassword, ProfileDefault, o)
		if err != nil || res.Text != testPassword {
			t.Errorf("%s: the field reads %q, %v", o.Source, res.Text, err)
		}
	}
	if _, ok := st.Find(testPassword); ok {
		t.Error("the password is in the store")
	}
	res, err := e.RedactFile(test, text, ProfileDefault, fileOrigin(test))
	if err != nil || !strings.Contains(res.Text, testPassword) {
		t.Errorf("the test file reads %q, %v", res.Text, err)
	}
	if hits := e.KnownHits(text); len(hits) != 1 { // the issuer's token
		t.Errorf("%d known values in the test file's text", len(hits))
	}
}

// What the user approved shows an issuer's token too, and still not what the settings have.
// A file that tools log in with opens by its own path only, and one that git ignores by
// no name of a folder.
func TestApprovedFiles(t *testing.T) {
	text := testText()
	// Each file is read by a project of its own: what one file makes known, no other shows.
	read := func(name string, p Profile, ignored bool) string {
		t.Helper()
		e, _ := showing(t, "demo/seeds/", "tests/.env", "fixtures/*")
		o := fileOrigin(name)
		o.Ignored = ignored
		res, err := e.RedactFile(name, text, p, o)
		if err != nil {
			t.Fatal(err)
		}
		return res.Text
	}
	if got := read("demo/seeds/users.sql", ProfileDefault, false); got != text {
		t.Errorf("the approved file reads %q", got)
	}
	for name, want := range map[string]bool{
		"tests/.env": true, "tests/data/.env": false, "demo/seeds/.env": false, "fixtures/.env": false, "fixtures/.npmrc": false,
		"tests/keys/server.pem": true, "tests/id_rsa": true, "demo/seeds/ca.key": true, "config/server.pem": false,
	} {
		if got := read(name, ProfileSecretHeavy, false); strings.Contains(got, testPassword) != want {
			t.Errorf("%s shows the password: %v, want %v", name, !want, want)
		}
	}
	if got := read("tests/local/server.pem", ProfileSecretHeavy, true); strings.Contains(got, testPassword) {
		t.Errorf("a file that git ignores shows %q", got)
	}
	if got := read("tests/local/data.json", ProfileDefault, true); strings.Contains(got, testPassword) {
		t.Errorf("a file that git ignores shows %q", got)
	}
	if got := read("demo/seeds/local.sql", ProfileDefault, true); got != text {
		t.Errorf("an approved file that git ignores reads %q", got)
	}

	e, _ := showing(t, "demo/seeds/")
	if _, err := e.RedactFile("config/app.env", "DB_PASSWORD=Rr8wQ1zzKp4v\n", ProfileSecretHeavy, fileOrigin("config/app.env")); err != nil {
		t.Fatal(err)
	}
	if res, _ := e.RedactFile("demo/seeds/users.sql", "pw = \"Rr8wQ1zzKp4v\"\n", ProfileDefault, fileOrigin("demo/seeds/users.sql")); strings.Contains(res.Text, "Rr8wQ1zzKp4v") {
		t.Errorf("the approved file shows what the settings have: %q", res.Text)
	}
}

// A second kind of file leaves only what a rule takes by the name in front of it: a label
// under "password" in a translation. What has a secret's form is hidden there.
func TestLeftByNameOnly(t *testing.T) {
	e, _ := showing(t)
	o := store.Origin{Source: store.SourceFile, Ref: "locales/fr.yml", InFile: true, AsIs: store.AsIsNamed}
	res, err := e.Redact("password: \"Mot2passe!x\"\nkey: |\n  -----BEGIN RSA PRIVATE KEY-----\n  MIIEowIBAAKCAQEAxk3Jd9s8f7g6h5j4k3l2m1n0b9v8c7x6z5\n  -----END RSA PRIVATE KEY-----\ncontact: "+testMail+"\n", ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Text, "Mot2passe!x") || strings.Contains(res.Text, testMail) || strings.Contains(res.Text, "MIIEowIBAAKCAQEAxk3") {
		t.Errorf("the file reads %q", res.Text)
	}
}

// Moving a file among the tests shows nothing: the value that a rule hid in its place, as an
// ordinary word, is one whose marker the sandbox has taken along, and a dry run of the read
// under the new name says so.
func TestMovedAmongTestsStaysHidden(t *testing.T) {
	e, st := showing(t)
	config := "db:\n  password: sunshine\n  token: " + testPassword + "\n"
	res, err := e.RedactFile("config/database.yml", config, ProfileDefault, fileOrigin("config/database.yml"))
	if err != nil || strings.Contains(res.Text, "sunshine") || strings.Contains(res.Text, testPassword) {
		t.Fatalf("the settings read %q, %v", res.Text, err)
	}
	// The token is known everywhere: the file's new name changes nothing for it.
	hidden, err := e.Hidden("tests/database.yml", config, ProfileDefault, "tests/database.yml")
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Index(config, testPassword); !meets(hidden, s, s+len(testPassword)) {
		t.Error("under a test's name the known token would show")
	}
	// The word is hidden in its place only, so under the new name a rule would leave it:
	// that is what the file system asks before it lets a file through (stayHidden).
	if s := strings.Index(config, "sunshine"); meets(hidden, s, s+len("sunshine")) {
		t.Skip("the word is hidden under a test's name by the rule itself")
	}
	en, ok := st.Find("sunshine")
	if !ok {
		t.Fatal("the word is not in the store")
	}
	st.Move(en.ID, "tests/database.yml", store.AsWord)
	res, err = e.RedactFile("tests/database.yml", config, ProfileDefault, fileOrigin("tests/database.yml"))
	if err != nil || strings.Contains(res.Text, "sunshine") || strings.Contains(res.Text, testPassword) {
		t.Errorf("after the move the file among the tests reads %q, %v", res.Text, err)
	}
}

// The built-in names of rules that go by an issuer's form are rules that there are.
func TestIssuerRulesExist(t *testing.T) {
	names := map[string]bool{}
	e, _ := newEngine(t, Config{})
	for _, r := range e.rules {
		names[r.name] = true
	}
	for name := range issuerRules {
		if !names[name] {
			t.Errorf("no rule is called %s", name)
		}
	}
	for name := range formRules {
		if !names[name] {
			t.Errorf("no rule is called %s", name)
		}
	}
}
