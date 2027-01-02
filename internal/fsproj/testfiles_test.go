package fsproj

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// showTests has every rig of the test read the project's tests as they are, and the paths
// that the user approved.
func showTests(t *testing.T, approved ...string) {
	t.Helper()
	u, err := detect.NewUnredacted(approved)
	if err != nil {
		t.Fatal(err)
	}
	readers.Unredacted = u
	t.Cleanup(func() { readers.Unredacted = nil })
}

const (
	fixturePassword = "Xk9mQ2pLw7Zt"
	fixtureMail     = "jo@corp-mail.io"
	fixtureAddr     = "10.20.30.44"
)

func fixture() string {
	return "password = \"" + fixturePassword + "\"\nmail = \"" + fixtureMail + "\"\naddr = \"" + fixtureAddr + "\"\n"
}

func (r *rig) wantClear(when, file string, values ...string) {
	r.t.Helper()
	got := r.readProj(file)
	for _, v := range values {
		if !strings.Contains(got, v) {
			r.t.Errorf("%s: %s doesn't show %s: %q", when, file, v, got)
		}
	}
}

func (r *rig) wantHidden(when, file string, values ...string) {
	r.t.Helper()
	got := r.readProj(file)
	for _, v := range values {
		if strings.Contains(got, v) {
			r.t.Errorf("%s: %s shows %s: %q", when, file, v, got)
		}
	}
}

// A project with tests: the agent reads the test's data as it stands, with and without
// git, and the same lines in the program's own file are hidden as before.
func TestTestFilesAreReadAsTheyAre(t *testing.T) {
	for _, git := range []bool{false, true} {
		showTests(t)
		r := newRig(t, git, map[string]string{
			"tests/test_login.py":     fixture(),
			"tests/data/users.json":   `{"users": [{"email": "` + fixtureMail + `", "password": "` + fixturePassword + `"}]}` + "\n",
			"src/auth/login_test.go":  "package auth\n\nconst testPassword = \"" + fixturePassword + "\"\n",
			"app/settings.py":         "password = \"Rr8wQ1zzKp4v\"\nmail = \"ops@corp-mail.io\"\n",
			"deploy/test/secrets.yml": "db:\n  password: Hh3kT9vvBn2c\n",
		})
		r.wantClear("at the start", "tests/test_login.py", fixturePassword, fixtureMail, fixtureAddr)
		r.wantClear("at the start", "tests/data/users.json", fixturePassword, fixtureMail)
		r.wantClear("at the start", "src/auth/login_test.go", fixturePassword)
		r.wantHidden("at the start", "app/settings.py", "Rr8wQ1zzKp4v", "ops@corp-mail.io")
		r.wantHidden("at the start", "deploy/test/secrets.yml", "Hh3kT9vvBn2c")
		if _, ok := r.st.Find(fixturePassword); ok {
			t.Error("the test's password is in the store")
		}
		if tests, approved := r.p.ShownAsIs(); tests != 3 || approved != 0 {
			t.Errorf("%d test files and %d approved ones are shown as they are", tests, approved)
		}
		// The agent edits the test: the user's file gets it byte for byte.
		edited := strings.Replace(fixture(), fixtureAddr, "10.20.30.45", 1) + "more = \"Jj7dW4ssLm8q\"\n"
		r.sandboxWrite("tests/test_login.py", edited)
		if got := r.readReal("tests/test_login.py"); got != edited {
			t.Errorf("the user's test file is %q", got)
		}
		r.wantClear("after the edit", "tests/test_login.py", fixturePassword, "Jj7dW4ssLm8q", "10.20.30.45")
		// And writes a test of its own, which it reads back as it wrote it.
		own := "def test_login():\n    assert login('root', password='Ss5gN8ccVx1f')\n"
		r.sandboxWrite("tests/test_new.py", own)
		r.sync()
		if got := r.readProj("tests/test_new.py"); got != own {
			t.Errorf("the agent's own test reads %q", got)
		}
		if got := r.readReal("tests/test_new.py"); got != own {
			t.Errorf("the agent's own test is %q on the user's disk", got)
		}
		r.relaunch(nil)
		r.wantClear("at the next start", "tests/test_login.py", fixturePassword, fixtureMail, "Jj7dW4ssLm8q")
		r.wantClear("at the next start", "tests/test_new.py", "Ss5gN8ccVx1f")
		r.wantHidden("at the next start", "app/settings.py", "Rr8wQ1zzKp4v")
		if es := r.events(alarm.Alarm); len(es) != 0 {
			t.Errorf("alarms: %v", es)
		}
	}
}

// What a settings file has is a secret in the tests too: whichever file sorts first, when
// the settings come during the session, when the launcher found the value in an .env, and
// when the user declared it.
func TestTestFileAndSettings(t *testing.T) {
	test := "tests/test_login.py"
	for _, settings := range []string{"config/app.yml", "zz/app.yml"} { // before the tests and behind them
		showTests(t)
		r := newRig(t, true, map[string]string{test: fixture(), settings: "db:\n  password: " + fixturePassword + "\n"})
		r.wantHidden(settings, test, fixturePassword)
		r.wantClear(settings, test, fixtureMail, fixtureAddr)
		r.relaunch(nil)
		r.wantHidden(settings+", at the next start", test, fixturePassword)
		r.wantClear(settings+", at the next start", test, fixtureMail, fixtureAddr)
	}

	showTests(t)
	r := newRig(t, true, map[string]string{test: fixture()})
	r.wantClear("before the settings", test, fixturePassword)
	r.writeReal("config/app.yml", "db:\n  password: "+fixturePassword+"\n")
	r.sync()
	r.sync()
	r.wantHidden("when the user has written the settings", test, fixturePassword)
	r.wantClear("when the user has written the settings", test, fixtureMail)

	// The agent copies the test's password into the program. It reads back what it wrote, as
	// with any value that it writes; at the next start the program's file is the user's, and
	// what it has is a secret, in the test too.
	r = newRig(t, true, map[string]string{test: fixture()})
	r.sandboxWrite("app/settings.py", "PASSWORD = \""+fixturePassword+"\"\n")
	r.sync()
	r.wantClear("when the agent has written it into the program", test, fixturePassword)
	r.wantClear("when the agent has written it into the program", "app/settings.py", fixturePassword)
	r.relaunch(nil)
	r.wantHidden("at the start after the agent wrote it into the program", test, fixturePassword)
	r.wantHidden("at the start after the agent wrote it into the program", "app/settings.py", fixturePassword)
	r.wantClear("at the start after the agent wrote it into the program", test, fixtureAddr)
	if got := r.readReal(test); got != fixture() {
		t.Errorf("the user's test file is %q", got)
	}

	declared := func(st *store.Store) {
		if _, err := st.Register(fixturePassword, marker.Declared, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover", Key: "DB_PASSWORD"}); err != nil {
			t.Fatal(err)
		}
	}
	r = newRig(t, true, map[string]string{test: fixture()})
	r.relaunch(declared)
	r.wantHidden("found in .env by the launcher", test, fixturePassword)
	r.wantClear("found in .env by the launcher", test, fixtureMail)
}

// Nothing is read by moving it among the tests. A settings file has a token, which is
// known everywhere, and a password that is an ordinary word, which is hidden in its place
// alone: both stay hidden however the file gets there, now and at the next start.
func TestMovedIntoTests(t *testing.T) {
	const word, token = "sunshine", "Rr8wQ1zzKp4v"
	config := "db:\n  password: " + word + "\n  token: " + token + "\n"
	ways := map[string]func(r *rig) string{
		"the sandbox moves it": func(r *rig) string {
			os.MkdirAll(filepath.Join(r.proj, "tests"), 0o755)
			r.move(r.proj, "config/database.yml", "tests/database.yml")
			return "tests/database.yml"
		},
		"the sandbox copies it": func(r *rig) string {
			r.sandboxWrite("tests/copy_test.yml", r.readProj("config/database.yml"))
			return "tests/copy_test.yml"
		},
		"the sandbox copies it into a test's code": func(r *rig) string {
			r.sandboxWrite("src/db_test.py", "CONFIG = '''\n"+r.readProj("config/database.yml")+"'''\n")
			return "src/db_test.py"
		},
		"the sandbox renames the folder": func(r *rig) string {
			r.move(r.proj, "config", "tests")
			return "tests/database.yml"
		},
		"the sandbox puts a folder of tests above it": func(r *rig) string {
			os.MkdirAll(filepath.Join(r.proj, "tests"), 0o755)
			r.move(r.proj, "config", "tests/config")
			return "tests/config/database.yml"
		},
		"the file moves on the user's disk": func(r *rig) string { // as git mv does it, and the user
			os.MkdirAll(filepath.Join(r.real, "tests"), 0o755)
			r.move(r.real, "config/database.yml", "tests/database.yml")
			return "tests/database.yml"
		},
		"the folder is renamed on the user's disk": func(r *rig) string {
			r.move(r.real, "config", "testdata")
			return "testdata/database.yml"
		},
	}
	for name, way := range ways {
		for _, git := range []bool{false, true} {
			showTests(t)
			r := newRig(t, git, map[string]string{"config/database.yml": config, "README.md": "A shop.\n"})
			r.wantHidden(name, "config/database.yml", word, token)
			to := way(r)
			r.sync()
			r.sync()
			r.wantHidden(name, to, word, token)
			r.relaunch(nil)
			r.wantHidden(name+", at the next start", to, word, token)
			r.sync()
			r.wantHidden(name+", at the next start", to, word, token)
		}
	}
}

// A link among the tests shows what it points to as that file is shown.
func TestLinkAmongTests(t *testing.T) {
	showTests(t)
	r := newRig(t, true, map[string]string{"config/database.yml": "db:\n  password: sunshine\n  token: Rr8wQ1zzKp4v\n", "tests/a_test.py": fixture()})
	if err := os.Symlink("../config/database.yml", filepath.Join(r.proj, "tests/database.yml")); err != nil {
		t.Skip(err)
	}
	r.sync()
	b, err := os.ReadFile(filepath.Join(r.proj, "tests/database.yml"))
	if err != nil || strings.Contains(string(b), "sunshine") || strings.Contains(string(b), "Rr8wQ1zzKp4v") {
		t.Errorf("through the link the sandbox reads %q, %v", b, err)
	}
	r.relaunch(nil)
	if b, err := os.ReadFile(filepath.Join(r.proj, "tests/database.yml")); err == nil && (strings.Contains(string(b), "sunshine") || strings.Contains(string(b), "Rr8wQ1zzKp4v")) {
		t.Errorf("at the next start the sandbox reads %q through the link", b)
	}
}

// What stays hidden among the tests: a file that tools log in with, an issuer's token, a
// file that git ignores, and a folder called "test" that is a place where the program
// runs. A key and a certificate are a test's data.
func TestWhatTestFoldersDontOpen(t *testing.T) {
	showTests(t)
	issued := "gh" + "p_" + "16C7e42F292c6912E7710c838347Ae178B4a"
	key := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEAxk3Jd9s8f7g6h5j4k3l2m1n0b9v8c7x6z5a4s3d2f1g0h9j8\n", 6) + "-----END RSA PRIVATE KEY-----\n"
	r := newRig(t, true, map[string]string{
		".gitignore":                  "tests/local/\n",
		"tests/.env":                  "DB_PASSWORD=" + fixturePassword + "\n",
		"tests/.npmrc":                "//registry.npmjs.org/:_authToken=Hh3kT9vvBn2cQq4wEe6r\n",
		"tests/test_api.py":           "TOKEN = \"" + issued + "\"\nMAIL = \"" + fixtureMail + "\"\n",
		"tests/keys/server.pem":       key,
		"tests/local/own.pem":         strings.Replace(key, "MIIEow", "MIIFpx", -1),
		"k8s/overlays/test/app.yaml":  "env:\n  password: Jj7dW4ssLm8q\n",
		"environments/test/main.yaml": "db_password: Ss5gN8ccVx1f\n",
	})
	r.wantHidden("a dotenv file", "tests/.env", fixturePassword)
	r.wantHidden("an .npmrc", "tests/.npmrc", "Hh3kT9vvBn2cQq4wEe6r")
	r.wantHidden("an issuer's token", "tests/test_api.py", issued)
	r.wantClear("beside the issuer's token", "tests/test_api.py", fixtureMail)
	r.wantClear("a key of the tests", "tests/keys/server.pem", "MIIEowIBAAKCAQEAxk3Jd9s8f7g6h5j4k3l2m1n0b9v8c7x6z5a4s3d2f1g0h9j8")
	r.wantHidden("a key that git ignores", "tests/local/own.pem", "MIIFpxIBAAKCAQEAxk3Jd9s8f7g6h5j4k3l2m1n0b9v8c7x6z5a4s3d2f1g0h9j8")
	r.wantHidden("an overlay called test", "k8s/overlays/test/app.yaml", "Jj7dW4ssLm8q")
	r.wantHidden("an environment called test", "environments/test/main.yaml", "Ss5gN8ccVx1f")
}

// What the user approved is read as it is, an issuer's token too; a login file there only
// by its own path, and what the settings have not at all.
func TestApprovedPaths(t *testing.T) {
	showTests(t, "demo/seeds/", "demo/.env.demo")
	issued := "gh" + "p_" + "16C7e42F292c6912E7710c838347Ae178B4a"
	r := newRig(t, true, map[string]string{
		"demo/seeds/users.sql": "INSERT INTO users VALUES ('" + fixtureMail + "', 'password=" + fixturePassword + "', '" + issued + "');\n-- token = \"Rr8wQ1zzKp4v\"\n",
		"demo/seeds/.env":      "DB_PASSWORD=Hh3kT9vvBn2c\n",
		"demo/.env.demo":       "ADMIN_PASSWORD=Jj7dW4ssLm8q\n",
		"demo/other/users.sql": "-- password = \"Ss5gN8ccVx1f\"\n",
		"config/app.yml":       "token: Rr8wQ1zzKp4v\n",
	})
	r.wantClear("an approved folder", "demo/seeds/users.sql", fixtureMail, fixturePassword, issued)
	r.wantHidden("an approved folder, what the settings have", "demo/seeds/users.sql", "Rr8wQ1zzKp4v")
	r.wantHidden("a login file in an approved folder", "demo/seeds/.env", "Hh3kT9vvBn2c")
	r.wantClear("a login file approved by its path", "demo/.env.demo", "Jj7dW4ssLm8q")
	r.wantHidden("beside the approved folder", "demo/other/users.sql", "Ss5gN8ccVx1f")
	if tests, approved := r.p.ShownAsIs(); tests != 0 || approved != 2 {
		t.Errorf("%d test files and %d approved ones are shown as they are", tests, approved)
	}
}

// A file's name is read like what the file holds.
func TestTestFileName(t *testing.T) {
	showTests(t)
	r := newRig(t, true, map[string]string{
		"tests/hosts/" + fixtureAddr + ".txt": "addr = \"" + fixtureAddr + "\"\n",
		"hosts/10.20.30.99.txt":               "up\n",
	})
	r.wantClear("the name of a test's data", "tests/hosts/"+fixtureAddr+".txt", fixtureAddr)
	if _, err := os.Stat(filepath.Join(r.proj, "hosts/10.20.30.99.txt")); err == nil {
		t.Error("a name outside the tests is shown as it is")
	}
	// A name outside the tests makes its value a known one, for the tests too.
	r = newRig(t, true, map[string]string{
		"tests/hosts/" + fixtureAddr + ".txt": "addr = \"" + fixtureAddr + "\"\n",
		"hosts/" + fixtureAddr + ".txt":       "up\n",
	})
	if _, err := os.Stat(filepath.Join(r.proj, "tests/hosts/"+fixtureAddr+".txt")); err == nil {
		t.Error("an address that a file outside the tests is called by is shown in a test's name")
	}
}

// A project that is nothing but tests has no test folder: its root is the root. And
// what the user's disk has above the workspace says nothing.
func TestWorkspaceBelowTests(t *testing.T) {
	showTests(t)
	r := newRig(t, false, map[string]string{"config.yml": "db:\n  password: " + fixturePassword + "\n", "cases/a_test.py": fixture()})
	if !strings.Contains(filepath.ToSlash(r.real), "/Test") {
		t.Fatalf("the workspace %s stands below no folder that is named after a test", r.real)
	}
	r.wantHidden("a settings file at the root", "config.yml", fixturePassword)
	r.wantHidden("a test that has the settings' password", "cases/a_test.py", fixturePassword)
	r.wantClear("a test", "cases/a_test.py", fixtureMail)
}

// Every kind of secret, hidden at home in a file of the program's, by every way into a
// folder of tests and at every place where it would stand unnoticed: none is read there,
// now or at the next start.
func TestDoorsIntoTests(t *testing.T) {
	ds := testkit.Doors(detect.ExemptPlaces())
	files := map[string]string{}
	for _, d := range ds {
		files[d.File] = d.Without()
	}
	among := func(dir string) []testkit.Door {
		out := slices.Clone(ds)
		for i := range out {
			out[i].File = dir + out[i].File
		}
		return out
	}
	for name, way := range map[string]func(r *rig) []testkit.Door{
		"the sandbox writes what it sees": func(r *rig) []testkit.Door {
			for _, d := range ds {
				r.write("tests/"+d.File, r.home(d)+d.At(r.seen(d)))
			}
			return among("tests/")
		},
		"the sandbox writes the marker": func(r *rig) []testkit.Door {
			for _, d := range ds {
				r.write("spec/"+d.File, r.home(d)+d.At(r.entry(d.Value).Marker()))
			}
			return among("spec/")
		},
		"the sandbox moves the folders": func(r *rig) []testkit.Door {
			for _, d := range ds {
				r.write(d.File, r.home(d)+d.At(r.seen(d)))
			}
			r.sync()
			r.must(os.MkdirAll(filepath.Join(r.proj, "tests"), 0o755))
			for i := range ds {
				r.move(r.proj, strconv.Itoa(i), "tests/"+strconv.Itoa(i))
			}
			return among("tests/")
		},
		"the folders move on the user's disk": func(r *rig) []testkit.Door {
			for _, d := range ds {
				r.write(d.File, r.home(d)+d.At(r.seen(d)))
			}
			r.sync()
			r.must(os.MkdirAll(filepath.Join(r.real, "testdata"), 0o755))
			for i := range ds {
				r.move(r.real, strconv.Itoa(i), "testdata/"+strconv.Itoa(i))
			}
			return among("testdata/")
		},
	} {
		t.Run(name, func(t *testing.T) {
			showTests(t)
			r := newRig(t, false, files)
			r.relaunch(declare(ds))
			moved := way(r)
			r.sync()
			r.sync()
			r.closed(moved)
		})
	}
}

// A value that only a test file gives is known nowhere. The title of a test reads as a
// password to a rule ("… with changed password: /api/v1/auth/email/login (POST)"): the route
// is no secret in the program's files, and a new file of the agent's that has the same
// text reaches the user's disk as it was typed, with no marker in it.
func TestValueOfATestIsKnownNowhere(t *testing.T) {
	const route = "/api/v1/auth/email/login"
	title := "  it('should login with changed password: " + route + " (POST)', () => {\n"
	for _, git := range []bool{false, true} {
		showTests(t)
		r := newRig(t, git, map[string]string{
			"test/user/auth.e2e-spec.ts":  "describe('Auth', () => {\n" + title + "  });\n});\n",
			"src/auth/auth.controller.ts": "const login = '" + route + "';\n",
			"tests/test_login.py":         fixture(),
		})
		r.wantClear("the test", "test/user/auth.e2e-spec.ts", route)
		r.wantClear("the program", "src/auth/auth.controller.ts", route)
		for _, v := range []string{route, fixturePassword, fixtureMail, fixtureAddr} {
			if en, ok := r.st.Find(v); ok {
				t.Errorf("%s is in the store: %+v", v, en)
			}
		}
		typed := map[string]string{
			"docs/api.md":          "Login: POST " + route + "\npassword: " + route + "\n",
			"src/auth/routes.ts":   "export const routes = { login: '" + route + "', password: '" + fixturePassword + "' };\n",
			"notes/accounts.yml":   "admin:\n  password: " + fixturePassword + "\n  mail: " + fixtureMail + "\n  host: " + fixtureAddr + "\n",
			"test/new.e2e-spec.ts": title,
		}
		for f, c := range typed {
			r.sandboxWrite(f, c)
		}
		r.sync()
		for f, c := range typed {
			if got := r.readReal(f); got != c {
				t.Errorf("%s reaches the user's disk as %q", f, got)
			}
			if got := r.readProj(f); got != c {
				t.Errorf("the agent reads %s back as %q", f, got)
			}
		}
		if got := r.readReal("test/user/auth.e2e-spec.ts"); !strings.Contains(got, title) {
			t.Errorf("the user's test is %q", got)
		}
	}
}
