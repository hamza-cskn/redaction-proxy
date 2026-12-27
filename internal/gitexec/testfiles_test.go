package gitexec

import (
	"strings"
	"testing"

	"redactproxy/internal/detect"
)

// showTests has every projected of the test read the project's tests as they are.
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
	earlierPassword = "Bb6nR3ttYc9d"
	fixtureMail     = "jo@corp-mail.io"
	settingsToken   = "Rr8wQ1zzKp4v"
)

// What git prints of a test file is what the file reads, by every command that shows a
// file's lines, and the file reads the same afterwards. The program's own file is hidden
// in the same output, and a value that the settings have is hidden in the test's lines too.
func TestGitShowsTestFilesAsTheyAre(t *testing.T) {
	showTests(t)
	test := "password = \"" + fixturePassword + "\"\nmail = \"" + fixtureMail + "\"\nshared = \"" + settingsToken + "\"\n"
	p := newProjected(t, map[string]string{
		"tests/test_login.py": strings.Replace(test, fixturePassword, earlierPassword, 1),
		"app/settings.py":     "token = \"" + settingsToken + "\"\nadmin_password = \"Hh3kT9vvBn2c\"\n",
	}, func(p *projected) {
		p.write(p.real, "tests/test_login.py", test)
		p.write(p.real, "app/settings.py", "token = \""+settingsToken+"\"\nadmin_password = \"Jj7dW4ssLm8q\"\n")
		p.host("commit", "-q", "-am", "new passwords")
	})
	for _, args := range [][]string{
		{"diff", "HEAD~1"}, {"show", "HEAD"}, {"log", "-p"}, {"log", "-p", "-U0"}, {"show", "HEAD:tests/test_login.py"}, {"show", "HEAD~1:tests/test_login.py"},
		{"blame", "tests/test_login.py"},
		{"log", "-p", "--", "tests/test_login.py"},
	} {
		out := p.git(args...).Stdout
		name := "git " + strings.Join(args, " ")
		if !strings.Contains(out, fixturePassword) && !strings.Contains(out, earlierPassword) || !strings.Contains(out, fixtureMail) {
			t.Errorf("%s doesn't show the test's values: %q", name, out)
		}
		for _, v := range []string{settingsToken, "Hh3kT9vvBn2c", "Jj7dW4ssLm8q"} {
			if strings.Contains(out, v) {
				t.Errorf("%s shows %s: %q", name, v, out)
			}
		}
		if got := p.read(p.proj, "tests/test_login.py"); !strings.Contains(got, fixturePassword) || !strings.Contains(got, fixtureMail) || strings.Contains(got, settingsToken) {
			t.Fatalf("after %s the test file reads %q", name, got)
		}
	}
	for _, v := range []string{fixturePassword, earlierPassword, fixtureMail} {
		if _, ok := p.st.Find(v); ok {
			t.Errorf("%s is in the store", v)
		}
	}
	n := p.relaunch()
	if got := n.read(n.proj, "tests/test_login.py"); !strings.Contains(got, fixturePassword) || strings.Contains(got, settingsToken) {
		t.Errorf("at the next start the test file reads %q", got)
	}
}

// A file that git moves among the tests stays hidden: a settings file with a password
// that is an ordinary word, hidden in its place alone, and a secret file.
func TestGitMovesIntoTests(t *testing.T) {
	showTests(t)
	p := newProjected(t, map[string]string{
		"config/database.yml": "db:\n  password: sunshine\n  token: " + settingsToken + "\n",
		"deploy/.env":         "DB_PASSWORD=" + fixturePassword + "\n",
		"tests/a_test.py":     "x = 1\n",
	}, nil)
	p.git("mv", "config/database.yml", "tests/database.yml")
	p.git("mv", "deploy/.env", "tests/env_test.py")
	p.git("commit", "-q", "-m", "moved")
	check := func(when string, p *projected) {
		t.Helper()
		for _, f := range []string{"tests/database.yml", "tests/env_test.py"} {
			if got := p.read(p.proj, f); strings.Contains(got, "sunshine") || strings.Contains(got, settingsToken) || strings.Contains(got, fixturePassword) {
				t.Errorf("%s: %s reads %q", when, f, got)
			}
		}
		for _, args := range [][]string{{"show", "HEAD"}, {"log", "-p", "-M"}, {"show", "HEAD:tests/database.yml"}, {"show", "HEAD:tests/env_test.py"}, {"diff", "HEAD~1", "--no-renames"}} {
			if out := p.git(args...).Stdout; strings.Contains(out, "sunshine") || strings.Contains(out, settingsToken) || strings.Contains(out, fixturePassword) {
				t.Errorf("%s: git %s shows %q", when, strings.Join(args, " "), out)
			}
		}
	}
	check("after the move", p)
	check("at the next start", p.relaunch())
}

// A push of tests asks nobody: what a test file adds is no secret that leaves. The same
// line in the program's file waits for the user, as before.
func TestPushOfTests(t *testing.T) {
	showTests(t)
	o := newOrigin(t, httpsRemote, nil)
	o.write(o.proj, "tests/test_login.py", "password = \""+fixturePassword+"\"\n")
	o.git("add", "-A")
	o.git("commit", "-m", "a test")
	if r := o.run("push", "origin", "main"); r.Code != 0 || len(o.st.Pending()) != 0 {
		t.Fatalf("the push of a test: %+v, pending %+v", r, o.st.Pending())
	}
	if got := o.read(o.proj, "tests/test_login.py"); !strings.Contains(got, fixturePassword) {
		t.Errorf("after the push the test file reads %q", got)
	}
	o.write(o.proj, "app/settings.py", "password = \""+earlierPassword+"\"\n")
	o.git("add", "-A")
	o.git("commit", "-m", "settings")
	if r := o.run("push", "origin", "main"); r.Code != refused || len(o.st.Pending()) != 1 {
		t.Fatalf("the push of a password in the program: %+v, pending %+v", r, o.st.Pending())
	}
}

// A repository in a folder of the workspace: a path that the user approved counts from the
// workspace's root for git as it does for the files.
func TestGitShowsApprovedFilesOfARepositoryInside(t *testing.T) {
	for _, dir := range []string{".", "backend"} {
		approved := "demo/seeds/"
		if dir != "." {
			approved = dir + "/demo/seeds/"
		}
		showTests(t, approved)
		p := newProjectedIn(t, dir, map[string]string{"demo/seeds/users.sql": "-- password = \"" + fixturePassword + "\"\n", "tests/a_test.py": "password = \"" + earlierPassword + "\"\n"}, func(p *projected) {})
		for _, args := range [][]string{{"show", "HEAD"}, {"show", "HEAD:demo/seeds/users.sql"}, {"log", "-p"}} {
			if out := p.git(args...).Stdout; !strings.Contains(out, fixturePassword) {
				t.Errorf("in %s, git %s doesn't show the approved file's value: %q", dir, strings.Join(args, " "), out)
			}
			if got := p.read(p.proj, "demo/seeds/users.sql"); !strings.Contains(got, fixturePassword) {
				t.Fatalf("in %s, after git %s the approved file reads %q", dir, strings.Join(args, " "), got)
			}
			if got := p.read(p.proj, "tests/a_test.py"); !strings.Contains(got, earlierPassword) {
				t.Fatalf("in %s, after git %s the test file reads %q", dir, strings.Join(args, " "), got)
			}
		}
	}
}
