package gitexec

import (
	"strings"
	"testing"
)

// A Rust file's own tests, as git prints them: what the file shows is shown in the lines
// that git prints of it, and so is a line of the tests that only an earlier version has.
// The file reads the same after every command, and the program's secret is hidden in all.
func TestGitShowsRustTestsInASourceFile(t *testing.T) {
	showTests(t)
	file := "const API_PASSWORD: &str = \"Hh3kT9vvBn2c\";\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn logs_in() {\n" +
		"        let password = \"" + fixturePassword + "\";\n        let mail = \"" + fixtureMail + "\";\n    }\n}\n"
	p := newProjected(t, map[string]string{"src/auth.rs": strings.Replace(file, fixturePassword, earlierPassword, 1)}, func(p *projected) {
		p.write(p.real, "src/auth.rs", file)
		p.host("commit", "-q", "-am", "a new password")
	})
	for _, args := range [][]string{
		{"diff", "HEAD~1"}, {"show", "HEAD"}, {"log", "-p"}, {"log", "-p", "-U0"}, {"show", "HEAD:src/auth.rs"}, {"blame", "src/auth.rs"},
	} {
		out := p.git(args...).Stdout
		name := "git " + strings.Join(args, " ")
		if !strings.Contains(out, fixturePassword) || !strings.Contains(out, fixtureMail) {
			t.Errorf("%s doesn't show the test's values: %q", name, out)
		}
		if strings.Contains(out, "Hh3kT9vvBn2c") {
			t.Errorf("%s shows the program's secret: %q", name, out)
		}
		if got := p.read(p.proj, "src/auth.rs"); !strings.Contains(got, fixturePassword) || !strings.Contains(got, fixtureMail) || strings.Contains(got, "Hh3kT9vvBn2c") {
			t.Fatalf("after %s the file reads %q", name, got)
		}
	}
	if out := p.git("diff", "HEAD~1").Stdout; !strings.Contains(out, earlierPassword) {
		t.Errorf("git diff doesn't show the tests' earlier line: %q", out)
	}
	for _, v := range []string{fixturePassword, earlierPassword, fixtureMail} {
		if _, ok := p.st.Find(v); ok {
			t.Errorf("%s is in the store", v)
		}
	}
	n := p.relaunch()
	if got := n.read(n.proj, "src/auth.rs"); !strings.Contains(got, fixturePassword) || strings.Contains(got, "Hh3kT9vvBn2c") {
		t.Errorf("at the next start the file reads %q", got)
	}
}
