package fsproj

import (
	"strings"
	"testing"
)

const rustOwn = "Zr8-kPq2-Wm5x-Tn9v"

func rustProgram() string {
	return "const API_PASSWORD: &str = \"" + rustOwn + "\";\n\npub fn login() {}\n"
}

func rustTests(lines ...string) string {
	return "\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn logs_in() {\n        " + strings.Join(lines, "\n        ") + "\n    }\n}\n"
}

// A Rust file's own tests are read as they are; the program above them is not. A secret
// keeps its marker when the agent writes a module of tests around it, in its file or in
// another, and at the next start.
func TestRustTestsInTheProject(t *testing.T) {
	for _, git := range []bool{false, true} {
		showTests(t)
		file := rustProgram() + rustTests(`let password = "`+fixturePassword+`";`, `let mail = "`+fixtureMail+`";`)
		r := newRig(t, git, map[string]string{
			"src/auth.rs": file,
			"src/keys.rs": "const DB_PASSWORD: &str = \"Hh3kT9vvBn2c\";\n",
			"src/both.rs": "const SHARED: &str = \"password=Qq7nM4ddLs8x\";\n" + rustTests(`let password = "Qq7nM4ddLs8x";`, `let mail = "`+fixtureMail+`";`),
		})
		for _, when := range []string{"at the start", "at the next start"} {
			r.wantClear(when, "src/auth.rs", fixturePassword, fixtureMail)
			r.wantHidden(when, "src/auth.rs", rustOwn)
			r.wantHidden(when, "src/keys.rs", "Hh3kT9vvBn2c")
			r.wantHidden(when, "src/both.rs", "Qq7nM4ddLs8x")
			r.wantClear(when, "src/both.rs", fixtureMail)
			r.relaunch(nil)
		}
		if _, ok := r.st.Find(fixturePassword); ok {
			t.Error("the test's password is in the store")
		}

		// The agent writes tests around the markers that it reads.
		keys := r.readProj("src/keys.rs")
		own := strings.SplitN(r.readProj("src/auth.rs"), "\n", 2)[0]
		r.sandboxWrite("src/keys.rs", "#[cfg(test)]\nmod tests {\n    "+keys+"}\n")
		r.sandboxWrite("src/new.rs", "#[cfg(test)]\nmod tests {\n    "+keys+"    "+own+"\n}\n")
		r.sync()
		for _, when := range []string{"with tests written around it", "at the start after that"} {
			r.wantHidden(when, "src/keys.rs", "Hh3kT9vvBn2c")
			r.wantHidden(when, "src/new.rs", "Hh3kT9vvBn2c", rustOwn)
			r.relaunch(nil)
		}
		if got := r.readReal("src/keys.rs"); !strings.Contains(got, "Hh3kT9vvBn2c") || !strings.Contains(got, "mod tests {") {
			t.Errorf("the user's file is %q", got)
		}
		if got := r.readReal("src/auth.rs"); got != file {
			t.Errorf("the user's file is %q", got)
		}

		// The agent edits the tests: what it types is the user's as typed.
		edited := strings.Replace(r.readProj("src/auth.rs"), "fn logs_in", "fn logs_in_again", 1)
		r.sandboxWrite("src/auth.rs", edited)
		r.sync()
		if got, want := r.readReal("src/auth.rs"), strings.Replace(file, "fn logs_in", "fn logs_in_again", 1); got != want {
			t.Errorf("after the agent's edit the user's file is %q", got)
		}
	}
}
