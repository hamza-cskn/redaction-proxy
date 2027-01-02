package detect

import (
	"strings"
	"testing"
)

const (
	rustProgram = "API_PASSWORD"
	rustOwn     = "Zr8-kPq2-Wm5x-Tn9v"
)

// rustFile is a Rust source file with a secret of the program and its tests below.
func rustFile(tests string) string {
	return "const " + rustProgram + ": &str = \"" + rustOwn + "\";\n\npub fn login() {}\n\n" + tests
}

func rustMod(open, body, shut string) string {
	return "#[cfg(test)]\n" + open + "\n" + body + shut + "\n"
}

var rustBody = "    use super::*;\n\n    #[test]\n    fn logs_in() {\n        let password = \"" + testPassword + "\";\n" +
	"        let mail = \"" + testMail + "\";\n        let token = \"" + testIssued + "\";\n    }\n"

// A Rust file keeps its unit tests in a module of its own at the end. What only a rule
// finds there is left as in a file of tests; the program above it is read as ever.
func TestRustTestsInASourceFile(t *testing.T) {
	read := func(e *Engine, name, text string) string {
		t.Helper()
		res, err := e.RedactFile(name, text, ProfileDefault, fileOrigin(name))
		if err != nil {
			t.Fatal(err)
		}
		return res.Text
	}
	shown := map[string]string{
		"as rustfmt writes it": rustMod("mod tests {", rustBody, "}"),
		"another name":         rustMod("mod unit_tests {", rustBody, "}"),
		"public":               rustMod("pub(crate) mod tests {", rustBody, "}"),
		"another attribute":    rustMod("#[allow(clippy::unwrap_used)]\nmod tests {", rustBody, "}"),
		"with tabs":            rustMod("mod tests {", strings.ReplaceAll(rustBody, "    ", "\t"), "}"),
		"Windows' line ends":   strings.ReplaceAll(rustMod("mod tests {", rustBody, "}"), "\n", "\r\n"),
		"code after it":        rustMod("mod tests {", rustBody, "}") + "\npub fn after() {}\n",
	}
	for name, tests := range shown {
		e, st := showing(t)
		got := read(e, "src/auth.rs", rustFile(tests))
		if !strings.Contains(got, testPassword) || !strings.Contains(got, testMail) {
			t.Errorf("%s: the tests read %q", name, got)
		}
		if strings.Contains(got, rustOwn) || strings.Contains(got, testIssued) {
			t.Errorf("%s: the program's secret or an issuer's token shows: %q", name, got)
		}
		if _, ok := st.Find(testPassword); ok {
			t.Errorf("%s: the test's password is in the store", name)
		}
		if _, ok := st.Find(rustOwn); !ok {
			t.Errorf("%s: the program's secret is not in the store", name)
		}
	}
	// Where the text doesn't say where the tests end, nothing is a test.
	hidden := map[string]string{
		"no attribute":             "mod tests {\n" + rustBody + "}\n",
		"another condition":        "#[cfg(feature = \"test\")]\nmod tests {\n" + rustBody + "}\n",
		"not(test)":                "#[cfg(not(test))]\nmod tests {\n" + rustBody + "}\n",
		"indented":                 "    #[cfg(test)]\n    mod tests {\n" + rustBody + "    }\n",
		"a function":               "#[cfg(test)]\nfn helper() {\n" + rustBody + "}\n",
		"a module in another file": "#[cfg(test)]\nmod tests;\n\nfn settings() {\n" + rustBody + "}\n",
		"a line between":           "#[cfg(test)]\n\nconst X: u8 = 1;\nmod tests {\n" + rustBody + "}\n",
		"a line not indented":      rustMod("mod tests {", "const RAW: &str = r#\"\nflush left\n\"#;\n"+rustBody, "}"),
		"no end":                   "#[cfg(test)]\nmod tests {\n" + rustBody,
		"the end is indented":      "#[cfg(test)]\nmod tests {\n" + rustBody + "    }\n\nfn after() {\n    let password = \"" + testPassword + "\";\n}\n",
		"after the tests":          rustMod("mod tests {", "    fn nothing() {}\n", "}") + "\nfn after() {\n" + rustBody + "}\n",
		"before the tests":         "fn before() {\n" + rustBody + "}\n\n" + rustMod("mod tests {", "    fn nothing() {}\n", "}"),
	}
	for name, tests := range hidden {
		e, _ := showing(t)
		got := read(e, "src/auth.rs", rustFile(tests))
		for _, v := range []string{testPassword, testMail, testIssued, rustOwn} {
			if v == rustOwn && name == "no end" {
				continue // a file whose braces don't close: the constant is found by no rule, with or without this setting
			}
			if strings.Contains(got, v) {
				t.Errorf("%s: %s shows: %q", name, v, got)
			}
		}
	}
	// Only Rust, only by the setting, never in paranoid mode, and no file that git ignores.
	whole := rustFile(rustMod("mod tests {", rustBody, "}"))
	e, _ := showing(t)
	off, _ := newEngine(t, Config{})
	u, _ := NewUnredacted(nil)
	wary, _ := newEngine(t, Config{Unredacted: u, Paranoid: true})
	for name, got := range map[string]string{
		"a Go file":     read(e, "src/auth.go", whole),
		"no setting":    read(off, "src/auth.rs", whole),
		"paranoid mode": read(wary, "src/auth.rs", whole),
	} {
		if strings.Contains(got, testPassword) || strings.Contains(got, testMail) {
			t.Errorf("%s shows the tests' values: %q", name, got)
		}
	}
	o := fileOrigin("src/auth.rs")
	o.Ignored = true
	if res, err := e.RedactFile("src/auth.rs", whole, ProfileDefault, o); err != nil || strings.Contains(res.Text, testPassword) {
		t.Errorf("a file that git ignores: %q, %v", res.Text, err)
	}
}

// The program's secret stays hidden in the tests below it, whichever comes first in the
// file, and so does one that another file has. Nothing is gained by writing a module of
// tests around a secret.
func TestRustTestsHideWhatTheProgramHas(t *testing.T) {
	uses := "    fn uses() {\n        let password = \"" + rustOwn + "\";\n        let secret = \"" + testPassword + "\";\n    }\n"
	e, _ := showing(t)
	for range 2 { // the second reading knows what the first found
		for name, text := range map[string]string{
			"src/auth.rs":  rustFile(rustMod("mod tests {", uses, "}")),
			"src/first.rs": rustMod("mod tests {", uses, "}") + "\nconst " + rustProgram + ": &str = \"" + rustOwn + "\";\n",
		} {
			res, err := e.RedactFile(name, text, ProfileDefault, fileOrigin(name))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(res.Text, rustOwn) || !strings.Contains(res.Text, testPassword) {
				t.Errorf("%s reads %q", name, res.Text)
			}
		}
	}
	// A secret that the proxy has hidden already, in a file where the agent wrote a
	// module of tests around it.
	e, _ = showing(t)
	plain := "const " + rustProgram + ": &str = \"" + rustOwn + "\";\n"
	if res, err := e.RedactFile("src/keys.rs", plain, ProfileDefault, fileOrigin("src/keys.rs")); err != nil || strings.Contains(res.Text, rustOwn) {
		t.Fatalf("the program's file: %q, %v", res.Text, err)
	}
	wrapped := rustMod("mod tests {", "    "+plain, "}")
	for _, name := range []string{"src/keys.rs", "src/other.rs"} {
		if res, err := e.RedactFile(name, wrapped, ProfileDefault, fileOrigin(name)); err != nil || strings.Contains(res.Text, rustOwn) {
			t.Errorf("%s, with a module of tests around the secret: %q, %v", name, res.Text, err)
		}
	}
}
