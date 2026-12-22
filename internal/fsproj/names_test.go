package fsproj

import (
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// learns makes the store learn a value, after which every file is projected
// again at the next Sync.
func (r *rig) learns(o store.Origin, text string) string {
	r.t.Helper()
	res, err := r.eng.Redact(text, detect.ProfileDefault, o)
	if err != nil {
		r.t.Fatal(err)
	}
	r.eng.Redact("password: "+testkit.Entropy(20, 9341), detect.ProfileDefault, store.Origin{Source: store.SourceResponse})
	r.sync()
	return res.Text
}

var fromGit = store.Origin{Source: store.SourceSandbox, Ref: "git diff"}

// Code stays code when a comment, a line of documentation or git's output
// has the same thing where a guess takes it for a secret or a host's name.
// The lines are real projects' (docs/live-projects.md). The files come in
// both orders, as the first projection reads them by name.
func TestCodeStaysCode(t *testing.T) {
	for _, c := range []struct{ what, code, file, guessed, text string }{
		{"time.Local in a comment", "loc = time.Local", "parser_test.go",
			"// setLocalTimezone replaces time.Local until the end of the test.\nfunc f() {}\n", "time.Local"},
		{"a docblock's type", "public static function server(string $key): array|float|int|string|null {}", "PredisHandler.php",
			"<?php\n/**\n * password: string|null\n */\n", "string|null"},
		{"an example in a README", "auth = cf_auth_type", "README.md",
			"Set `password: cf_auth_type` before you start.\n", "cf_auth_type"},
	} {
		for _, name := range []string{"a", "z"} {
			ext := c.file[strings.LastIndexByte(c.file, '.'):]
			code := c.code + "\n"
			if ext == ".php" {
				code = "<?php\nclass A { " + c.code + " }\n"
			} else {
				ext = ".go"
			}
			name += ext
			r := newRig(t, false, map[string]string{name: code, c.file: c.guessed})
			if got := r.readProj(name); got != code {
				t.Errorf("%s, %s: %q", c.what, name, got)
			}
			if got := r.readProj(c.file); strings.Contains(got, c.text) {
				t.Errorf("%s: where it was found it is shown: %q", c.what, got)
			}
			// Later as well, when git shows the code and all is projected
			// again. What git shows is what the file has.
			if got := r.learns(fromGit, "+"+c.code+"\n+password: "+c.text+"\n"); !strings.Contains(got, "+"+c.code+"\n") {
				t.Errorf("%s: git shows %q", c.what, got)
			}
			if got := r.readProj(name); got != code {
				t.Errorf("%s, %s, later: %q", c.what, name, got)
			}
			if got := r.readProj(c.file); strings.Contains(got, c.text) {
				t.Errorf("%s: later it is shown where it was found: %q", c.what, got)
			}
			if len(r.bus.Recent(0)) != 0 {
				t.Errorf("%s: alarms: %+v", c.what, r.bus.Recent(0))
			}
		}
	}
}

// What is more than a guess is hidden in the code too, whatever it looks
// like there: a secret file's value, a URL's password. So is a value that
// doesn't read as a name.
func TestSecretInCodeStaysHidden(t *testing.T) {
	for _, c := range []struct{ what, file, text, value string }{
		{"a secret file", ".env", "DB_PASSWORD=session.key4\n", "session.key4"},
		{"a URL", "app.yml", "url: postgres://app:session.key4@db.example.com/x\n", "session.key4"},
		{"a MySQL DSN", "app.yml", "dsn: app:session.key4@tcp(db.example.com:3306)/x\n", "session.key4"},
		{"a random value", "app.yml", "password: " + testkit.Entropy(12, 9342) + "\n", testkit.Entropy(12, 9342)},
	} {
		for _, name := range []string{"a.go", "z.go"} {
			r := newRig(t, false, map[string]string{name: "x = " + c.value + "\n", c.file: c.text})
			r.learns(fromGit, "+x = "+c.value+"\n")
			if got := r.readProj(name); strings.Contains(got, c.value) {
				t.Errorf("%s, %s: %q", c.what, name, got)
			}
		}
	}
}

// The sandbox can't make a password a name of the code's: it writes the
// marker without its quotes, the real file then has the password there, and
// the next projection still hides it. Nor can it in the next run, when that
// file is what the proxy finds.
func TestSandboxMakesNoNames(t *testing.T) {
	const real = "x := map[string]string{\"password\": \"session.key4\"}\n"
	r := newRig(t, false, map[string]string{"a.go": real, "b.go": "// password: session.key4\n"})
	proj := r.readProj("a.go")
	ms := marker.FindAll(proj)
	if len(ms) != 1 {
		t.Fatalf("a.go as the sandbox sees it: %q", proj)
	}
	mk := proj[ms[0].Start:ms[0].End]
	r.sandboxWrite("a.go", strings.ReplaceAll(proj, "\""+mk+"\"", mk)+"y = "+mk+"\n")
	if got := r.readReal("a.go"); !strings.Contains(got, "y = session.key4") {
		t.Fatalf("a.go on the real disk: %q", got)
	}
	for _, when := range []string{"later", "in the next run"} {
		r.learns(fromGit, "+y = session.key4\n")
		for _, f := range []string{"a.go", "b.go"} {
			if got := r.readProj(f); strings.Contains(got, "session.key4") {
				t.Errorf("%s: %s as the sandbox sees it: %q", when, f, got)
			}
		}
		r.relaunch(nil)
	}
}
