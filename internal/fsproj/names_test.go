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

// A password that is a word, and that the sandbox writes as a name in the code before the
// code had one like it, stays one on the real disk: a marker there would break it. It is
// a guess all the same, and the console says so; where it is no code it becomes a marker
// in paranoid mode, as any known value, and is the word that was typed in default mode.
func TestNewNameStaysCode(t *testing.T) {
	defer func() { readers = detect.Config{} }()
	for _, readers.Paranoid = range []bool{false, true} {
		r := newRig(t, false, map[string]string{".env": "DB_PASSWORD=tiger\n", "a.js": "let a = 1\n"})
		mk := r.marker("tiger")
		const code = "let tiger = 1\nf(tiger, tigers)\n"
		for _, f := range []string{"new.js", "a.js"} {
			r.sandboxWrite(f, code)
			if got := r.readReal(f); got != code {
				t.Errorf("paranoid %v: %s on the real disk: %q", readers.Paranoid, f, got)
			}
		}
		if len(r.bus.Recent(0)) == 0 {
			t.Errorf("paranoid %v: nobody was told", readers.Paranoid)
		}
		r.sandboxWrite("text.js", "x = \"tiger\"\n")
		want := "x = \"tiger\"\n"
		if readers.Paranoid {
			want = "x = \"" + mk + "\"\n"
		}
		if got := r.readReal("text.js"); got != want {
			t.Errorf("paranoid %v: text.js on the real disk: %q", readers.Paranoid, got)
		}
		// Edited again, now and in the next run, whatever the sandbox sees there.
		for run := range 2 {
			r.sandboxWrite("new.js", r.readProj("new.js")+"// more\n")
			if got, want := r.readReal("new.js"), code+strings.Repeat("// more\n", run+1); got != want {
				t.Errorf("paranoid %v, run %d: new.js on the real disk: %q", readers.Paranoid, run, got)
			}
			r.relaunch(nil)
		}
	}
}

// Nor does the sandbox make a word of a password by its marker, in paranoid mode or not:
// written into the code it is the password there, and hidden, now and in the next run.
func TestSandboxMakesNoWords(t *testing.T) {
	defer func() { readers = detect.Config{} }()
	for _, readers.Paranoid = range []bool{false, true} {
		r := newRig(t, false, map[string]string{".env": "DB_PASSWORD=tiger\n", "a.js": "f({password: \"tiger\"})\n"})
		mk := r.marker("tiger")
		r.sandboxWrite("a.js", "f({password: \""+mk+"\"})\nlet "+mk+" = 1\n")
		if got := r.readReal("a.js"); got != "f({password: \"tiger\"})\nlet tiger = 1\n" {
			t.Errorf("paranoid %v: a.js on the real disk: %q", readers.Paranoid, got)
		}
		for range 2 {
			if got := r.readProj("a.js"); strings.Contains(got, "tiger") {
				t.Errorf("paranoid %v: the sandbox sees %q", readers.Paranoid, got)
			}
			r.relaunch(nil)
		}
	}
}
